package main

import (
	"fmt"
	"net"
	"testing"
	"time"
)

// drain counts the datagrams and bytes that reach c during d.
func drain(c *net.UDPConn, d time.Duration) (pkts, bytes int) {
	buf := make([]byte, 2048)
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		_ = c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		if n, _, err := c.ReadFromUDP(buf); err == nil {
			pkts++
			bytes += n
		}
	}
	return pkts, bytes
}

func loopbackUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// The multicast group socket is bound to 0.0.0.0, so it also takes unicast from anywhere,
// and a PING names its own reply port. Such a PING must get one reply of the same size and
// no admission: v0.7.1 admitted ip:port at once and pushed the whole cache there
// (measured: 20 bytes in, 21 datagrams and 5060 bytes out with 20 cached records).
func TestMulticastPingIsAnsweredByOneProbeOnly(t *testing.T) {
	const group = "239.255.73.57:17392"
	node, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	if err := node.EnableMulticast(group); err != nil {
		t.Skipf("multicast unavailable: %v", err)
	}
	for i := 0; i < 20; i++ {
		raw, _ := signedLeaf(t, "svc", 1, 600, 0)
		if _, _, err := node.Cache.Put(raw, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	stop := make(chan struct{})
	defer close(stop)
	go node.ServeMulticast(stop)

	sink := loopbackUDP(t)
	attacker := loopbackUDP(t)
	time.Sleep(100 * time.Millisecond)
	var payload [10]byte
	port := sink.LocalAddr().(*net.UDPAddr).Port
	payload[8], payload[9] = byte(port>>8), byte(port)
	ping, _ := EncodeFrame(Frame{Type: MsgPing, Payload: payload[:]})
	if _, err := attacker.WriteToUDP(ping, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 17392}); err != nil {
		t.Fatal(err)
	}
	pkts, bytes := drain(sink, 600*time.Millisecond)
	if pkts > 1 || bytes > len(ping) {
		t.Fatalf("one %d-byte PING produced %d datagrams, %d bytes", len(ping), pkts, bytes)
	}
	if peers := node.Peers(); len(peers) != 0 {
		t.Fatalf("an unverified multicast PING admitted peers: %v", peers)
	}
}

// Two LAN nodes still find each other: a PING on the group gets a probe, the PONG to that
// probe admits the peer and carries our cache to it, and its STOREs make it probe us back.
func TestMulticastDiscoveryIsMutualAfterPong(t *testing.T) {
	const group = "239.255.73.57:17393"
	a, err := NewNode("0.0.0.0:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if err := a.EnableMulticast(group); err != nil {
		t.Skipf("multicast unavailable: %v", err)
	}
	b, err := NewNode("0.0.0.0:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if err := b.EnableMulticast(group); err != nil {
		t.Skipf("multicast unavailable: %v", err)
	}
	raw, name := signedLeaf(t, "lan", 1, 600, 0)
	if _, _, err := a.Cache.Put(raw, time.Now()); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	defer close(stop)
	go a.Serve(stop)
	go b.Serve(stop)
	go a.ServeMulticast(stop)
	time.Sleep(100 * time.Millisecond)
	go b.ServeMulticast(stop) // b's first beacon reaches a, which is already listening

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		_, _, stored := b.Cache.Get(name, time.Now())
		if len(a.Peers()) == 1 && len(b.Peers()) == 1 && stored {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	_, _, stored := b.Cache.Get(name, time.Now())
	t.Fatalf("no mutual discovery: a.peers=%v b.peers=%v record on b=%v", a.Peers(), b.Peers(), stored)
}

func TestReferralsAreLiteralAndBounded(t *testing.T) {
	for _, tc := range []struct {
		in string
		ok bool
	}{
		{"192.0.2.1:7357", true},
		{"[2001:db8::1]:7357", true},
		{"[fe80::1%eth0]:7357", true},
		{"localhost:7357", false}, // would be a DNS lookup chosen by the peer
		{"example.com:7357", false},
		{"192.0.2.1:0", false},
		{"0.0.0.0:7357", false},
		{"[::ffff:0.0.0.0]:7357", false},
		{"[::ffff:239.255.73.57]:7356", false},
		{"[::ffff:192.0.2.1]:7357", true},
		{"239.255.73.57:7356", false},
		{"192.0.2.1", false},
	} {
		a, ok := parseReferral([]byte(tc.in))
		if ok != tc.ok {
			t.Errorf("parseReferral(%q) ok=%v, want %v", tc.in, ok, tc.ok)
		}
		if ok && tc.in == "[fe80::1%eth0]:7357" && a.Zone != "eth0" {
			t.Errorf("zone lost: %v", a)
		}
	}

	rs := &resolveState{visited: map[string]bool{}, responses: map[string]bool{}}
	fields := make([]tlvField, 0, 40)
	for i := 0; i < 40; i++ {
		fields = append(fields, tlvField{Tag: TagRespPeerAddr, Val: []byte(fmt.Sprintf("192.0.2.1:%d", 1000+i))})
	}
	rs.processFields(fields)
	if len(rs.queue) != maxReferralsPerResp {
		t.Fatalf("one response queued %d referrals, want %d", len(rs.queue), maxReferralsPerResp)
	}
	for r := 0; r < 20; r++ {
		fields = fields[:0]
		for i := 0; i < maxReferralsPerResp; i++ {
			fields = append(fields, tlvField{Tag: TagRespPeerAddr, Val: []byte(fmt.Sprintf("198.51.100.%d:%d", r, 2000+i))})
		}
		rs.processFields(fields)
	}
	if got := len(rs.queue) + len(rs.visited); got > maxResolvePeers {
		t.Fatalf("resolution would contact %d addresses, cap is %d", got, maxResolvePeers)
	}
}

// Documented limit: net_key sealing has no replay cache. The same sealed datagram opens
// again inside the +-60s window and is refused outside it. STORE replays are harmless
// (equal seq is a no-op); PING and FIND_RECORD replays are answered to the source address.
func TestSealedDatagramReplayWindow(t *testing.T) {
	key, _ := GenerateNetKey()
	nc, _ := NewNetCipher(key)
	t0 := time.Unix(1_800_000_000, 0)
	frame, _ := EncodeFrame(Frame{Type: MsgPing, Payload: make([]byte, 10)})
	sealed, err := nc.Seal(frame, t0)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []time.Duration{0, time.Second, NetMaxSkewSec * time.Second} {
		if _, err := nc.Open(sealed, t0.Add(d)); err != nil {
			t.Fatalf("replay at +%v refused, the documented window says accepted: %v", d, err)
		}
	}
	if _, err := nc.Open(sealed, t0.Add((NetMaxSkewSec+1)*time.Second)); err == nil {
		t.Fatal("replay outside the window was accepted")
	}
}

// With --strict-token no control datagram from an unproven address gets more bytes back
// than it carried. Measured on v0.7.1: an empty 10-byte PING got a 20-byte PONG, and a
// 42-byte FIND_NODE got 154 bytes of referrals from a node with 8 peers.
func TestStrictTokenRepliesAreNoLargerThanRequests(t *testing.T) {
	node, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	node.RequireToken = true
	for i := 0; i < 8; i++ {
		node.AddPeer(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000 + i})
	}
	raw, name := signedLeaf(t, "svc", 1, 600, 0)
	if _, _, err := node.Cache.Put(raw, time.Now()); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	defer close(stop)
	go node.Serve(stop)
	cli := loopbackUDP(t)
	dst, _ := net.ResolveUDPAddr("udp", node.Addr())

	h := NameHash(name)
	var target [32]byte
	for _, f := range []Frame{
		{Type: MsgPing},
		{Type: MsgPing, Payload: []byte{1, 2, 3, 4, 5, 6, 7, 8}},
		{Type: MsgPing, Payload: make([]byte, 10)},
		{Type: MsgFindNode, Payload: target[:]},
		{Type: MsgFindRecord, Payload: h[:]},
	} {
		req, _ := EncodeFrame(f)
		if _, err := cli.WriteToUDP(req, dst); err != nil {
			t.Fatal(err)
		}
		if _, bytes := drain(cli, 250*time.Millisecond); bytes > len(req) {
			t.Errorf("type 0x%02x, %d-byte request: %d bytes back", f.Type, len(req), bytes)
		}
	}
}
