package main

// A node that knows another only as a configured peer (for example its Tailscale
// address, with no multicast between them) must get that node's records, as nodes
// on one LAN do: under a net_key, a PING from an address the node does not know is
// answered with a PONG and then a PING of its own, so the sender is admitted once
// it answers and receives the cache. Without a net_key nothing is sent back but the
// PONG: a PING then proves nothing, and a PING back would double what a forged one gets.

import (
	"net"
	"testing"
	"time"
)

// strangerPing sends one PING to node from a fresh socket, sealed with nc when it is
// not nil, and returns the types of the frames that come back within the window.
func strangerPing(t *testing.T, node *Node, nc *NetCipher) []byte {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	payload := make([]byte, 10)
	copy(payload, "nonce-01")
	payload[8], payload[9] = byte(conn.LocalAddr().(*net.UDPAddr).Port>>8), byte(conn.LocalAddr().(*net.UDPAddr).Port)
	raw, err := EncodeFrame(Frame{Type: MsgPing, Payload: payload})
	if err != nil {
		t.Fatal(err)
	}
	if nc != nil {
		if raw, err = nc.Seal(raw, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := conn.WriteToUDP(raw, node.Conn.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}
	var got []byte
	buf := make([]byte, 2048)
	deadline := time.Now().Add(700 * time.Millisecond)
	for {
		_ = conn.SetReadDeadline(deadline)
		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			return got
		}
		pkt := buf[:n]
		if nc != nil {
			if pkt, err = nc.Open(pkt, time.Now()); err != nil {
				t.Fatalf("a reply did not open under the net_key: %v", err)
			}
		}
		f, err := DecodeFrame(pkt)
		if err != nil {
			t.Fatalf("a reply is not a frame: %v", err)
		}
		got = append(got, f.Type)
	}
}

func serving(t *testing.T, nc *NetCipher) *Node {
	t.Helper()
	n, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	n.NetCipher = nc
	stop := make(chan struct{})
	go n.Serve(stop)
	t.Cleanup(func() { close(stop); n.Close() })
	return n
}

func TestAPingFromAStrangerIsAnsweredWithAPingUnderANetKeyOnly(t *testing.T) {
	nc := testNetCipher(t, 7)
	keyed := strangerPing(t, serving(t, nc), nc)
	if len(keyed) != 2 || keyed[0] != MsgPong || keyed[1] != MsgPing {
		t.Fatalf("under a net_key a stranger's PING got frames %v, want a PONG then a PING", keyed)
	}
	open := strangerPing(t, serving(t, nil), nil)
	if len(open) != 1 || open[0] != MsgPong {
		t.Fatalf("without a net_key a stranger's PING got frames %v, want the PONG only", open)
	}
}

func TestANodeThatKnowsUsOnlyAsAConfiguredPeerGetsOurRecords(t *testing.T) {
	nc := testNetCipher(t, 9)
	a, rec, _, _ := freshRecord(t, []Endpoint{ep("192.0.2.10:443")})
	a.NetCipher = nc
	stopA := make(chan struct{})
	defer close(stopA)
	go a.Serve(stopA)

	b, err := NewNode("127.0.0.1:0", []string{a.Addr()})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	b.NetCipher = nc
	stopB := make(chan struct{})
	defer close(stopB)
	go b.Serve(stopB)

	waitFor(t, "B to hold the record of A, its only peer", func() bool {
		_, _, ok := b.Cache.GetByHash(b.Cache.keyFor(rec.FullName), time.Now())
		return ok
	})
}

// Two nodes that each have the other as a configured peer, as the desktop app and
// the iPhone app do over Tailscale: the first PONG admits the seed, so it gets the
// records at once and not at the next refresh of each record.
func TestNodesThatAreEachOthersConfiguredPeersGetTheirRecordsAtOnce(t *testing.T) {
	nc := testNetCipher(t, 11)
	a, rec, _, _ := freshRecord(t, []Endpoint{ep("192.0.2.10:443")})
	a.NetCipher = nc
	b, err := NewNode("127.0.0.1:0", []string{a.Addr()})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	b.NetCipher = nc
	bAddr := b.Conn.LocalAddr().(*net.UDPAddr)
	a.AddPeer(bAddr)
	a.rt.Pin(bAddr)

	stopA, stopB := make(chan struct{}), make(chan struct{})
	defer close(stopA)
	defer close(stopB)
	go a.Serve(stopA)
	go b.Serve(stopB)
	waitFor(t, "B to hold the record of A, which has B as a configured peer", func() bool {
		_, _, ok := b.Cache.GetByHash(b.Cache.keyFor(rec.FullName), time.Now())
		return ok
	})
}

// A configured seed is admitted on its first answer and again on its first answer
// after peerDeadAfter of silence; answers in between only refresh it.
func TestASeedIsAdmittedOnItsFirstAnswerAndWhenItComesBack(t *testing.T) {
	var self [32]byte
	rt := NewRoutingTable(self, 512)
	seed := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 20), Port: 7357}
	rt.Insert(seed)
	rt.Pin(seed)
	t0 := time.Now()
	for _, step := range []struct {
		at   time.Duration
		want bool
		what string
	}{
		{0, true, "its first answer"},
		{time.Second, false, "an answer a second later"},
		{peerRefreshAfter, false, "an answer after a refresh interval"},
		{peerRefreshAfter + peerDeadAfter + time.Second, true, "its first answer after peerDeadAfter of silence"},
	} {
		if got := rt.Seen(seed, t0.Add(step.at)); got != step.want {
			t.Fatalf("%s: admitted = %v, want %v", step.what, got, step.want)
		}
	}
	if !rt.Contains(seed) || rt.total != 1 {
		t.Fatalf("the seed is in the table %v times", rt.total)
	}
}
