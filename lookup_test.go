package main

import (
	"fmt"
	"math/rand/v2"
	"net"
	"testing"
	"time"
)

// A record that reached one relay member but not another (a lost datagram, a push held
// back) is found by a lookup on the other: its node asks the group, a member that holds it
// answers, and the node answers its local client with it and keeps it.
func TestAMissIsAskedAcrossTheRelay(t *testing.T) {
	relay, err := NewBlindRelay("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	stop := make(chan struct{})
	defer close(stop)
	go relay.Serve(stop)
	key, _ := GenerateNetKey()
	nc, _ := NewNetCipher(key)
	strict := func(n *Node) { n.RequireToken = true }
	a := startRelayNode(t, nc, relay.Addr(), stop, strict)
	b := startRelayNode(t, nc, relay.Addr(), stop, strict)
	c := startRelayNode(t, nc, relay.Addr(), stop, strict)
	time.Sleep(100 * time.Millisecond) // let the join pushes settle

	raw, name := signedLeaf(t, "late", 1, 300, 0)
	if _, _, err := b.Cache.Put(raw, time.Now()); err != nil { // held by B only, never sent
		t.Fatal(err)
	}
	before := c.stats.packetsOut.Load()
	got, _, err := ResolveNameWithCipher(name, []string{a.Addr()}, 2*time.Second, "", nc)
	if err != nil || got.FullName != name {
		t.Fatalf("lookup on A of a record only B holds: rec=%q err=%v", got.FullName, err)
	}
	if _, _, ok := a.Cache.Get(name, time.Now()); !ok {
		t.Fatal("A answered but did not keep the record")
	}
	time.Sleep(50 * time.Millisecond)
	if sent := c.stats.packetsOut.Load() - before; sent != 0 {
		t.Fatalf("C does not hold the record, yet it answered through the relay (%d datagram(s))", sent)
	}
}

// On a LAN without peers configured, the node asks its IPv6 multicast group: the answer
// comes from the node that holds the record, through the challenge it sends first.
func TestAMissIsAskedOnTheIPv6Group(t *testing.T) {
	key, _ := GenerateNetKey()
	nc, _ := NewNetCipher(key)
	group := fmt.Sprintf("[ff02::7357]:%d", 30000+rand.IntN(20000))
	stop := make(chan struct{})
	defer close(stop)
	start := func() *Node {
		n, err := NewNode(":0", nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = n.Close() })
		n.SetNetCipher(nc)
		n.RequireToken = true
		if err := n.EnableMulticast6(group); err != nil {
			t.Skipf("IPv6 multicast unavailable: %v", err)
		}
		go n.Serve(stop)
		go n.ServeMulticast6(stop)
		return n
	}
	a, b := start(), start()
	deadline := time.Now().Add(3 * time.Second)
	for len(a.Peers()) == 0 || len(b.Peers()) == 0 {
		if time.Now().After(deadline) {
			t.Skip("IPv6 multicast does not reach this host's own group")
		}
		time.Sleep(20 * time.Millisecond)
	}
	raw, name := signedLeaf(t, "lan", 1, 300, 0)
	if _, _, err := b.Cache.Put(raw, time.Now()); err != nil {
		t.Fatal(err)
	}
	local := fmt.Sprintf("127.0.0.1:%d", a.CtrlPort())
	got, _, err := ResolveNameWithCipher(name, []string{local}, 2*time.Second, "", nc)
	if err != nil || got.FullName != name {
		t.Fatalf("lookup on A of a record only B holds: rec=%q err=%v", got.FullName, err)
	}
	if _, _, ok := a.Cache.Get(name, time.Now()); !ok {
		t.Fatal("the record came by a referral to B, not from A asking its IPv6 group")
	}
}

// The resolver waits for a peer it asked that has not answered yet, as a node asking around
// answers after up to lookupWait; it no longer gives up 150 ms after its last datagram.
func TestTheResolverWaitsForAPeerThatAnswersLate(t *testing.T) {
	raw, name := signedLeaf(t, "slow", 1, 300, 0)
	peer, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	go func() {
		buf := make([]byte, 2048)
		_ = peer.SetReadDeadline(time.Now().Add(3 * time.Second))
		_, from, err := peer.ReadFromUDP(buf)
		if err != nil {
			return
		}
		time.Sleep(300 * time.Millisecond)
		payload, _ := encodeTLVs([]tlvField{{Tag: TagRespEnvelope, Val: raw}})
		resp, _ := EncodeFrame(Frame{Type: MsgRecordResp, Payload: payload})
		_, _ = peer.WriteToUDP(resp, from)
	}()
	got, _, err := ResolveNameWithCipher(name, []string{peer.LocalAddr().String()}, 2*time.Second, "", nil)
	if err != nil || got.FullName != name {
		t.Fatalf("a peer that answered after 300 ms was not waited for: rec=%q err=%v", got.FullName, err)
	}
}
