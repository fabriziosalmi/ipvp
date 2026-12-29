package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// signedLeaf builds a root-zone ServiceRecord envelope for tests.
func signedLeaf(t *testing.T, label string, seq uint64, ttl uint32, issuedAt int64) ([]byte, string) {
	t.Helper()
	pub, priv := genKey(t)
	name := fmt.Sprintf("%s.%s", label, ZoneID(pub))
	rec := ServiceRecord{
		FullName:  name,
		Proto:     ProtoTLSTCP,
		Seq:       seq,
		TTL:       ttl,
		IssuedAt:  issuedAt,
		Endpoints: []Endpoint{{Addr: netip.MustParseAddr("127.0.0.1"), Port: 7361, Priority: 10, Weight: 1}},
	}
	env, err := rec.Sign(priv)
	if err != nil {
		t.Fatal(err)
	}
	return env.Raw, name
}

// delegatedRecord builds api.dept.<root> signed by the dept key, plus the parent revocation of "dept".
func delegatedRecord(t *testing.T) (recRaw, zrRaw []byte, name string) {
	t.Helper()
	rootPub, rootPriv := genKey(t)
	deptPub, deptPriv := genKey(t)
	del, err := (Delegation{ParentPubKey: rootPub, ChildLabel: "dept", ChildPubKey: deptPub, Seq: 1, TTL: 3600}).Sign(rootPriv)
	if err != nil {
		t.Fatal(err)
	}
	name = "api.dept." + ZoneID(rootPub)
	rec := ServiceRecord{
		ZonePubKey: deptPub, RootPubKey: rootPub, FullName: name, Proto: ProtoTLSTCP,
		Seq: 1, TTL: 300, TargetPubKey: deptPub,
		Endpoints:   []Endpoint{{Addr: netip.MustParseAddr("127.0.0.1"), Port: 7361, Priority: 10, Weight: 1}},
		Delegations: [][]byte{del.Raw},
	}
	env, err := rec.Sign(deptPriv)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := (ZoneRevocation{ParentPubKey: rootPub, ChildLabel: "dept", Seq: 1}).Sign(rootPriv)
	if err != nil {
		t.Fatal(err)
	}
	return env.Raw, zr.Raw, name
}

func sendRawFrame(t *testing.T, to string, f Frame) {
	t.Helper()
	b, err := EncodeFrame(f)
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.WriteToUDP(b, mustUDP(to)); err != nil {
		t.Fatal(err)
	}
}

// A node that cached a delegated record before the parent revoked the zone must not keep serving it,
// and a resolver must refuse it.
func TestZoneRevocationEnforcedOnFindRecordPath(t *testing.T) {
	node, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	stop := make(chan struct{})
	defer close(stop)
	go node.Serve(stop)

	recRaw, zrRaw, name := delegatedRecord(t)
	sendRawFrame(t, node.Addr(), Frame{Type: MsgStore, Payload: recRaw})
	time.Sleep(60 * time.Millisecond)
	if _, _, err := ResolveName(name, []string{node.Addr()}, time.Second); err != nil {
		t.Fatalf("precondition: delegated record should resolve before revocation: %v", err)
	}

	sendRawFrame(t, node.Addr(), Frame{Type: MsgStore, Payload: zrRaw})
	time.Sleep(60 * time.Millisecond)
	_, _, err = ResolveName(name, []string{node.Addr()}, time.Second)
	if err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("record under revoked zone still resolvable via FIND_RECORD: err=%v", err)
	}
}

// A resolver that sees both a stale record (from a node that missed the revocation) and the
// zone revocation (from another node) must reject the record.
func TestResolverRejectsRecordWhenAnyPeerHoldsZoneRevocation(t *testing.T) {
	stale, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer stale.Close()
	informed, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer informed.Close()
	stop := make(chan struct{})
	defer close(stop)
	go stale.Serve(stop)
	go informed.Serve(stop)

	recRaw, zrRaw, name := delegatedRecord(t)
	if _, _, err := stale.Cache.Put(recRaw, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := informed.Cache.Put(recRaw, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := informed.Cache.PutZoneRevocation(zrRaw); err != nil {
		t.Fatal(err)
	}
	_, _, err = ResolveName(name, []string{stale.Addr(), informed.Addr()}, time.Second)
	if err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("resolver accepted record although a peer returned the zone revocation: err=%v", err)
	}
}

// Zone revocations must survive a restart through the state file.
func TestZoneRevocationPersistsAcrossRestart(t *testing.T) {
	recRaw, zrRaw, name := delegatedRecord(t)
	path := t.TempDir() + "/state.bin"

	a, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.Cache.PutZoneRevocation(zrRaw); err != nil {
		t.Fatal(err)
	}
	if err := a.SaveState(path); err != nil {
		t.Fatal(err)
	}
	_ = a.Close()

	b, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if _, _, err := b.LoadState(path); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.Cache.Put(recRaw, time.Now()); err == nil {
		t.Fatalf("record under a zone revoked before restart was accepted after reload (%s)", name)
	}
}

// The zone revocation table must be bounded: anyone can sign revocations for their own zones.
func TestZoneRevocationTableIsBounded(t *testing.T) {
	c := NewRecordCache()
	pub, priv := genKey(t)
	accepted := 0
	for i := 0; i < maxZoneRevocations+50; i++ {
		zr, err := (ZoneRevocation{ParentPubKey: pub, ChildLabel: fmt.Sprintf("c%d", i), Seq: 1}).Sign(priv)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok, err := c.PutZoneRevocation(zr.Raw); err == nil && ok {
			accepted++
		}
	}
	if accepted == 0 {
		t.Fatal("no zone revocation was accepted")
	}
	if held := len(c.zoneRevokes); held > maxZoneRevocations {
		t.Fatalf("zone revocation table grew past its cap: %d > %d", held, maxZoneRevocations)
	}
}

// Announcements sent to the multicast group (revoke --mcast, rotate --mcast, announce-host --mcast)
// must reach nodes listening on that group.
func TestMulticastAnnounceIsStored(t *testing.T) {
	const testMcast = "239.255.73.57:17398"
	listener, err := NewNode("0.0.0.0:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := listener.EnableMulticast(testMcast); err != nil {
		t.Skipf("multicast unavailable: %v", err)
	}
	stop := make(chan struct{})
	defer close(stop)
	go listener.Serve(stop)
	go listener.ServeMulticast(stop)

	sender, err := NewNode("0.0.0.0:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	if err := sender.EnableMulticast(testMcast); err != nil {
		t.Skipf("multicast unavailable: %v", err)
	}
	raw, name := signedLeaf(t, "mc", 1, 120, 0)
	time.Sleep(50 * time.Millisecond)
	if err := sender.SendFrame(sender.McastAddr, Frame{Type: MsgAnnounce, Payload: raw}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if _, _, ok := listener.Cache.Get(name, time.Now()); ok {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("multicast MsgAnnounce was not stored by the listening node")
}

// A PONG from an IPv6 link-local peer must keep the interface zone, or the peer is unreachable.
func TestPongPreservesIPv6Zone(t *testing.T) {
	n, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	nonce := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	n.recordPingNonce(nonce, time.Now())
	pong, _ := MakePongFrame(7357, nonce)
	f, _ := DecodeFrame(pong)
	n.handlePong(f, &net.UDPAddr{IP: net.ParseIP("fe80::1"), Port: 40000, Zone: "lo0"}, time.Now())
	peers := n.Peers()
	if len(peers) != 1 || peers[0].Zone != "lo0" {
		t.Fatalf("expected one peer with zone lo0, got %v", peers)
	}
}

// A valid signed STORE proves nothing about the source address (UDP is spoofable):
// the sender must not enter the routing table until it answers a PING.
func TestStoreDoesNotAdmitUnverifiedSender(t *testing.T) {
	n, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	stop := make(chan struct{})
	defer close(stop)
	go n.Serve(stop)

	mute, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer mute.Close()
	raw, _ := signedLeaf(t, "spoof", 1, 120, 0)
	b, _ := EncodeFrame(Frame{Type: MsgStore, Payload: raw})
	_, _ = mute.WriteToUDP(b, mustUDP(n.Addr()))
	time.Sleep(80 * time.Millisecond)
	if got := n.Peers(); len(got) != 0 {
		t.Fatalf("unverified STORE sender admitted to routing table: %v", got)
	}
	// The node must have challenged the sender with a PING instead.
	_ = mute.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	buf := make([]byte, 64)
	nr, _, err := mute.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("expected a reachability PING to the STORE sender: %v", err)
	}
	if f, err := DecodeFrame(buf[:nr]); err != nil || f.Type != MsgPing {
		t.Fatalf("expected MsgPing, got %+v err=%v", f, err)
	}
}

// Pruning an expired record must not reopen the door to an older, still-valid seq.
func TestPruneKeepsSequenceHighWaterMark(t *testing.T) {
	pub, priv := genKey(t)
	name := "api." + ZoneID(pub)
	mk := func(seq uint64, ttl uint32, iat int64) []byte {
		env, err := (ServiceRecord{FullName: name, Proto: ProtoTLSTCP, Seq: seq, TTL: ttl, IssuedAt: iat,
			Endpoints: []Endpoint{{Addr: netip.MustParseAddr("127.0.0.1"), Port: 1, Priority: 1, Weight: 1}}}).Sign(priv)
		if err != nil {
			t.Fatal(err)
		}
		return env.Raw
	}
	now := time.Now()
	older := mk(5, 3600, now.Unix()-20)
	newer := mk(6, 5, now.Unix()-10) // already expired
	c := NewRecordCache()
	if _, _, err := c.Put(newer, now); err != nil {
		t.Fatal(err)
	}
	c.Prune(now)
	if _, _, err := c.Put(older, now); err == nil {
		t.Fatal("older seq accepted after the newer (expired) seq was pruned")
	}
}

// Names must be made of valid DNS-style labels, or they break the DNS bridge encoding.
// Sign refuses them, and the verifier must refuse envelopes from non-conforming signers.
func TestServiceRecordNameLabelsValidated(t *testing.T) {
	pub, priv := genKey(t)
	for _, bad := range []string{"a..", "bad_label.", "-x.", ".", "a b."} {
		name := bad + ZoneID(pub)
		rec := ServiceRecord{FullName: name, Proto: ProtoTLSTCP, Seq: 1, TTL: 60,
			Endpoints: []Endpoint{{Addr: netip.MustParseAddr("127.0.0.1"), Port: 1}}}
		if _, err := rec.Sign(priv); err == nil {
			t.Fatalf("Sign accepted invalid name %q", name)
		}
		var seqB, iatB [8]byte
		var ttlB [4]byte
		binary.BigEndian.PutUint64(seqB[:], 1)
		binary.BigEndian.PutUint32(ttlB[:], 60)
		binary.BigEndian.PutUint64(iatB[:], uint64(time.Now().Unix()))
		body, _ := encodeTLVs([]tlvField{
			{Tag: TagSvcZonePubKey, Val: pub}, {Tag: TagSvcRootPubKey, Val: pub},
			{Tag: TagSvcFullName, Val: []byte(name)}, {Tag: TagSvcProto, Val: []byte{ProtoTLSTCP}},
			{Tag: TagSvcSeq, Val: seqB[:]}, {Tag: TagSvcTTL, Val: ttlB[:]},
			{Tag: TagSvcIssuedAt, Val: iatB[:]}, {Tag: TagSvcTargetPubKey, Val: pub},
		})
		env, err := SignEnvelope(EnvServiceRecord, body, priv)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyAndDecodeServiceRecord(env.Raw); err == nil {
			t.Fatalf("verifier accepted record with invalid name %q", name)
		}
	}
}

func TestDelegationSignRejectsInvalidLabel(t *testing.T) {
	parentPub, parentPriv := genKey(t)
	childPub, _ := genKey(t)
	if _, err := (Delegation{ParentPubKey: parentPub, ChildLabel: "bad_label", ChildPubKey: childPub, TTL: 60}).Sign(parentPriv); err == nil {
		t.Fatal("delegation with invalid label signed; it can never verify")
	}
}

// ipvp up listens on ":7357"; macOS refuses sendto [::]:7357, so local clients must use loopback.
func TestLocalDialAddrReplacesUnspecifiedHost(t *testing.T) {
	cases := map[string]string{
		"[::]:7357":      "127.0.0.1:7357",
		"0.0.0.0:7357":   "127.0.0.1:7357",
		":7357":          "127.0.0.1:7357",
		"127.0.0.1:7357": "127.0.0.1:7357",
		"[::1]:7357":     "[::1]:7357",
		"10.0.0.5:7357":  "10.0.0.5:7357",
	}
	for in, want := range cases {
		if got := localDialAddr(in); got != want {
			t.Fatalf("localDialAddr(%q) = %q, want %q", in, got, want)
		}
	}
}
