package main

import (
	"crypto/tls"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHardeningAuditRegressions(t *testing.T) {
	pub, priv := genKey(t)
	fullName := "audit." + ZoneID(pub)
	now := time.Now().Unix()

	// 1. Excessive TTL (> 24h) rejected.
	rTTL := ServiceRecord{
		ZonePubKey:   pub,
		RootPubKey:   pub,
		FullName:     fullName,
		Proto:        ProtoTLSTCP,
		Seq:          1,
		TTL:          MaxTTLSeconds + 1,
		IssuedAt:     now,
		TargetPubKey: pub,
		Endpoints:    []Endpoint{{Addr: netip.MustParseAddr("127.0.0.1"), Port: 8443, Priority: 10, Weight: 1}},
	}
	if env, err := rTTL.Sign(priv); err == nil {
		if _, err := VerifyAndDecodeServiceRecord(env.Raw); err == nil {
			t.Fatal("expected excessive TTL to be rejected")
		}
	}

	// 2. Future IssuedAt beyond clock skew rejected.
	rFut := rTTL
	rFut.TTL = 60
	rFut.IssuedAt = now + MaxClockSkewSec + 60
	if env, err := rFut.Sign(priv); err == nil {
		if _, err := VerifyAndDecodeServiceRecord(env.Raw); err == nil {
			t.Fatal("expected future IssuedAt beyond skew to be rejected")
		}
	}

	// 3. Zero port endpoint rejected.
	rPort0 := rTTL
	rPort0.TTL = 60
	rPort0.Endpoints = []Endpoint{{Addr: netip.MustParseAddr("127.0.0.1"), Port: 0, Priority: 10, Weight: 1}}
	if env, err := rPort0.Sign(priv); err == nil {
		if _, err := VerifyAndDecodeServiceRecord(env.Raw); err == nil {
			t.Fatal("expected zero-port endpoint to be rejected")
		}
	}

	// 4. Split-brain revocation: staleNode has seq=1 active, freshNode has seq=2 ttl=0 revoked.
	// ResolveName querying both MUST honor the signed revocation and fail closed!
	staleNode, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer staleNode.Close()
	freshNode, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer freshNode.Close()

	stop := make(chan struct{})
	defer close(stop)
	go staleNode.Serve(stop)
	go freshNode.Serve(stop)

	rActive := rTTL
	rActive.TTL = 300
	rActive.Seq = 1
	envActive, _ := rActive.Sign(priv)
	_, _, _ = staleNode.Cache.Put(envActive.Raw, time.Now())

	rRevoke := rActive
	rRevoke.TTL = 0
	rRevoke.Seq = 2
	envRevoke, _ := rRevoke.Sign(priv)
	_, _, _ = freshNode.Cache.Put(envRevoke.Raw, time.Now())

	if _, _, err := ResolveName(fullName, []string{staleNode.Addr(), freshNode.Addr()}, 1*time.Second); err == nil {
		t.Fatal("split-brain ResolveName trusted stale seq=1 over signed revocation seq=2")
	} else if !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("expected revoked error, got: %v", err)
	}

	// 5. Forged MsgAnnounce MUST NOT pollute peer routing table.
	victim, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer victim.Close()
	go victim.Serve(stop)

	badEnv := append([]byte(nil), envActive.Raw...)
	badEnv[10] ^= 0xff
	attacker, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer attacker.Close()
	vaddr, _ := net.ResolveUDPAddr("udp", victim.Addr())
	_ = attacker.SendFrame(vaddr, Frame{Type: MsgAnnounce, Payload: badEnv})
	time.Sleep(80 * time.Millisecond)
	if len(victim.Peers()) != 0 {
		t.Fatalf("forged MsgAnnounce polluted peer table: %v", victim.Peers())
	}
}

func TestCoreCoverageEdges(t *testing.T) {
	// 1. ParseProto & ProtoName
	for _, s := range []string{"tcp", "udp", "quic", "tls", "tls-tcp"} {
		p, err := ParseProto(s)
		if err != nil {
			t.Fatalf("ParseProto(%q) failed: %v", s, err)
		}
		if ProtoName(p) == "" {
			t.Fatalf("ProtoName(%d) empty", p)
		}
	}
	if _, err := ParseProto("bogus"); err == nil {
		t.Fatal("expected ParseProto error for bogus")
	}
	if !strings.HasPrefix(ProtoName(99), "unknown") {
		t.Fatalf("unexpected ProtoName(99): %s", ProtoName(99))
	}

	// 2. DecodeFrame error branches
	for _, bad := range [][]byte{
		{1, 2},                                  // too short
		{'B', 'A', 'D', '!', 1, 1, 0, 0, 0, 0},  // bad magic
		{'I', 'P', 'V', 'P', 99, 1, 0, 0, 0, 0}, // bad version
		{'I', 'P', 'V', 'P', 1, 1, 0, 0, 0, 5},  // len mismatch
	} {
		if _, err := DecodeFrame(bad); err == nil {
			t.Fatalf("expected DecodeFrame error for %x", bad)
		}
	}

	// 3. Cache Prune (expired non-revoked removed, active kept) + XOR distance/ordering
	pub, priv := genKey(t)
	cache := NewRecordCache()
	now := time.Now()
	makeRec := func(label string, seq uint64, ttl uint32, iat int64) []byte {
		r := ServiceRecord{
			ZonePubKey:   pub,
			RootPubKey:   pub,
			FullName:     label + "." + ZoneID(pub),
			Proto:        ProtoTLSTCP,
			Seq:          seq,
			TTL:          ttl,
			IssuedAt:     iat,
			TargetPubKey: pub,
			Endpoints:    []Endpoint{{Addr: netip.MustParseAddr("127.0.0.1"), Port: 8443, Priority: 10, Weight: 1}},
		}
		env, err := r.Sign(priv)
		if err != nil {
			t.Fatal(err)
		}
		return env.Raw
	}
	_, _, _ = cache.Put(makeRec("old", 1, 10, now.Add(-60*time.Second).Unix()), now.Add(-60*time.Second))
	_, _, _ = cache.Put(makeRec("live", 1, 300, now.Unix()), now)
	// The expired record stays as a seq high-water mark until its retention window closes.
	if removed := cache.Prune(now); removed != 0 {
		t.Fatalf("expired record pruned inside its retention window: removed=%d", removed)
	}
	if len(cache.AllActive(now)) != 1 {
		t.Fatalf("expected 1 active record after prune")
	}
	if removed := cache.Prune(now.Add(expiredRetention + time.Minute)); removed != 1 {
		t.Fatalf("expected 1 pruned record after retention, got %d", removed)
	}

	var idA, idB [32]byte
	idA[0] = 0x01
	idB[0] = 0x02
	dA := XORDistance(idA, [32]byte{})
	dB := XORDistance(idB, [32]byte{})
	if !XORLess(dA, dB) || XORLess(dB, dA) {
		t.Fatal("unexpected XORLess ordering")
	}

	// 4. Child zone missing delegation MUST be rejected
	childPub, childPriv := genKey(t)
	noDel := ServiceRecord{
		ZonePubKey:   childPub,
		RootPubKey:   pub,
		FullName:     "api.sub." + ZoneID(pub),
		Proto:        ProtoTLSTCP,
		Seq:          1,
		TTL:          60,
		TargetPubKey: childPub,
		Endpoints:    []Endpoint{{Addr: netip.MustParseAddr("127.0.0.1"), Port: 8443, Priority: 10, Weight: 1}},
	}
	if env, err := noDel.Sign(childPriv); err == nil {
		if _, err := VerifyAndDecodeServiceRecord(env.Raw); err == nil {
			t.Fatal("expected missing delegation error")
		}
	}

	// 5. Hosts missing file & comments & DefaultHostsPath
	if DefaultHostsPath() == "" {
		t.Fatal("DefaultHostsPath returned empty")
	}
	pm, err := LoadPetnames(filepath.Join(t.TempDir(), "does-not-exist"))
	if err != nil || len(pm) != 0 {
		t.Fatalf("expected empty petnames for missing file, got %v %v", pm, err)
	}
	hf := filepath.Join(t.TempDir(), "hosts")
	_ = os.WriteFile(hf, []byte("# comment\n\nalias.local api."+ZoneID(pub)+" # trailing\n"), 0644)
	pm, err = LoadPetnames(hf)
	if err != nil || pm.Expand("alias.local") != "api."+ZoneID(pub) {
		t.Fatalf("unexpected petname parse: %v %v", pm, err)
	}

	// 6. Node Announce + ClosestPeers + PING/PONG
	n1, _ := NewNode("127.0.0.1:0", nil)
	n2, _ := NewNode("127.0.0.1:0", nil)
	n3, _ := NewNode("127.0.0.1:0", nil)
	defer n1.Close()
	defer n2.Close()
	defer n3.Close()
	n1.AddPeer(mustUDP(n2.Addr()))
	n1.AddPeer(mustUDP(n3.Addr()))
	if len(n1.ClosestPeers(NameHash("x"), 1)) != 1 {
		t.Fatal("ClosestPeers did not honor k=1")
	}
	stop := make(chan struct{})
	defer close(stop)
	go n1.Serve(stop)
	go n2.Serve(stop)
	go n3.Serve(stop)
	n1.Announce(makeRec("ann", 1, 300, now.Unix()))
	time.Sleep(100 * time.Millisecond)
	if _, _, ok := n2.Cache.Get("ann."+ZoneID(pub), time.Now()); !ok {
		t.Fatal("expected n2 to receive announced record")
	}

	// 7. Live ServeDNSBridge UDP query round-trip, on a port of its own: a bridge
	// that cannot bind must fail the test, not leave the query to another process.
	dnsAddr := freeUDPPort(t)
	dnsStop := make(chan struct{})
	dnsDone := make(chan error, 1)
	go func() {
		dnsDone <- ServeDNSBridge(dnsAddr, []string{n2.Addr()}, "", hf, time.Second, dnsStop)
	}()
	select {
	case err := <-dnsDone:
		t.Fatalf("DNS bridge on %s stopped before the query: %v", dnsAddr, err)
	case <-time.After(100 * time.Millisecond):
	}
	c, err := net.DialTimeout("udp", dnsAddr, time.Second)
	if err != nil {
		t.Fatalf("dial DNS bridge %s: %v", dnsAddr, err)
	}
	_ = c.SetDeadline(time.Now().Add(time.Second))
	_, _ = c.Write(makeDNSQueryPkt("ann."+ZoneID(pub)+".ipvp", dnsTypeA))
	buf := make([]byte, 512)
	nr, rerr := c.Read(buf)
	_ = c.Close()
	if rerr != nil || nr < 12 || (buf[3]&0x0f) != 0 {
		t.Fatalf("live DNS bridge query failed: nr=%d err=%v", nr, rerr)
	}
	close(dnsStop)
	if err := <-dnsDone; err != nil {
		t.Fatalf("DNS bridge: %v", err)
	}
}

func mustUDP(s string) *net.UDPAddr {
	a, err := net.ResolveUDPAddr("udp", s)
	if err != nil {
		panic(err)
	}
	return a
}

func TestStrictParserAndDNSBreakTests(t *testing.T) {
	pub, priv := genKey(t)
	childPub, _ := genKey(t)

	// 1. Duplicate singleton TLV tag in ServiceRecord MUST be rejected even when validly signed!
	dupBody, err := encodeTLVs([]tlvField{
		{Tag: TagSvcZonePubKey, Val: pub},
		{Tag: TagSvcRootPubKey, Val: pub},
		{Tag: TagSvcFullName, Val: []byte("dup." + ZoneID(pub))},
		{Tag: TagSvcProto, Val: []byte{ProtoTLSTCP}},
		{Tag: TagSvcSeq, Val: make([]byte, 8)},
		{Tag: TagSvcSeq, Val: make([]byte, 8)}, // duplicate singleton!
		{Tag: TagSvcTTL, Val: []byte{0, 0, 0, 60}},
		{Tag: TagSvcIssuedAt, Val: make([]byte, 8)},
		{Tag: TagSvcTargetPubKey, Val: pub},
	})
	if err != nil {
		t.Fatal(err)
	}
	dupEnv, err := SignEnvelope(EnvServiceRecord, dupBody, priv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAndDecodeServiceRecord(dupEnv.Raw); err == nil {
		t.Fatal("duplicate singleton TLV tag in ServiceRecord was accepted")
	}

	// 2. Invalid child labels and excessive TTL rejected directly in VerifyAndDecodeDelegation.
	for _, badLbl := range []string{"bad.label", "-leading", "trailing-", "bad_char"} {
		d := Delegation{
			ParentPubKey: pub,
			ChildLabel:   badLbl,
			ChildPubKey:  childPub,
			Seq:          1,
			TTL:          300,
		}
		if _, err := d.Sign(priv); err == nil {
			t.Fatalf("Sign accepted invalid delegation label %q", badLbl)
		}
		// Hand-craft the envelope a non-conforming signer would emit: the verifier must still refuse it.
		var seqB, iatB [8]byte
		var ttlB [4]byte
		binary.BigEndian.PutUint64(seqB[:], 1)
		binary.BigEndian.PutUint32(ttlB[:], 300)
		binary.BigEndian.PutUint64(iatB[:], uint64(time.Now().Unix()))
		body, _ := encodeTLVs([]tlvField{
			{Tag: TagDelParentPubKey, Val: pub}, {Tag: TagDelChildLabel, Val: []byte(badLbl)},
			{Tag: TagDelChildPubKey, Val: childPub}, {Tag: TagDelSeq, Val: seqB[:]},
			{Tag: TagDelTTL, Val: ttlB[:]}, {Tag: TagDelIssuedAt, Val: iatB[:]},
		})
		env, err := SignEnvelope(EnvDelegation, body, priv)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyAndDecodeDelegation(env.Raw); err == nil {
			t.Fatalf("invalid delegation label %q was accepted", badLbl)
		}
	}
	badTTL := Delegation{
		ParentPubKey: pub,
		ChildLabel:   "app",
		ChildPubKey:  childPub,
		Seq:          1,
		TTL:          MaxTTLSeconds + 1,
	}
	if env, err := badTTL.Sign(priv); err == nil {
		if _, err := VerifyAndDecodeDelegation(env.Raw); err == nil {
			t.Fatal("delegation with excessive TTL was accepted")
		}
	}

	// 3. DNS compression pointer in question MUST fail parsing.
	compPkt := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01}
	if _, err := HandleDNSQuery(compPkt, func(string) (ServiceRecord, error) { return ServiceRecord{}, nil }); err == nil {
		t.Fatal("DNS compression pointer in question was accepted")
	}

	// 4. DNS query with QCls != IN MUST return FORMERR (rcode=1).
	badCls := makeDNSQueryPkt("api.ipvp", dnsTypeA)
	badCls[len(badCls)-1] = 0x03 // CH class
	resp, err := HandleDNSQuery(badCls, func(string) (ServiceRecord, error) { return ServiceRecord{}, nil })
	if err != nil {
		t.Fatal(err)
	}
	if resp[3]&0x0f != 1 {
		t.Fatalf("expected FORMERR (1) for non-IN class, got rcode=%d", resp[3]&0x0f)
	}
}

func TestMultiHopDelegationChainAndBreak(t *testing.T) {
	rootPub, rootPriv := genKey(t)
	deptPub, deptPriv := genKey(t)
	appPub, appPriv := genKey(t)
	evilPub, evilPriv := genKey(t)

	// root -> dept -> app -> api.app.dept.<root>
	del1, err := (Delegation{ParentPubKey: rootPub, ChildLabel: "dept", ChildPubKey: deptPub, Seq: 1, TTL: 3600}).Sign(rootPriv)
	if err != nil {
		t.Fatal(err)
	}
	del2, err := (Delegation{ParentPubKey: deptPub, ChildLabel: "app", ChildPubKey: appPub, Seq: 1, TTL: 3600}).Sign(deptPriv)
	if err != nil {
		t.Fatal(err)
	}
	fullName := "api.app.dept." + ZoneID(rootPub)
	rec := ServiceRecord{
		ZonePubKey:   appPub,
		RootPubKey:   rootPub,
		FullName:     fullName,
		Proto:        ProtoTLSTCP,
		Seq:          1,
		TTL:          300,
		TargetPubKey: appPub,
		Endpoints:    []Endpoint{{Addr: netip.MustParseAddr("127.0.0.1"), Port: 8443, Priority: 10, Weight: 1}},
		Delegations:  [][]byte{del1.Raw, del2.Raw},
	}
	env, err := rec.Sign(appPriv)
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifyAndDecodeServiceRecord(env.Raw)
	if err != nil {
		t.Fatalf("valid 2-hop delegation chain failed: %v", err)
	}
	if len(got.Delegations) != 2 || got.FullName != fullName {
		t.Fatalf("unexpected decoded multi-hop record: %+v", got)
	}

	// Break-test: attacker replaces hop 2 signed by evilPriv -> MUST fail.
	badDel2, _ := (Delegation{ParentPubKey: evilPub, ChildLabel: "app", ChildPubKey: appPub, Seq: 1, TTL: 3600}).Sign(evilPriv)
	badRec := rec
	badRec.Delegations = [][]byte{del1.Raw, badDel2.Raw}
	badEnv, _ := badRec.Sign(appPriv)
	if _, err := VerifyAndDecodeServiceRecord(badEnv.Raw); err == nil {
		t.Fatal("broken 2-hop delegation chain unexpectedly passed")
	}
}

func TestDualKeyRotationPinning(t *testing.T) {
	oldPub, _ := genKey(t)
	newPub, newPriv := genKey(t)
	wrongPub, _ := genKey(t)

	cert, err := BuildSelfSignedTLSCert(newPriv, "rot.test")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.(*tls.Conn).Handshake()
			_ = c.Close()
		}
	}()

	ap := netip.MustParseAddrPort(ln.Addr().String())
	eps := []Endpoint{{Addr: ap.Addr(), Port: ap.Port(), Priority: 10, Weight: 1}}

	// Client pins oldPub (primary) + newPub (NextTargetPubKey): server presenting newPriv MUST succeed!
	conn, _, err := HappyEyeballsDialPinned(eps, oldPub, 2*time.Second, 50*time.Millisecond, newPub)
	if err != nil {
		t.Fatalf("dual-key rotation dial failed: %v", err)
	}
	_ = conn.Close()

	// Break-test: client pins oldPub + wrongPub -> MUST fail!
	if c, _, err := HappyEyeballsDialPinned(eps, oldPub, 2*time.Second, 50*time.Millisecond, wrongPub); err == nil {
		_ = c.Close()
		t.Fatal("server with neither primary nor next key unexpectedly passed")
	}
}
