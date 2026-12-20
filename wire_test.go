package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func genKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func TestEnvelopeRoundTripAndTamperBreak(t *testing.T) {
	pub, priv := genKey(t)
	fullName := fmt.Sprintf("api.%s", ZoneID(pub))
	rec := ServiceRecord{
		ZonePubKey:   pub,
		RootPubKey:   pub,
		FullName:     fullName,
		Proto:        ProtoTLSTCP,
		Seq:          42,
		TTL:          300,
		TargetPubKey: pub,
		Endpoints: []Endpoint{
			{Addr: netip.MustParseAddr("127.0.0.1"), Port: 8443, Priority: 10, Weight: 100},
			{Addr: netip.MustParseAddr("::1"), Port: 8443, Priority: 10, Weight: 100},
		},
	}
	env, err := rec.Sign(priv)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	got, err := VerifyAndDecodeServiceRecord(env.Raw)
	if err != nil {
		t.Fatalf("verify valid record failed: %v", err)
	}
	if got.FullName != fullName || got.Seq != 42 || len(got.Endpoints) != 2 {
		t.Fatalf("unexpected decoded record: %+v", got)
	}

	// Break-test 1: flip a single byte in the opaque payload -> MUST fail signature verification.
	tampered := append([]byte(nil), env.Raw...)
	tampered[10] ^= 0x01
	if _, err := VerifyAndDecodeServiceRecord(tampered); err == nil {
		t.Fatal("tampered envelope unexpectedly passed verification")
	}

	// Break-test 2: flip EnvelopeKind byte (domain separation) -> MUST fail.
	confused := append([]byte(nil), env.Raw...)
	confused[0] = EnvDelegation
	if _, err := VerifyAndDecodeDelegation(confused); err == nil {
		t.Fatal("domain-confused envelope unexpectedly passed delegation verification")
	}
}

func TestParentChildDelegationAndForgeBreak(t *testing.T) {
	rootPub, rootPriv := genKey(t)
	childPub, childPriv := genKey(t)
	evilPub, evilPriv := genKey(t)

	del := Delegation{
		ParentPubKey: rootPub,
		ChildLabel:   "app",
		ChildPubKey:  childPub,
		Seq:          1,
		TTL:          3600,
	}
	delEnv, err := del.Sign(rootPriv)
	if err != nil {
		t.Fatal(err)
	}

	fullName := fmt.Sprintf("api.app.%s", ZoneID(rootPub))
	rec := ServiceRecord{
		ZonePubKey:   childPub,
		RootPubKey:   rootPub,
		FullName:     fullName,
		Proto:        ProtoTLSTCP,
		Seq:          1,
		TTL:          300,
		TargetPubKey: childPub,
		Endpoints:    []Endpoint{{Addr: netip.MustParseAddr("127.0.0.1"), Port: 9001, Priority: 10, Weight: 100}},
		Delegations:  [][]byte{delEnv.Raw},
	}
	recEnv, err := rec.Sign(childPriv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAndDecodeServiceRecord(recEnv.Raw); err != nil {
		t.Fatalf("valid delegated record failed: %v", err)
	}

	// Break-test: attacker signs delegation claiming rootPub as parent with evilPriv.
	forgedDel := Delegation{
		ParentPubKey: rootPub,
		ChildLabel:   "app",
		ChildPubKey:  evilPub,
		Seq:          2,
		TTL:          3600,
	}
	forgedDelEnv, err := forgedDel.Sign(evilPriv)
	if err != nil {
		t.Fatal(err)
	}
	forgedRec := rec
	forgedRec.ZonePubKey = evilPub
	forgedRec.TargetPubKey = evilPub
	forgedRec.Delegations = [][]byte{forgedDelEnv.Raw}
	forgedEnv, err := forgedRec.Sign(evilPriv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAndDecodeServiceRecord(forgedEnv.Raw); err == nil {
		t.Fatal("forged parent delegation unexpectedly passed verification")
	}
}

func TestCacheMonotonicityAndRevocation(t *testing.T) {
	pub, priv := genKey(t)
	cache := NewRecordCache()
	now := time.Now()
	name := fmt.Sprintf("svc.%s", ZoneID(pub))

	makeEnv := func(seq uint64, ttl uint32) []byte {
		r := ServiceRecord{
			ZonePubKey:   pub,
			RootPubKey:   pub,
			FullName:     name,
			Proto:        ProtoTLSTCP,
			Seq:          seq,
			TTL:          ttl,
			IssuedAt:     now.Unix(),
			TargetPubKey: pub,
			Endpoints:    []Endpoint{{Addr: netip.MustParseAddr("127.0.0.1"), Port: 8080, Priority: 10, Weight: 1}},
		}
		env, err := r.Sign(priv)
		if err != nil {
			t.Fatal(err)
		}
		return env.Raw
	}

	if _, updated, err := cache.Put(makeEnv(10, 300), now); err != nil || !updated {
		t.Fatalf("expected insert seq=10, got updated=%v err=%v", updated, err)
	}
	// Replay lower seq MUST fail.
	if _, _, err := cache.Put(makeEnv(9, 300), now); err == nil {
		t.Fatal("expected stale seq=9 replay rejection")
	}
	// Revoke with ttl=0 and higher seq MUST invalidate cache entry.
	if _, updated, err := cache.Put(makeEnv(11, 0), now); err != nil || !updated {
		t.Fatalf("expected revoke seq=11, got updated=%v err=%v", updated, err)
	}
	if _, _, ok := cache.Get(name, now); ok {
		t.Fatal("revoked record must not be returned from cache")
	}
}

func TestTLSPubkeyPinningAndMITMBreak(t *testing.T) {
	serverPub, serverPriv := genKey(t)
	wrongPub, _ := genKey(t)

	cert, err := BuildSelfSignedTLSCert(serverPriv, "api.test")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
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
	eps := []Endpoint{{Addr: ap.Addr(), Port: ap.Port(), Priority: 10, Weight: 100}}

	// Right pinned key MUST succeed.
	conn, _, err := HappyEyeballsDialPinned(eps, serverPub, 2*time.Second, 50*time.Millisecond)
	if err != nil {
		t.Fatalf("expected pinned TLS dial to succeed: %v", err)
	}
	_ = conn.Close()

	// Break-test: wrong pinned key MUST fail handshake!
	if conn, _, err := HappyEyeballsDialPinned(eps, wrongPub, 2*time.Second, 50*time.Millisecond); err == nil {
		_ = conn.Close()
		t.Fatal("MITM wrong-key TLS dial unexpectedly succeeded")
	}
}

func TestMultiNodeGossipResolveAndPetname(t *testing.T) {
	// Node B is the relay, Node A publishes to B, Client queries only B.
	nodeB, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer nodeB.Close()

	nodeA, err := NewNode("127.0.0.1:0", []string{nodeB.Addr()})
	if err != nil {
		t.Fatal(err)
	}
	defer nodeA.Close()

	stop := make(chan struct{})
	defer close(stop)
	go nodeB.Serve(stop)
	go nodeA.Serve(stop)

	pub, priv := genKey(t)
	fullName := fmt.Sprintf("api.%s", ZoneID(pub))
	rec := ServiceRecord{
		ZonePubKey:   pub,
		RootPubKey:   pub,
		FullName:     fullName,
		Proto:        ProtoTLSTCP,
		Seq:          1,
		TTL:          120,
		TargetPubKey: pub,
		Endpoints:    []Endpoint{{Addr: netip.MustParseAddr("127.0.0.1"), Port: 8443, Priority: 10, Weight: 100}},
	}
	env, err := rec.Sign(priv)
	if err != nil {
		t.Fatal(err)
	}
	nodeA.Store(env.Raw)
	time.Sleep(100 * time.Millisecond)

	// Petname expansion check.
	hostsFile := filepath.Join(t.TempDir(), "hosts")
	if err := os.WriteFile(hostsFile, []byte("api.casa "+fullName+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	pm, err := LoadPetnames(hostsFile)
	if err != nil {
		t.Fatal(err)
	}
	expanded := pm.Expand("ipvp://api.casa")
	if expanded != fullName {
		t.Fatalf("expected petname expansion %q, got %q", fullName, expanded)
	}

	got, _, err := ResolveName(expanded, []string{nodeB.Addr()}, 2*time.Second)
	if err != nil {
		t.Fatalf("resolve via relay nodeB failed: %v", err)
	}
	if got.FullName != fullName || len(got.Endpoints) != 1 || got.Endpoints[0].Port != 8443 {
		t.Fatalf("unexpected resolved record: %+v", got)
	}
}

func TestMulticastZeroConfigDiscovery(t *testing.T) {
	const testMcast = "239.255.73.57:17399"

	nodeA, err := NewNode("0.0.0.0:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer nodeA.Close()
	if err := nodeA.EnableMulticast(testMcast); err != nil {
		t.Skipf("multicast unavailable on this interface: %v", err)
	}

	nodeB, err := NewNode("0.0.0.0:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer nodeB.Close()
	if err := nodeB.EnableMulticast(testMcast); err != nil {
		t.Skipf("multicast unavailable on this interface: %v", err)
	}

	pub, priv := genKey(t)
	fullName := fmt.Sprintf("lan.%s", ZoneID(pub))
	rec := ServiceRecord{
		ZonePubKey:   pub,
		RootPubKey:   pub,
		FullName:     fullName,
		Proto:        ProtoTLSTCP,
		Seq:          1,
		TTL:          120,
		TargetPubKey: pub,
		Endpoints:    []Endpoint{{Addr: netip.MustParseAddr("127.0.0.1"), Port: 9443, Priority: 10, Weight: 100}},
	}
	env, err := rec.Sign(priv)
	if err != nil {
		t.Fatal(err)
	}
	nodeA.Store(env.Raw)

	stop := make(chan struct{})
	defer close(stop)
	go nodeA.Serve(stop)
	go nodeB.Serve(stop)
	go nodeA.ServeMulticast(stop)
	go nodeB.ServeMulticast(stop)

	time.Sleep(350 * time.Millisecond)

	// Resolve with ZERO --peers, purely over LAN multicast!
	got, _, err := ResolveName(fullName, nil, 2*time.Second, testMcast)
	if err != nil {
		t.Fatalf("zero-config multicast resolve failed: %v", err)
	}
	if got.FullName != fullName || len(got.Endpoints) != 1 || got.Endpoints[0].Port != 9443 {
		t.Fatalf("unexpected multicast-resolved record: %+v", got)
	}
}
