package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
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

func TestDualStackHappyEyeballsFailover(t *testing.T) {
	serverPub, serverPriv := genKey(t)
	cert, err := BuildSelfSignedTLSCert(serverPriv, "dual.test")
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}

	// 1. Live IPv4 + closed IPv6 (equal priority -> IPv6 tried first, must fail over to IPv4).
	ln4, err := tls.Listen("tcp4", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln4.Close()
	go func() {
		for {
			c, err := ln4.Accept()
			if err != nil {
				return
			}
			_ = c.(*tls.Conn).Handshake()
			_ = c.Close()
		}
	}()

	// Grab a closed IPv6 port on loopback by binding and immediately closing.
	tmp6, err := tls.Listen("tcp6", "[::1]:0", tlsCfg)
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	closedV6 := netip.MustParseAddrPort(tmp6.Addr().String())
	_ = tmp6.Close()

	liveV4 := netip.MustParseAddrPort(ln4.Addr().String())
	epsFailover := []Endpoint{
		{Addr: liveV4.Addr(), Port: liveV4.Port(), Priority: 10, Weight: 100},
		{Addr: closedV6.Addr(), Port: closedV6.Port(), Priority: 10, Weight: 100},
	}

	start := time.Now()
	conn, chosen, err := HappyEyeballsDialPinned(epsFailover, serverPub, 2*time.Second, 100*time.Millisecond)
	if err != nil {
		t.Fatalf("failover dial failed: %v", err)
	}
	elapsed := time.Since(start)
	_ = conn.Close()
	if chosen.Family() != 4 {
		t.Fatalf("expected IPv4 failover, got v%d", chosen.Family())
	}
	t.Logf("IPv6 down -> IPv4 failover verified in %v (%s)", elapsed.Round(time.Millisecond), chosen.AddrPort())

	// 2. Both IPv6 and IPv4 live (equal priority -> IPv6 must win).
	ln6, err := tls.Listen("tcp6", "[::1]:0", tlsCfg)
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	defer ln6.Close()
	go func() {
		for {
			c, err := ln6.Accept()
			if err != nil {
				return
			}
			_ = c.(*tls.Conn).Handshake()
			_ = c.Close()
		}
	}()

	liveV6 := netip.MustParseAddrPort(ln6.Addr().String())
	epsBoth := []Endpoint{
		{Addr: liveV4.Addr(), Port: liveV4.Port(), Priority: 10, Weight: 100},
		{Addr: liveV6.Addr(), Port: liveV6.Port(), Priority: 10, Weight: 100},
	}
	conn2, chosen2, err := HappyEyeballsDialPinned(epsBoth, serverPub, 2*time.Second, 200*time.Millisecond)
	if err != nil {
		t.Fatalf("dual-stack live dial failed: %v", err)
	}
	_ = conn2.Close()
	if chosen2.Family() != 6 {
		t.Fatalf("expected IPv6 preferred when both live, got v%d", chosen2.Family())
	}
	t.Logf("Both live -> IPv6 preferred verified (%s)", chosen2.AddrPort())
}

func makeDNSQueryPkt(name string, qtype uint16) []byte {
	var pkt []byte
	pkt = append(pkt, 0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	pkt = append(pkt, encodeDNSName(name)...)
	pkt = append(pkt, byte(qtype>>8), byte(qtype), 0x00, 0x01)
	return pkt
}

func TestDNSBridgeA_AAAA_SRV_TXT(t *testing.T) {
	pub, _ := genKey(t)
	rec := ServiceRecord{
		ZonePubKey:   pub,
		RootPubKey:   pub,
		FullName:     "api." + ZoneID(pub),
		Proto:        ProtoTLSTCP,
		Seq:          1,
		TTL:          120,
		TargetPubKey: pub,
		Endpoints: []Endpoint{
			{Addr: netip.MustParseAddr("203.0.113.10"), Port: 8443, Priority: 10, Weight: 100},
			{Addr: netip.MustParseAddr("2001:db8::10"), Port: 8443, Priority: 10, Weight: 100},
		},
	}
	resolver := func(name string) (ServiceRecord, error) {
		return rec, nil
	}

	for _, tc := range []struct {
		name  string
		qtype uint16
		want  int
	}{
		{"api.casa.ipvp", dnsTypeA, 1},
		{"api.casa.ipvp", dnsTypeAAAA, 1},
		{"api.casa.ipvp", dnsTypeSRV, 2},
		{"api.casa.ipvp", dnsTypeTXT, 1},
	} {
		req := makeDNSQueryPkt(tc.name, tc.qtype)
		resp, err := HandleDNSQuery(req, resolver)
		if err != nil {
			t.Fatalf("qtype %d failed: %v", tc.qtype, err)
		}
		if resp[3]&0x0f != 0 {
			t.Fatalf("qtype %d expected NOERROR, got rcode=%d", tc.qtype, resp[3]&0x0f)
		}
		anCount := int(resp[6])<<8 | int(resp[7])
		if anCount != tc.want {
			t.Fatalf("qtype %d expected %d answers, got %d", tc.qtype, tc.want, anCount)
		}
	}

	// Non-.ipvp name returns NXDOMAIN.
	resp, err := HandleDNSQuery(makeDNSQueryPkt("example.com", dnsTypeA), resolver)
	if err != nil {
		t.Fatal(err)
	}
	if resp[3]&0x0f != 3 {
		t.Fatalf("expected NXDOMAIN for non-.ipvp, got rcode=%d", resp[3]&0x0f)
	}
}

func TestPinnedProxyEndToEndAndBreak(t *testing.T) {
	pub, priv := genKey(t)
	wrongPub, _ := genKey(t)
	fullName := "api." + ZoneID(pub)

	cert, err := BuildSelfSignedTLSCert(priv, fullName)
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

	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "ok:%s", r.URL.Path)
	})}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	ap := netip.MustParseAddrPort(ln.Addr().String())
	rec := ServiceRecord{
		ZonePubKey:   pub,
		RootPubKey:   pub,
		FullName:     fullName,
		Proto:        ProtoTLSTCP,
		Seq:          1,
		TTL:          120,
		TargetPubKey: pub,
		Endpoints:    []Endpoint{{Addr: ap.Addr(), Port: ap.Port(), Priority: 10, Weight: 100}},
	}

	h := NewPinnedProxyHandler(func(name string) (ServiceRecord, error) {
		if name == "bad" {
			r := rec
			r.TargetPubKey = wrongPub
			return r, nil
		}
		return rec, nil
	}, 2*time.Second, 50*time.Millisecond)

	// 1. Valid *.ipvp request -> 200 with TLS 1.3 pinned header.
	req := httptest.NewRequest(http.MethodGet, "http://api.casa.ipvp/ping", nil)
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, req)
	res := rw.Result()
	body, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK || string(body) != "ok:/ping" {
		t.Fatalf("expected 200 ok:/ping, got %d %q", res.StatusCode, string(body))
	}
	if res.Header.Get("X-IPVP-Pinned") != "tls1.3-ed25519" {
		t.Fatalf("missing X-IPVP-Pinned header: %v", res.Header)
	}

	// 2. Break-test: non-.ipvp host MUST be refused (403, never an open proxy).
	reqOpen := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	rwOpen := httptest.NewRecorder()
	h.ServeHTTP(rwOpen, reqOpen)
	if rwOpen.Result().StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for non-.ipvp target, got %d", rwOpen.Result().StatusCode)
	}

	// 3. Break-test: mismatched pinned pubkey MUST fail with 502.
	reqBad := httptest.NewRequest(http.MethodGet, "http://bad.ipvp/ping", nil)
	rwBad := httptest.NewRecorder()
	h.ServeHTTP(rwBad, reqBad)
	badBody, _ := io.ReadAll(rwBad.Result().Body)
	if rwBad.Result().StatusCode != http.StatusBadGateway || !strings.Contains(string(badBody), "pin failed") {
		t.Fatalf("expected 502 pin failed, got %d %q", rwBad.Result().StatusCode, string(badBody))
	}
}

func TestLiveRevocationGossipAndReplayBlock(t *testing.T) {
	// Topology: nodeA <-> nodeB <-> nodeC (nodeA only knows B, B knows C).
	nodeC, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer nodeC.Close()
	nodeB, err := NewNode("127.0.0.1:0", []string{nodeC.Addr()})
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
	go nodeC.Serve(stop)
	go nodeB.Serve(stop)
	go nodeA.Serve(stop)

	pub, priv := genKey(t)
	fullName := "rev." + ZoneID(pub)
	now := time.Now().Unix()

	makeEnv := func(seq uint64, ttl uint32) []byte {
		r := ServiceRecord{
			ZonePubKey:   pub,
			RootPubKey:   pub,
			FullName:     fullName,
			Proto:        ProtoTLSTCP,
			Seq:          seq,
			TTL:          ttl,
			IssuedAt:     now,
			TargetPubKey: pub,
			Endpoints:    []Endpoint{{Addr: netip.MustParseAddr("127.0.0.1"), Port: 8443, Priority: 10, Weight: 1}},
		}
		env, err := r.Sign(priv)
		if err != nil {
			t.Fatal(err)
		}
		return env.Raw
	}

	env1 := makeEnv(1, 300)
	nodeA.Store(env1)
	time.Sleep(120 * time.Millisecond)

	// Confirm nodeC resolved seq=1 via gossip A -> B -> C.
	if got, _, err := ResolveName(fullName, []string{nodeC.Addr()}, 1*time.Second); err != nil || got.Seq != 1 {
		t.Fatalf("expected nodeC to resolve seq=1 before revoke, got seq=%d err=%v", got.Seq, err)
	}

	// Publish signed REVOKE (seq=2, ttl=0) from nodeA -> must gossip to B -> C.
	nodeA.Store(makeEnv(2, 0))
	time.Sleep(120 * time.Millisecond)

	if _, _, err := ResolveName(fullName, []string{nodeC.Addr()}, 500*time.Millisecond); err == nil {
		t.Fatal("expected revoked record to be unavailable on nodeC")
	}

	// Replay old env1 (seq=1) directly into nodeC -> MUST be rejected.
	if _, _, err := nodeC.Cache.Put(env1, time.Now()); err == nil {
		t.Fatal("stale seq=1 replay resurrected a revoked record")
	}
}

func TestStatePersistenceReloadAndTamperSkip(t *testing.T) {
	stateFile := filepath.Join(t.TempDir(), "state.bin")
	n1, err := NewNode("127.0.0.1:0", []string{"127.0.0.1:17357"})
	if err != nil {
		t.Fatal(err)
	}
	defer n1.Close()

	pub, priv := genKey(t)
	fullName := "persist." + ZoneID(pub)
	rec := ServiceRecord{
		ZonePubKey:   pub,
		RootPubKey:   pub,
		FullName:     fullName,
		Proto:        ProtoTLSTCP,
		Seq:          7,
		TTL:          600,
		TargetPubKey: pub,
		Endpoints:    []Endpoint{{Addr: netip.MustParseAddr("127.0.0.1"), Port: 8443, Priority: 10, Weight: 1}},
	}
	env, err := rec.Sign(priv)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := n1.Cache.Put(env.Raw, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := n1.SaveState(stateFile); err != nil {
		t.Fatal(err)
	}

	// Reload into a brand-new node.
	n2, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer n2.Close()
	recs, peers, err := n2.LoadState(stateFile)
	if err != nil || recs != 1 || peers != 1 {
		t.Fatalf("expected (1,1,nil), got (%d,%d,%v)", recs, peers, err)
	}
	if got, _, ok := n2.Cache.Get(fullName, time.Now()); !ok || got.Seq != 7 {
		t.Fatalf("persisted record missing or wrong seq: ok=%v seq=%d", ok, got.Seq)
	}

	// Break-test: corrupt a byte in the saved magic header -> LoadState must reject it.
	raw, _ := os.ReadFile(stateFile)
	raw[0] ^= 0xff
	badFile := filepath.Join(t.TempDir(), "bad.bin")
	_ = os.WriteFile(badFile, raw, 0600)
	if _, _, err := n2.LoadState(badFile); err == nil {
		t.Fatal("expected invalid state magic error")
	}
}

func TestNodeRateLimit(t *testing.T) {
	lim := newIPRateLimiter(1, 2)
	now := time.Now()
	if !lim.Allow("10.0.0.1", now) {
		t.Fatal("expected 1st packet in burst of 2 to pass")
	}
	if !lim.Allow("10.0.0.1", now) {
		t.Fatal("expected 2nd packet in burst of 2 to pass")
	}
	if lim.Allow("10.0.0.1", now) {
		t.Fatal("expected 3rd immediate packet from same IP to be rate-limited")
	}
	// Different IP has its own bucket.
	if !lim.Allow("10.0.0.2", now) {
		t.Fatal("expected separate IP bucket to pass")
	}
	// After 1s refill, 1 token should be available again.
	if !lim.Allow("10.0.0.1", now.Add(time.Second)) {
		t.Fatal("expected token refill after 1s")
	}
}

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
	if removed := cache.Prune(now); removed != 1 {
		t.Fatalf("expected 1 pruned expired record, got %d", removed)
	}
	if len(cache.AllActive(now)) != 1 {
		t.Fatalf("expected 1 active record after prune")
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

	// 7. Live ServeDNSBridge UDP query round-trip
	dnsStop := make(chan struct{})
	dnsDone := make(chan error, 1)
	go func() {
		dnsDone <- ServeDNSBridge("127.0.0.1:15353", []string{n2.Addr()}, "", hf, time.Second, dnsStop)
	}()
	time.Sleep(100 * time.Millisecond)
	c, err := net.DialTimeout("udp", "127.0.0.1:15353", time.Second)
	if err == nil {
		_ = c.SetDeadline(time.Now().Add(time.Second))
		_, _ = c.Write(makeDNSQueryPkt("ann."+ZoneID(pub)+".ipvp", dnsTypeA))
		buf := make([]byte, 512)
		nr, rerr := c.Read(buf)
		_ = c.Close()
		if rerr != nil || nr < 12 || (buf[3]&0x0f) != 0 {
			t.Fatalf("live DNS bridge query failed: nr=%d err=%v", nr, rerr)
		}
	}
	close(dnsStop)
	<-dnsDone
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
		env, err := d.Sign(priv)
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

func TestAntiAmplificationTokenAndPongNonce(t *testing.T) {
	node, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	node.RequireToken = true
	defer node.Close()

	stop := make(chan struct{})
	defer close(stop)
	go node.Serve(stop)

	pub, priv := genKey(t)
	fullName := "tok." + ZoneID(pub)
	rec := ServiceRecord{
		ZonePubKey:   pub,
		RootPubKey:   pub,
		FullName:     fullName,
		Proto:        ProtoTLSTCP,
		Seq:          1,
		TTL:          300,
		TargetPubKey: pub,
		Endpoints:    []Endpoint{{Addr: netip.MustParseAddr("127.0.0.1"), Port: 8443, Priority: 10, Weight: 1}},
	}
	env, _ := rec.Sign(priv)
	_, _, _ = node.Cache.Put(env.Raw, time.Now())

	// ResolveName MUST transparently complete the stateless MsgChallenge token handshake.
	got, _, err := ResolveName(fullName, []string{node.Addr()}, 2*time.Second)
	if err != nil {
		t.Fatalf("token-protected ResolveName failed: %v", err)
	}
	if got.FullName != fullName {
		t.Fatalf("unexpected resolved name: %s", got.FullName)
	}

	// Break-test: unsolicited PONG with unknown nonce MUST NOT add peer.
	unsolicited, _ := MakePongFrame(55555, []byte{1, 2, 3, 4, 5, 6, 7, 8})
	sender, _ := NewNode("127.0.0.1:0", nil)
	defer sender.Close()
	naddr, _ := net.ResolveUDPAddr("udp", node.Addr())
	_, _ = sender.Conn.WriteToUDP(unsolicited, naddr)
	time.Sleep(60 * time.Millisecond)
	if len(node.Peers()) != 0 {
		t.Fatalf("unsolicited PONG polluted peer table: %v", node.Peers())
	}

	// Legitimate SendPing -> PONG MUST add peer.
	sender2, _ := NewNode("127.0.0.1:0", nil)
	defer sender2.Close()
	go sender2.Serve(stop)
	s2addr, _ := net.ResolveUDPAddr("udp", sender2.Addr())
	if err := node.SendPing(s2addr); err != nil {
		t.Fatal(err)
	}
	time.Sleep(80 * time.Millisecond)
	if len(node.Peers()) != 1 {
		t.Fatalf("expected 1 verified peer after SendPing/PONG, got %d", len(node.Peers()))
	}
}

func TestPinnedProxyConnectTunnel(t *testing.T) {
	pub, priv := genKey(t)
	fullName := "tun." + ZoneID(pub)
	cert, err := BuildSelfSignedTLSCert(priv, fullName)
	if err != nil {
		t.Fatal(err)
	}
	backendLn, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer backendLn.Close()
	go func() {
		c, err := backendLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 64)
		nr, _ := c.Read(buf)
		_, _ = c.Write([]byte("echo:" + string(buf[:nr])))
	}()

	ap := netip.MustParseAddrPort(backendLn.Addr().String())
	rec := ServiceRecord{
		ZonePubKey:   pub,
		RootPubKey:   pub,
		FullName:     fullName,
		Proto:        ProtoTLSTCP,
		Seq:          1,
		TTL:          300,
		TargetPubKey: pub,
		Endpoints:    []Endpoint{{Addr: ap.Addr(), Port: ap.Port(), Priority: 10, Weight: 1}},
	}

	proxyLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()
	psrv := &http.Server{Handler: NewPinnedProxyHandler(func(string) (ServiceRecord, error) {
		return rec, nil
	}, 2*time.Second, 50*time.Millisecond)}
	go func() { _ = psrv.Serve(proxyLn) }()
	defer psrv.Close()

	conn, err := net.DialTimeout("tcp", proxyLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(conn, "CONNECT tun.ipvp:443 HTTP/1.1\r\nHost: tun.ipvp:443\r\n\r\n")
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil || !strings.Contains(status, "200 Connection Established") {
		t.Fatalf("unexpected CONNECT status: %q err=%v", status, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil || line == "\r\n" {
			break
		}
	}
	_, _ = io.WriteString(conn, "ping-tunnel")
	out := make([]byte, 64)
	nr, err := br.Read(out)
	if err != nil || string(out[:nr]) != "echo:ping-tunnel" {
		t.Fatalf("unexpected tunnel echo: %q err=%v", string(out[:nr]), err)
	}
}

func TestNodeStatsAndMultiHopCLIHelper(t *testing.T) {
	rootPub, rootPriv := genKey(t)
	deptPub, deptPriv := genKey(t)
	appPub, _ := genKey(t)

	dir := t.TempDir()
	del1, _ := (Delegation{ParentPubKey: rootPub, ChildLabel: "dept", ChildPubKey: deptPub, Seq: 1, TTL: 3600}).Sign(rootPriv)
	del2, _ := (Delegation{ParentPubKey: deptPub, ChildLabel: "app", ChildPubKey: appPub, Seq: 1, TTL: 3600}).Sign(deptPriv)
	f1 := filepath.Join(dir, "d1.del")
	f2 := filepath.Join(dir, "d2.del")
	_ = os.WriteFile(f1, del1.Raw, 0644)
	_ = os.WriteFile(f2, del2.Raw, 0644)

	name, gotRoot, chain, err := buildNameAndChain("api", appPub, f1+","+f2, "dept,app", hex.EncodeToString(rootPub))
	if err != nil {
		t.Fatalf("buildNameAndChain 2-hop failed: %v", err)
	}
	want := "api.app.dept." + ZoneID(rootPub)
	if name != want || !gotRoot.Equal(rootPub) || len(chain) != 2 {
		t.Fatalf("unexpected result: name=%q want=%q chain=%d", name, want, len(chain))
	}
	if _, _, _, err := buildNameAndChain("api", appPub, f1+","+f2, "onlyone", hex.EncodeToString(rootPub)); err == nil {
		t.Fatal("expected mismatch error when delegation count != label count")
	}

	// Verify atomic stats counters update on valid store, invalid frame, challenge, and rejected PONG.
	node, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	node.RequireToken = true
	defer node.Close()
	stop := make(chan struct{})
	defer close(stop)
	go node.Serve(stop)

	sender, _ := NewNode("127.0.0.1:0", nil)
	defer sender.Close()
	naddr, _ := net.ResolveUDPAddr("udp", node.Addr())

	// Garbage frame -> invalid_frames
	_, _ = sender.Conn.WriteToUDP([]byte("GARBAGE"), naddr)
	// Unsolicited PONG -> pongs_rejected
	unsol, _ := MakePongFrame(50000, []byte{9, 9, 9, 9, 9, 9, 9, 9})
	_, _ = sender.Conn.WriteToUDP(unsol, naddr)
	// Valid record stored -> records_stored
	rec := ServiceRecord{
		ZonePubKey:   rootPub,
		RootPubKey:   rootPub,
		FullName:     "st." + ZoneID(rootPub),
		Proto:        ProtoTLSTCP,
		Seq:          1,
		TTL:          300,
		TargetPubKey: rootPub,
		Endpoints:    []Endpoint{{Addr: netip.MustParseAddr("127.0.0.1"), Port: 8443, Priority: 10, Weight: 1}},
	}
	env, _ := rec.Sign(rootPriv)
	_ = sender.SendFrame(naddr, Frame{Type: MsgStore, Payload: env.Raw})
	// Resolve with token challenge -> challenges_sent
	_, _, err = ResolveName("st."+ZoneID(rootPub), []string{node.Addr()}, time.Second)
	if err != nil {
		t.Fatalf("resolve failed: %v", err)
	}
	time.Sleep(50 * time.Millisecond)

	s := node.Stats()
	if s.InvalidFrames < 1 || s.PongsRejected < 1 || s.RecordsStored != 1 || s.ChallengesSent < 1 || s.CacheActive != 1 {
		t.Fatalf("unexpected node stats: %+v", s)
	}
}

func TestKademliaRoutingTableAndFindNode(t *testing.T) {
	var self [32]byte
	rt := NewRoutingTable(self, 512)

	// BucketIndex edge cases
	if BucketIndex(self, self) != -1 {
		t.Fatal("expected -1 for equal IDs")
	}
	var far, near [32]byte
	far[0] = 0x80
	near[31] = 0x01
	if BucketIndex(self, far) != 255 || BucketIndex(self, near) != 0 {
		t.Fatalf("unexpected BucketIndex: far=%d near=%d", BucketIndex(self, far), BucketIndex(self, near))
	}

	// Insert multiple peers, verify dedup + Closest ordering.
	a1 := mustUDP("127.0.0.1:41001")
	a2 := mustUDP("127.0.0.1:41002")
	a3 := mustUDP("127.0.0.1:41003")
	if !rt.Insert(a1) || !rt.Insert(a2) || !rt.Insert(a3) {
		t.Fatal("expected initial inserts to return true")
	}
	if rt.Insert(a1) {
		t.Fatal("expected duplicate insert to return false (promote only)")
	}
	if rt.Len() != 3 {
		t.Fatalf("expected 3 peers in routing table, got %d", rt.Len())
	}
	closest := rt.Closest(PeerID(a2), 1)
	if len(closest) != 1 || closest[0].String() != a2.String() {
		t.Fatalf("expected a2 as closest to its own ID, got %v", closest)
	}

	// Live MsgFindNode -> MsgNodeResp over UDP.
	relay, err := NewNode("127.0.0.1:0", []string{a1.String(), a2.String(), a3.String()})
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	stop := make(chan struct{})
	defer close(stop)
	go relay.Serve(stop)

	c, err := net.DialTimeout("udp", relay.Addr(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(time.Second))
	target := PeerID(a2)
	req, _ := EncodeFrame(Frame{Type: MsgFindNode, Payload: target[:]})
	_, _ = c.Write(req)

	buf := make([]byte, MaxDatagram)
	nr, err := c.Read(buf)
	if err != nil {
		t.Fatalf("FIND_NODE read failed: %v", err)
	}
	resp, err := DecodeFrame(buf[:nr])
	if err != nil || resp.Type != MsgNodeResp {
		t.Fatalf("expected MsgNodeResp, got err=%v type=%d", err, resp.Type)
	}
	fields, err := decodeTLVs(resp.Payload)
	if err != nil || len(fields) != 3 {
		t.Fatalf("expected 3 peer referrals in NODE_RESP, got %d err=%v", len(fields), err)
	}
}

func TestInstallResolverRenderApplyRevert(t *testing.T) {
	macCfg, err := BuildResolverConfig("darwin", "127.0.0.1:5353")
	if err != nil {
		t.Fatal(err)
	}
	if macCfg.Path != "/etc/resolver/ipvp" ||
		!strings.Contains(macCfg.Content, "nameserver 127.0.0.1") ||
		!strings.Contains(macCfg.Content, "port 5353") {
		t.Fatalf("unexpected darwin config: %+v", macCfg)
	}

	linCfg, err := BuildResolverConfig("linux", "0.0.0.0:5353")
	if err != nil {
		t.Fatal(err)
	}
	if linCfg.Path != "/etc/systemd/resolved.conf.d/ipvp.conf" ||
		!strings.Contains(linCfg.Content, "DNS=127.0.0.1:5353") ||
		!strings.Contains(linCfg.Content, "Domains=~ipvp") {
		t.Fatalf("unexpected linux config: %+v", linCfg)
	}

	if _, err := BuildResolverConfig("windows", "127.0.0.1:5353"); err == nil {
		t.Fatal("expected unsupported OS error")
	}

	tmpPath := filepath.Join(t.TempDir(), "nested", "ipvp")
	if err := ApplyResolverConfig(macCfg, tmpPath); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(tmpPath)
	if err != nil || string(b) != macCfg.Content {
		t.Fatalf("written file mismatch: err=%v content=%q", err, string(b))
	}
	if err := RevertResolverConfig(macCfg, tmpPath); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(tmpPath); !os.IsNotExist(err) {
		t.Fatalf("expected reverted file to be deleted")
	}
	// Idempotent second revert.
	if err := RevertResolverConfig(macCfg, tmpPath); err != nil {
		t.Fatalf("expected idempotent revert, got: %v", err)
	}
}

func TestMulticast6ZeroConfigDiscovery(t *testing.T) {
	const testMcast6 = "[ff02::7357]:17398"

	nodeA, err := NewNode("[::]:0", nil)
	if err != nil {
		t.Skipf("IPv6 UDP unavailable: %v", err)
	}
	defer nodeA.Close()
	if err := nodeA.EnableMulticast6(testMcast6); err != nil {
		t.Skipf("IPv6 multicast unavailable on this host: %v", err)
	}
	nodeB, err := NewNode("[::]:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer nodeB.Close()
	if err := nodeB.EnableMulticast6(testMcast6); err != nil {
		t.Skipf("IPv6 multicast unavailable on this host: %v", err)
	}

	stop := make(chan struct{})
	defer close(stop)
	go nodeA.Serve(stop)
	go nodeB.Serve(stop)
	go nodeA.ServeMulticast6(stop)
	go nodeB.ServeMulticast6(stop)
	time.Sleep(300 * time.Millisecond)
	t.Logf("IPv6 multicast loop started cleanly (nodeA peers=%d, nodeB peers=%d)", len(nodeA.Peers()), len(nodeB.Peers()))
}

func TestQUICPinnedDialRotationAndMITMBreak(t *testing.T) {
	pub, priv := genKey(t)
	oldPub, _ := genKey(t)
	wrongPub, _ := genKey(t)

	ln, err := ListenQUICPinned("127.0.0.1:0", priv, "quic.ipvp")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	go func() {
		for {
			conn, err := ln.Accept(ctx)
			if err != nil {
				return
			}
			go func() {
				stream, err := conn.AcceptStream(ctx)
				if err != nil {
					return
				}
				buf := make([]byte, 64)
				nr, _ := stream.Read(buf)
				_, _ = stream.Write([]byte("quic-ok:" + string(buf[:nr])))
				_ = stream.Close()
			}()
		}
	}()

	ap := netip.MustParseAddrPort(ln.Addr().String())
	eps := []Endpoint{{Addr: ap.Addr(), Port: ap.Port(), Priority: 10, Weight: 100}}

	// 1. Direct pinned QUIC dial + stream round-trip.
	conn, ep, err := HappyEyeballsDialQUICPinned(ctx, eps, pub, 100*time.Millisecond)
	if err != nil {
		t.Fatalf("QUIC pinned dial failed: %v", err)
	}
	defer conn.CloseWithError(0, "done")
	if ep.Family() != 4 {
		t.Fatalf("expected v4 endpoint, got v%d", ep.Family())
	}
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = stream.Write([]byte("hello"))
	_ = stream.Close()
	resp, err := io.ReadAll(stream)
	if err != nil || string(resp) != "quic-ok:hello" {
		t.Fatalf("unexpected QUIC echo: %q err=%v", string(resp), err)
	}

	// 2. Dual-key rotation: client pins oldPub + pub (next) -> MUST succeed.
	rotConn, _, err := HappyEyeballsDialQUICPinned(ctx, eps, oldPub, 100*time.Millisecond, pub)
	if err != nil {
		t.Fatalf("QUIC dual-key rotation dial failed: %v", err)
	}
	_ = rotConn.CloseWithError(0, "done")

	// 3. Break-test: wrong pinned key (MITM) -> MUST fail handshake.
	badCtx, badCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer badCancel()
	if badConn, _, err := HappyEyeballsDialQUICPinned(badCtx, eps, wrongPub, 50*time.Millisecond); err == nil {
		_ = badConn.CloseWithError(0, "unexpected")
		t.Fatal("QUIC MITM wrong-key dial unexpectedly succeeded")
	}
}

func TestNetKeySilentDropReplayAndBlindDHT(t *testing.T) {
	keyA, err := GenerateNetKey()
	if err != nil {
		t.Fatal(err)
	}
	keyB, err := GenerateNetKey()
	if err != nil {
		t.Fatal(err)
	}
	ncA, err := NewNetCipher(keyA)
	if err != nil {
		t.Fatal(err)
	}
	ncB, err := NewNetCipher(keyB)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Pairing URI round-trip + distinct NetIDs + blinded name hashes.
	parsed, err := ParseNetKey(ncA.PairingURI())
	if err != nil || len(parsed) != NetKeySize {
		t.Fatalf("ParseNetKey URI failed: %v", err)
	}
	if ncA.NetID() == ncB.NetID() {
		t.Fatal("distinct net keys must produce distinct net IDs")
	}
	if ncA.BlindNameHash("api.casa") == ncB.BlindNameHash("api.casa") {
		t.Fatal("distinct net keys must blind the same name differently")
	}
	if ncA.BlindNameHash("api.casa") == NameHash("api.casa") {
		t.Fatal("blinded hash must differ from plain SHA-256")
	}

	// 2. Seal / Open + tamper + stale timestamp replay rejection.
	now := time.Now()
	sealed, err := ncA.Seal([]byte("secret-frame"), now)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := ncA.Open(sealed, now)
	if err != nil || string(opened) != "secret-frame" {
		t.Fatalf("expected secret-frame, got %q err=%v", string(opened), err)
	}
	if _, err := ncB.Open(sealed, now); err == nil {
		t.Fatal("wrong net_key unexpectedly decrypted packet")
	}
	tampered := append([]byte(nil), sealed...)
	tampered[len(tampered)-1] ^= 0x01
	if _, err := ncA.Open(tampered, now); err == nil {
		t.Fatal("tampered GCM tag unexpectedly passed")
	}
	if _, err := ncA.Open(sealed, now.Add((NetMaxSkewSec+5)*time.Second)); err == nil {
		t.Fatal("replayed packet outside timestamp window unexpectedly passed")
	}

	// 3. Live fail-closed nodes: outsider (plaintext & wrong key) gets SILENT DROP; valid net_key resolves!
	nodeA1, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	nodeA1.SetNetCipher(ncA)
	defer nodeA1.Close()

	nodeA2, err := NewNode("127.0.0.1:0", []string{nodeA1.Addr()})
	if err != nil {
		t.Fatal(err)
	}
	nodeA2.SetNetCipher(ncA)
	defer nodeA2.Close()

	stop := make(chan struct{})
	defer close(stop)
	go nodeA1.Serve(stop)
	go nodeA2.Serve(stop)

	pub, priv := genKey(t)
	fullName := "priv." + ZoneID(pub)
	rec := ServiceRecord{
		ZonePubKey:   pub,
		RootPubKey:   pub,
		FullName:     fullName,
		Proto:        ProtoTLSTCP,
		Seq:          1,
		TTL:          300,
		TargetPubKey: pub,
		Endpoints:    []Endpoint{{Addr: netip.MustParseAddr("127.0.0.1"), Port: 8443, Priority: 10, Weight: 1}},
	}
	env, _ := rec.Sign(priv)
	nodeA2.Store(env.Raw)
	time.Sleep(120 * time.Millisecond)

	// Plaintext resolver (no net_key) MUST fail (silent drop).
	if _, _, err := ResolveNameWithCipher(fullName, []string{nodeA1.Addr()}, 250*time.Millisecond, "", nil); err == nil {
		t.Fatal("plaintext outsider unexpectedly resolved private net record")
	}
	// Wrong net_key resolver MUST fail (silent drop).
	if _, _, err := ResolveNameWithCipher(fullName, []string{nodeA1.Addr()}, 250*time.Millisecond, "", ncB); err == nil {
		t.Fatal("wrong-key outsider unexpectedly resolved private net record")
	}
	// Authorized net_key resolver MUST succeed!
	got, _, err := ResolveNameWithCipher(fullName, []string{nodeA1.Addr()}, 1*time.Second, "", ncA)
	if err != nil || got.FullName != fullName {
		t.Fatalf("authorized net_key resolve failed: %v", err)
	}
	if nodeA1.Stats().NetDropped < 2 {
		t.Fatalf("expected at least 2 silently dropped unauthorized packets, got %d", nodeA1.Stats().NetDropped)
	}
}

func TestKeyAndNetCipherLoaders(t *testing.T) {
	// Empty path returns nil cipher (public mode).
	if got := mustLoadNetCipher(""); got != nil {
		t.Fatal("expected nil NetCipher for empty path")
	}

	dir := t.TempDir()
	// Valid Ed25519 key round-trip through mustLoadKey.
	pub, priv := genKey(t)
	keyPath := filepath.Join(dir, "svc.key")
	if err := os.WriteFile(keyPath, []byte(hex.EncodeToString(priv)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	loaded := mustLoadKey(keyPath)
	if !loaded.Public().(ed25519.PublicKey).Equal(pub) {
		t.Fatal("loaded key pubkey mismatch")
	}

	// Valid net_key round-trip through mustLoadNetCipher.
	nk, err := GenerateNetKey()
	if err != nil {
		t.Fatal(err)
	}
	nkPath := filepath.Join(dir, "mesh.netkey")
	if err := os.WriteFile(nkPath, []byte(hex.EncodeToString(nk)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	nc := mustLoadNetCipher(nkPath)
	if nc == nil || nc.NetID() == "" {
		t.Fatal("expected valid loaded NetCipher")
	}
}

func TestAuditHighPriorityFixes(t *testing.T) {
	// 1. Concurrent SaveState calls must not race on a shared fixed .tmp path.
	n, err := NewNode("127.0.0.1:0", []string{"127.0.0.1:17357"})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	stateFile := filepath.Join(t.TempDir(), "state.bin")
	errCh := make(chan error, 8)
	for range 8 {
		go func() {
			errCh <- n.SaveState(stateFile)
		}()
	}
	for range 8 {
		if err := <-errCh; err != nil {
			t.Fatalf("concurrent SaveState failed: %v", err)
		}
	}

	// 2. StoreErr must surface invalid envelope errors instead of swallowing them.
	if err := n.StoreErr([]byte("not-an-envelope")); err == nil {
		t.Fatal("expected StoreErr to return error for invalid envelope")
	}

	// 3. Unicast MsgPing must NOT admit the sender before PONG nonce or signed record verification.
	stop := make(chan struct{})
	defer close(stop)
	target, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go target.Serve(stop)

	attacker, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer attacker.Close()
	taddr, _ := net.ResolveUDPAddr("udp", target.Addr())
	if err := attacker.SendPing(taddr); err != nil {
		t.Fatal(err)
	}
	time.Sleep(80 * time.Millisecond)
	if len(target.Peers()) != 0 {
		t.Fatalf("unicast MsgPing admitted unverified peer: %v", target.Peers())
	}
}

func TestDXAliasUpsert(t *testing.T) {
	hf := filepath.Join(t.TempDir(), "hosts")
	if err := UpsertPetname(hf, "api.casa", "api.zone1"); err != nil {
		t.Fatal(err)
	}
	if err := UpsertPetname(hf, "db.casa", "db.zone1"); err != nil {
		t.Fatal(err)
	}
	// Updating existing alias replaces it instead of duplicating.
	if err := UpsertPetname(hf, "api.casa", "api.zone2"); err != nil {
		t.Fatal(err)
	}
	pm, err := LoadPetnames(hf)
	if err != nil {
		t.Fatal(err)
	}
	if len(pm) != 2 || pm.Expand("api.casa") != "api.zone2" || pm.Expand("db.casa") != "db.zone1" {
		t.Fatalf("unexpected petnames after upsert: %+v", pm)
	}
	if err := UpsertPetname(hf, "bad alias", "api.zone1"); err == nil {
		t.Fatal("expected whitespace error in alias")
	}
}

func TestWellKnownPortsRegistry(t *testing.T) {
	seen := make(map[uint16]string)
	for _, s := range WellKnownServices {
		if s.Port == 0 || s.Port < 1024 || s.Port == 5353 || s.Port == 7350 {
			t.Fatalf("port %d for %q conflicts with reserved/system range", s.Port, s.Name)
		}
		if prev, dup := seen[s.Port]; dup {
			t.Fatalf("duplicate preferred port %d for %q and %q", s.Port, prev, s.Name)
		}
		seen[s.Port] = s.Name
	}
	api, ok := PreferredService("API")
	if !ok || api.Port != 7361 || api.Proto != ProtoTLSTCP {
		t.Fatalf("unexpected preferred service for API: %+v ok=%v", api, ok)
	}
	media, ok := PreferredService("media")
	if !ok || media.Proto != ProtoQUIC {
		t.Fatalf("expected QUIC default for media, got %+v ok=%v", media, ok)
	}
	if _, ok := PreferredService("custom-unknown"); ok {
		t.Fatal("expected unknown service not to match registry")
	}
}

func TestClientConfigRoundTrip(t *testing.T) {
	cfg := DefaultClientConfig()
	if cfg.Proxy != "127.0.0.1:7380" || cfg.Metrics != "127.0.0.1:7358" || cfg.DNS != "127.0.0.1:5354" {
		t.Fatalf("default config ports not aligned with ports.go: %+v", cfg)
	}
	cfg.NetKey = "/tmp/mesh.netkey"
	cfg.StrictToken = true
	cfg.Mcast6 = true
	cfg.Peers = "192.0.2.1:7357"

	p := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(p, []byte(FormatClientConfig(cfg)), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := LoadClientConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	if !got.StrictToken || !got.Mcast6 || got.NetKey != cfg.NetKey || got.Peers != cfg.Peers {
		t.Fatalf("config round-trip mismatch: got=%+v want=%+v", got, cfg)
	}
}

func TestTermColorRespectsNoColor(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	if colorEnabled() {
		t.Fatal("expected colorEnabled() to be false when NO_COLOR is set")
	}
	if got := cGreen("ok"); got != "ok" {
		t.Fatalf("expected plain text when NO_COLOR=1, got %q", got)
	}
	for _, s := range []string{cBold("b"), cDim("d"), cCyan("c"), cYellow("y"), cRed("r")} {
		if len(s) != 1 {
			t.Fatalf("expected plain 1-char text when NO_COLOR=1, got %q", s)
		}
	}
	printSection("test")
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "dumb")
	if colorEnabled() {
		t.Fatal("expected colorEnabled() to be false when TERM=dumb")
	}
}
