package main

import (
	"crypto/tls"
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
	// n1's only peer is its seed, which never answered: seeds come back from the
	// configuration and are not written to the state file.
	recs, peers, err := n2.LoadState(stateFile)
	if err != nil || recs != 1 || peers != 0 {
		t.Fatalf("expected (1,0,nil), got (%d,%d,%v)", recs, peers, err)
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
