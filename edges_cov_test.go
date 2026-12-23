package main

import (
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestValidationAndStateCorruptionEdges(t *testing.T) {
	pub, priv := genKey(t)
	zoneID := ZoneID(pub)
	now := time.Now()

	// ProtoName / ParseProto all cases
	for _, p := range []byte{ProtoTCP, ProtoUDP, ProtoQUIC, ProtoTLSTCP} {
		name := ProtoName(p)
		got, err := ParseProto(name)
		if err != nil || got != p {
			t.Fatalf("roundtrip proto %d -> %q -> %d (err=%v)", p, name, got, err)
		}
	}
	if _, err := ParseProto("bogus"); err == nil {
		t.Fatal("expected error for invalid proto")
	}
	if ProtoName(255) == "" {
		t.Fatal("expected non-empty fallback proto name")
	}

	// isValidLabel edges
	for _, bad := range []string{"", "-abc", "abc-", "a_b", "UPPER", string(make([]byte, 64))} {
		if isValidLabel(bad) {
			t.Fatalf("expected invalid label %q", bad)
		}
	}
	if !isValidLabel("api-v1") {
		t.Fatal("expected valid label")
	}

	// ServiceRecord bounds errors
	base := ServiceRecord{
		ZonePubKey:   pub,
		RootPubKey:   pub,
		FullName:     "api." + zoneID,
		Proto:        ProtoTLSTCP,
		Seq:          1,
		IssuedAt:     now.Unix(),
		TTL:          300,
		TargetPubKey: pub,
		Endpoints:    []Endpoint{{Addr: netip.MustParseAddr("127.0.0.1"), Port: 7361}},
	}
	// Expired
	exp := base
	exp.IssuedAt = now.Add(-10 * time.Minute).Unix()
	exp.TTL = 60
	if !exp.IsExpired(now) {
		t.Fatal("expected record to be expired")
	}
	// Bad TTL
	badTTL := base
	badTTL.TTL = MaxTTLSeconds + 1
	if err := validateServiceRecordBounds(badTTL); err == nil {
		t.Fatal("expected error for TTL > MaxTTLSeconds")
	}
	// Future IssuedAt skew
	badSkew := base
	badSkew.IssuedAt = now.Add(time.Hour).Unix()
	if err := validateServiceRecordBounds(badSkew); err == nil {
		t.Fatal("expected error for excessive future IssuedAt")
	}
	// Too many endpoints
	tooMany := base
	tooMany.Endpoints = make([]Endpoint, MaxEndpoints+1)
	for i := range tooMany.Endpoints {
		tooMany.Endpoints[i] = Endpoint{Addr: netip.MustParseAddr("127.0.0.1"), Port: uint16(7000 + i)}
	}
	if err := validateServiceRecordBounds(tooMany); err == nil {
		t.Fatal("expected error for > MaxEndpoints")
	}
	// Bad endpoint port 0
	badPort := base
	badPort.Endpoints = []Endpoint{{Addr: netip.MustParseAddr("127.0.0.1"), Port: 0}}
	if err := validateServiceRecordBounds(badPort); err == nil {
		t.Fatal("expected error for endpoint port 0")
	}
	// Bad delegation label
	badDel := Delegation{
		ParentPubKey: pub,
		ChildLabel:   "INVALID_LABEL",
		ChildPubKey:  pub,
		Seq:          1,
		TTL:          300,
		IssuedAt:     now.Unix(),
	}
	if envBad, err := badDel.Sign(priv); err == nil {
		if _, verr := VerifyAndDecodeDelegation(envBad.Raw); verr == nil {
			t.Fatal("expected verify error for delegation with invalid label")
		}
	}
	// Delegation TTL cap
	badDel.ChildLabel = "ok"
	badDel.TTL = MaxTTLSeconds + 1
	if envBadTTL, err := badDel.Sign(priv); err == nil {
		if _, verr := VerifyAndDecodeDelegation(envBadTTL.Raw); verr == nil {
			t.Fatal("expected verify error for delegation with excessive TTL")
		}
	}

	// Sign valid record with invalid raw bytes to hit VerifyAndDecodeServiceRecord error paths
	if _, err := VerifyAndDecodeServiceRecord([]byte("short")); err == nil {
		t.Fatal("expected error on truncated record")
	}
	if _, err := VerifyAndDecodeDelegation([]byte("short")); err == nil {
		t.Fatal("expected error on truncated delegation")
	}
	// Wrong envelope kind
	env, err := base.Sign(priv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAndDecodeDelegation(env.Raw); err == nil {
		t.Fatal("expected error decoding ServiceRecord as Delegation")
	}

	// State persistence corrupt file edge cases
	dir := t.TempDir()
	node, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	for name, content := range map[string][]byte{
		"short.bin": []byte("IP"),
		"magic.bin": []byte("BADM\x01\x00\x00\x00\x00\x00\x00\x00"),
		"ver.bin":   []byte("IPVS\x99\x00\x00\x00\x00\x00\x00\x00"),
		"trunc.bin": []byte("IPVS\x01\x00\x00\x00\x05\x00\x00\x00"),
	} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, content, 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := node.LoadState(p); err == nil {
			t.Fatalf("expected error loading corrupt state %s", name)
		}
	}
	// Non-existent state returns 0, 0, nil
	if r, p, err := node.LoadState(filepath.Join(dir, "missing.bin")); err != nil || r != 0 || p != 0 {
		t.Fatalf("expected 0,0,nil for missing state, got %d,%d,%v", r, p, err)
	}
	// Zone revocation negative cases
	if _, err := VerifyAndDecodeZoneRevocation([]byte("short")); err == nil {
		t.Fatal("expected error on truncated zone revocation")
	}
	if _, err := VerifyAndDecodeZoneRevocation(env.Raw); err == nil {
		t.Fatal("expected error on wrong envelope kind for zone revocation")
	}
	zr := ZoneRevocation{
		ParentPubKey: pub,
		ChildLabel:   "BAD_LABEL!",
		Seq:          1,
		IssuedAt:     now.Unix(),
	}
	if envZR, err := zr.Sign(priv); err == nil {
		if _, verr := VerifyAndDecodeZoneRevocation(envZR.Raw); verr == nil {
			t.Fatal("expected verify error for zone revocation with invalid label")
		}
	}
}

func TestMainDispatchAndHelperEdges(t *testing.T) {
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "k.key")
	nkFile := filepath.Join(dir, "n.netkey")
	hostsFile := filepath.Join(dir, "hosts")
	delFile := filepath.Join(dir, "d.del")

	origArgs := os.Args
	defer func() { os.Args = origArgs }()

	os.Args = []string{"ipvp", "keygen", "--out", keyFile}
	main()
	os.Args = []string{"ipvp", "netkey", "--out", nkFile, "--print-uri"}
	main()
	os.Args = []string{"ipvp", "init", "--dir", filepath.Join(dir, "cfgdir"), "--private"}
	main()
	os.Args = []string{"ipvp", "alias", "--hosts", hostsFile, "web", "web.aaaaaaaaaaaaaaaa"}
	main()
	os.Args = []string{"ipvp", "alias", "--hosts", hostsFile, "--list"}
	main()
	os.Args = []string{"ipvp", "qr", "--net-key", nkFile}
	main()
	os.Args = []string{"ipvp", "export-caddy", "--domain", "*.ipvp"}
	main()
	os.Args = []string{"ipvp", "install-resolver"}
	main()

	priv := mustLoadKey(keyFile)
	pubHex := hex.EncodeToString(priv.Public().(ed25519.PublicKey))
	os.Args = []string{
		"ipvp", "delegate",
		"--parent-key", keyFile,
		"--child-pub", pubHex,
		"--label", "sub",
		"--seq", "1",
		"--ttl", "300",
		"--out", delFile,
	}
	main()
	os.Args = []string{"ipvp", "inspect", delFile}
	main()
	os.Args = []string{
		"ipvp", "doctor",
		"--ctrl", "127.0.0.1:0",
		"--dns", "127.0.0.1:0",
		"--proxy", "127.0.0.1:0",
		"--net-key", nkFile,
		"--hosts", hostsFile,
		"--state", filepath.Join(dir, "missing.bin"),
	}
	main()

	// NetCipher negative cases
	if _, err := ParseNetKey("http://bad"); err == nil {
		t.Fatal("expected error for invalid pairing URI scheme")
	}
	if _, err := NewNetCipher([]byte("short")); err == nil {
		t.Fatal("expected error for short netkey")
	}
	nc := mustLoadNetCipher(nkFile)
	if _, err := nc.Open([]byte("short"), time.Now()); err == nil {
		t.Fatal("expected error opening short ciphertext")
	}
	sealed, err := nc.Seal([]byte("hello"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// Expired timestamp skew
	if _, err := nc.Open(sealed, time.Now().Add(5*time.Minute)); err == nil {
		t.Fatal("expected error opening skewed ciphertext")
	}
	// Tampered byte
	sealed[len(sealed)-1] ^= 0xff
	if _, err := nc.Open(sealed, time.Now()); err == nil {
		t.Fatal("expected error opening tampered ciphertext")
	}

	// Relay negative/edge cases
	r, err := NewBlindRelay("127.0.0.1:0")
	if err != nil || r == nil {
		t.Fatalf("expected non-nil relay: %v", err)
	}
	_ = r.Close()
}

func TestRateLimiterAndRelayEdges(t *testing.T) {
	lim := newIPRateLimiter(1, 1)
	now := time.Now()
	if !lim.Allow("203.0.113.1", now) {
		t.Fatal("expected 1st packet allowed")
	}
	if lim.Allow("203.0.113.1", now) {
		t.Fatal("expected 2nd immediate packet denied")
	}
	// Trigger cleanup sweep over stale buckets
	for i := 0; i < 64; i++ {
		_ = lim.Allow("203.0.113.2", now.Add(time.Duration(i)*time.Minute))
	}
	// Verify LocalInterfaceAddrs returns slice without error
	_ = LocalInterfaceAddrs()
}

func TestRelayPruneAndMCPBridgeAndUpsertEdges(t *testing.T) {
	// 1. BlindRelay pruneLocked
	r, err := NewBlindRelay("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var tok [RelayGroupSize]byte
	copy(tok[:], "0123456789abcdef")
	r.register(tok, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 12345}, time.Now().Add(-5*time.Minute))
	r.mu.Lock()
	r.pruneLocked(time.Now())
	r.mu.Unlock()
	if got, member := r.targets(tok, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 12345}, time.Now()); member || len(got) != 0 {
		t.Fatalf("expected stale relay entry pruned, got member=%v targets=%d", member, len(got))
	}
	if r.total != 0 {
		t.Fatalf("relay client counter out of sync after prune: %d", r.total)
	}

	// 2. UpsertPetname updating an existing alias
	dir := t.TempDir()
	hosts := filepath.Join(dir, "hosts")
	if err := UpsertPetname(hosts, "svc", "svc.aaaaaaaaaaaaaaaa"); err != nil {
		t.Fatal(err)
	}
	if err := UpsertPetname(hosts, "svc", "svc.bbbbbbbbbbbbbbbb"); err != nil {
		t.Fatal(err)
	}
	ps := NewPetnameStore(hosts)
	if got := ps.Expand("svc"); got != "svc.bbbbbbbbbbbbbbbb" {
		t.Fatalf("expected updated petname, got %q", got)
	}

	// 3. cmdMCPBridge end-to-end against a real pinned TLS 1.3 echo server
	pub, priv := genKey(t)
	zoneID := ZoneID(pub)
	cert, err := BuildSelfSignedTLSCert(priv, "mcp."+zoneID)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 64)
		n, err := conn.Read(buf)
		if err == nil && n > 0 {
			_, _ = conn.Write(buf[:n])
		}
	}()

	ip, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var port uint16
	for _, ch := range portStr {
		port = port*10 + uint16(ch-'0')
	}
	node, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	stop := make(chan struct{})
	go node.Serve(stop)
	defer close(stop)
	rec := ServiceRecord{
		ZonePubKey:   pub,
		RootPubKey:   pub,
		FullName:     "mcp." + zoneID,
		Proto:        ProtoTLSTCP,
		Seq:          1,
		IssuedAt:     time.Now().Unix(),
		TTL:          300,
		TargetPubKey: pub,
		Endpoints:    []Endpoint{{Addr: netip.MustParseAddr(ip), Port: port}},
	}
	env, err := rec.Sign(priv)
	if err != nil {
		t.Fatal(err)
	}
	node.Store(env.Raw)

	// Redirect os.Stdin / os.Stdout briefly for cmdMCPBridge
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	origIn, origOut := os.Stdin, os.Stdout
	os.Stdin, os.Stdout = inR, outW
	_, _ = inW.Write([]byte("{\"jsonrpc\":\"2.0\",\"id\":1}\n"))
	_ = inW.Close()
	cmdMCPBridge([]string{"--name", "mcp." + zoneID, "--peers", node.Addr(), "--timeout", "2s"})
	_ = outW.Close()
	os.Stdin, os.Stdout = origIn, origOut
	buf := make([]byte, 128)
	n, _ := outR.Read(buf)
	_ = outR.Close()
	if n == 0 {
		t.Fatal("expected echoed bytes from cmdMCPBridge")
	}

	// 4. main() dispatch for pair, revoke-zone, announce-host
	origArgs := os.Args
	defer func() { os.Args = origArgs }()
	keyFile := filepath.Join(dir, "k2.key")
	nkFile := filepath.Join(dir, "n2.netkey")
	zrevFile := filepath.Join(dir, "z.zrev")
	os.Args = []string{"ipvp", "keygen", "--out", keyFile}
	main()
	os.Args = []string{"ipvp", "netkey", "--out", nkFile}
	main()
	nc := mustLoadNetCipher(nkFile)
	os.Args = []string{"ipvp", "pair", "--out", filepath.Join(dir, "p2.netkey"), nc.PairingURI()}
	main()
	os.Args = []string{
		"ipvp", "revoke-zone",
		"--parent-key", keyFile,
		"--label", "old",
		"--seq", "1",
		"--out", zrevFile,
		"--peers", node.Addr(),
	}
	main()
	os.Args = []string{"ipvp", "announce-host", "--key", keyFile, "--service", "api", "--port", "7361", "--peers", node.Addr(), "--once"}
	main()
}
