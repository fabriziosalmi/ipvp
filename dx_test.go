package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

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
