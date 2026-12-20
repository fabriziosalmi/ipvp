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

func TestCLIInitStatusAndConfigPaths(t *testing.T) {
	dir := t.TempDir()
	// Fresh init --private
	cmdInit([]string{"--dir", dir, "--private"})
	for _, name := range []string{"root.key", "mesh.netkey", "config"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("expected %s to be created: %v", name, err)
		}
	}
	// Second run keeps existing files; --force overwrites config
	cmdInit([]string{"--dir", dir, "--private", "--force"})

	if p := DefaultConfigPath(); p == "" {
		t.Fatal("expected non-empty DefaultConfigPath")
	}
	if !parseBoolSimple("true") || !parseBoolSimple("1") || !parseBoolSimple("yes") {
		t.Fatal("expected true/1/yes to parse true")
	}
	if parseBoolSimple("false") || parseBoolSimple("0") {
		t.Fatal("expected false/0 to parse false")
	}
	cfg, err := LoadClientConfig(filepath.Join(dir, "config"))
	if err != nil {
		t.Fatalf("LoadClientConfig: %v", err)
	}
	if cfg.NetKey == "" || cfg.State == "" || cfg.Hosts == "" {
		t.Fatalf("unexpected config fields: %+v", cfg)
	}
	// Missing file returns default config without error
	if defCfg, err := LoadClientConfig(filepath.Join(dir, "nonexistent")); err != nil || defCfg.Ctrl != ":7357" {
		t.Fatalf("expected default config for missing file, got %+v err=%v", defCfg, err)
	}

	// Start ServeMetrics on an ephemeral loopback port and hit cmdStatus + /metrics
	node, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = node.ServeMetrics(addr, stop)
	}()
	time.Sleep(80 * time.Millisecond)
	cmdStatus([]string{"--addr", addr, "--timeout", "2s"})
	close(stop)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("ServeMetrics did not stop")
	}
}

func TestCLIKeysDelegateInspectNetKeyRevokeRotate(t *testing.T) {
	dir := t.TempDir()
	rootKey := filepath.Join(dir, "root.key")
	childKey := filepath.Join(dir, "child.key")
	nextKey := filepath.Join(dir, "next.key")
	delFile := filepath.Join(dir, "child.del")
	recFile := filepath.Join(dir, "rec.bin")
	nkFile := filepath.Join(dir, "mesh.netkey")

	cmdKeygen([]string{"--out", rootKey})
	cmdKeygen([]string{"--out", childKey})
	cmdKeygen([]string{"--out", nextKey})
	childPriv := mustLoadKey(childKey)
	nextPriv := mustLoadKey(nextKey)
	childPubHex := hex.EncodeToString(childPriv.Public().(ed25519.PublicKey))
	nextPubHex := hex.EncodeToString(nextPriv.Public().(ed25519.PublicKey))

	if got := mustDecodePub(childPubHex); len(got) != ed25519.PublicKeySize {
		t.Fatalf("unexpected pubkey len %d", len(got))
	}
	if got := splitCSV(" a, ,b,c "); len(got) != 3 || got[0] != "a" || got[2] != "c" {
		t.Fatalf("unexpected splitCSV: %v", got)
	}

	cmdDelegate([]string{
		"--parent-key", rootKey,
		"--child-pub", childPubHex,
		"--label", "app",
		"--seq", "1",
		"--ttl", "300",
		"--out", delFile,
	})
	cmdInspect([]string{delFile})

	// Build a ServiceRecord envelope on disk so cmdInspect covers EnvServiceRecord
	rec := ServiceRecord{
		ZonePubKey:   childPriv.Public().(ed25519.PublicKey),
		RootPubKey:   childPriv.Public().(ed25519.PublicKey),
		FullName:     "api." + ZoneID(childPriv.Public().(ed25519.PublicKey)),
		Proto:        ProtoTLSTCP,
		Seq:          1,
		IssuedAt:     time.Now().Unix(),
		TTL:          300,
		TargetPubKey: childPriv.Public().(ed25519.PublicKey),
		Endpoints:    []Endpoint{{Addr: netip.MustParseAddr("127.0.0.1"), Port: 7361}},
	}
	env, err := rec.Sign(childPriv)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(recFile, env.Raw, 0600); err != nil {
		t.Fatal(err)
	}
	cmdInspect([]string{recFile})

	cmdNetKey([]string{"--out", nkFile, "--print-uri"})
	nc := mustLoadNetCipher(nkFile)

	// Start a local node so cmdRevoke, cmdRotate, and cmdRevokeZone have a peer
	node, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	node.SetNetCipher(nc)
	defer node.Close()
	stop := make(chan struct{})
	go node.Serve(stop)
	defer close(stop)

	cmdRevoke([]string{
		"--key", childKey,
		"--service", "api",
		"--seq", "5",
		"--peers", node.Addr(),
		"--net-key", nkFile,
	})
	cmdRotate([]string{
		"--key", childKey,
		"--next-pub", nextPubHex,
		"--service", "api",
		"--endpoints", "127.0.0.1:7361",
		"--seq", "6",
		"--ttl", "300",
		"--proto", "quic",
		"--peers", node.Addr(),
		"--net-key", nkFile,
	})
	zrevOut := filepath.Join(dir, "app.zrev")
	cmdRevokeZone([]string{
		"--parent-key", rootKey,
		"--label", "app",
		"--seq", "2",
		"--out", zrevOut,
		"--peers", node.Addr(),
		"--net-key", nkFile,
	})
	if _, err := os.Stat(zrevOut); err != nil {
		t.Fatalf("expected zone revocation file: %v", err)
	}
}

func TestCLIDXPortsQRAndIntegrations(t *testing.T) {
	dir := t.TempDir()
	hostsFile := filepath.Join(dir, "hosts")
	nkFile := filepath.Join(dir, "mesh.netkey")
	keyFile := filepath.Join(dir, "node.key")
	cmdKeygen([]string{"--out", keyFile})
	cmdNetKey([]string{"--out", nkFile})
	nc := mustLoadNetCipher(nkFile)

	// Ports & usage & color helpers
	t.Setenv("NO_COLOR", "1")
	cmdPorts()
	_ = cRed("err")
	_ = cGreen("ok")
	_ = cYellow("warn")
	_ = cCyan("info")
	_ = cBold("bold")
	_ = cDim("dim")
	_ = badgeOK()
	_ = badgeWarn()
	_ = badgeFail()
	printSection("test")
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "dumb")
	_ = colorEnabled()
	cmdPorts()
	usage()

	// Alias upsert + list
	cmdAlias([]string{"--hosts", hostsFile, "myapi", "api.aaaaaaaaaaaaaaaa"})
	cmdAlias([]string{"--hosts", hostsFile, "--list"})

	// Pair from URI
	pairedPath := filepath.Join(dir, "paired.netkey")
	cmdPair([]string{"--out", pairedPath, nc.PairingURI()})
	if _, err := os.Stat(pairedPath); err != nil {
		t.Fatalf("expected paired netkey: %v", err)
	}

	// QR from raw text and from --net-key
	cmdQR([]string{"hello-ipvp"})
	cmdQR([]string{"--net-key", nkFile})

	// Caddy export
	cmdExportCaddy([]string{"--domain", "*.ipvp", "--proxy", "127.0.0.1:7380"})

	// Doctor + bind helpers
	if err := checkUDPBind("127.0.0.1:0"); err != nil {
		t.Fatalf("expected ephemeral UDP bind check to succeed: %v", err)
	}
	if err := checkTCPBind("127.0.0.1:0"); err != nil {
		t.Fatalf("expected ephemeral TCP bind check to succeed: %v", err)
	}
	cmdDoctor([]string{
		"--ctrl", "127.0.0.1:0",
		"--dns", "127.0.0.1:0",
		"--proxy", "127.0.0.1:0",
		"--net-key", nkFile,
		"--state", filepath.Join(dir, "state.bin"),
	})

	// Announce host once to an ephemeral peer
	node, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	node.SetNetCipher(nc)
	defer node.Close()
	stop := make(chan struct{})
	go node.Serve(stop)
	defer close(stop)
	cmdAnnounceHost([]string{
		"--key", keyFile,
		"--service", "api",
		"--port", "7361",
		"--peers", node.Addr(),
		"--net-key", nkFile,
		"--once",
	})

	// Install resolver dry-run
	cmdInstallResolver([]string{"--listen", "127.0.0.1:5354"})

	// Resolve against running node (covers cmdResolve success path)
	priv := mustLoadKey(keyFile)
	fqdn := "api." + ZoneID(priv.Public().(ed25519.PublicKey))
	cmdResolve([]string{
		"--name", fqdn,
		"--peers", node.Addr(),
		"--net-key", nkFile,
		"--timeout", "1s",
	})
}

func TestLookupPortAndPetnameStoreEdges(t *testing.T) {
	if sd, ok := PreferredService("files"); !ok || sd.Port != 7366 || sd.Proto != ProtoQUIC {
		t.Fatalf("unexpected files default: %+v %v", sd, ok)
	}
	if _, ok := PreferredService("nonexistent-svc"); ok {
		t.Fatal("expected unknown service to return ok=false")
	}
	dir := t.TempDir()
	hpath := filepath.Join(dir, "hosts")
	if err := os.WriteFile(hpath, []byte("# comment\n\nbadline\napp app.aaaaaaaaaaaaaaaa\n"), 0600); err != nil {
		t.Fatal(err)
	}
	ps := NewPetnameStore(hpath)
	if got := ps.Expand("app"); got != "app.aaaaaaaaaaaaaaaa" {
		t.Fatalf("unexpected petname expand: %q", got)
	}
	if got := ps.Expand("app.aaaaaaaaaaaaaaaa"); got != "app.aaaaaaaaaaaaaaaa" {
		t.Fatalf("expected passthrough for non-alias: %q", got)
	}
	if p := DefaultHostsPath(); p == "" {
		t.Fatal("expected non-empty DefaultHostsPath")
	}
	if defCfg, err := LoadClientConfig(filepath.Join(dir, "bad.cfg")); err != nil || defCfg.Ctrl != ":7357" {
		t.Fatalf("expected default config for missing config, got %+v err=%v", defCfg, err)
	}
	// Verify empty/comment/unknown config keys are ignored safely
	cpath := filepath.Join(dir, "partial.cfg")
	if err := os.WriteFile(cpath, []byte("# hdr\nctrl = :7399\nmcast = true\nunknown = 1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadClientConfig(cpath)
	if err != nil || cfg.Ctrl != ":7399" || !cfg.Mcast {
		t.Fatalf("unexpected partial config: %+v err=%v", cfg, err)
	}
}
