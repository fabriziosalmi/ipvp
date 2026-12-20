package main

import (
	"crypto/ed25519"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func freeTCPPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func freeUDPPort(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	_ = pc.Close()
	return addr
}

func sendSIGTERM() {
	_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
}

func TestDaemonCommandsAndMainDispatch(t *testing.T) {
	// Keep a catch-all SIGTERM listener so sending SIGTERM never terminates `go test`.
	guard := make(chan os.Signal, 8)
	signal.Notify(guard, syscall.SIGTERM)
	defer signal.Stop(guard)

	dir := t.TempDir()
	keyFile := filepath.Join(dir, "srv.key")
	nkFile := filepath.Join(dir, "mesh.netkey")
	stateFile := filepath.Join(dir, "state.bin")
	hostsFile := filepath.Join(dir, "hosts")
	cmdKeygen([]string{"--out", keyFile})
	cmdNetKey([]string{"--out", nkFile})
	priv := mustLoadKey(keyFile)
	zoneID := ZoneID(priv.Public().(ed25519.PublicKey))

	// 1. main() dispatch for safe non-exit subcommands
	origArgs := os.Args
	defer func() { os.Args = origArgs }()
	for _, sub := range []string{"version", "help", "ports"} {
		os.Args = []string{"ipvp", sub}
		main()
	}

	// 2. cmdNode + metrics (/metrics + /status)
	ctrlAddr := freeUDPPort(t)
	metricsAddr := freeTCPPort(t)
	doneNode := make(chan struct{})
	go func() {
		defer close(doneNode)
		cmdNode([]string{
			"--ctrl", ctrlAddr,
			"--metrics-addr", metricsAddr,
			"--state", stateFile,
			"--net-key", nkFile,
			"--strict-token",
		})
	}()
	time.Sleep(150 * time.Millisecond)
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get("http://" + metricsAddr + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(body), "ipvp_uptime_seconds") {
		t.Fatalf("unexpected /metrics body: %q", string(body))
	}
	cmdStatus([]string{"--addr", metricsAddr, "--timeout", "2s"})
	sendSIGTERM()
	select {
	case <-doneNode:
	case <-time.After(3 * time.Second):
		t.Fatal("cmdNode did not exit on SIGTERM")
	}

	// 3. cmdRelay
	relayAddr := freeUDPPort(t)
	doneRelay := make(chan struct{})
	go func() {
		defer close(doneRelay)
		cmdRelay([]string{"--listen", relayAddr})
	}()
	time.Sleep(100 * time.Millisecond)
	sendSIGTERM()
	select {
	case <-doneRelay:
	case <-time.After(3 * time.Second):
		t.Fatal("cmdRelay did not exit on SIGTERM")
	}

	// 4. cmdDNSBridge
	dnsAddr := freeUDPPort(t)
	doneDNS := make(chan struct{})
	go func() {
		defer close(doneDNS)
		cmdDNSBridge([]string{
			"--listen", dnsAddr,
			"--peers", ctrlAddr,
			"--hosts", hostsFile,
			"--net-key", nkFile,
		})
	}()
	time.Sleep(100 * time.Millisecond)
	sendSIGTERM()
	select {
	case <-doneDNS:
	case <-time.After(3 * time.Second):
		t.Fatal("cmdDNSBridge did not exit on SIGTERM")
	}

	// 5. cmdProxy
	proxyAddr := freeTCPPort(t)
	doneProxy := make(chan struct{})
	go func() {
		defer close(doneProxy)
		cmdProxy([]string{
			"--listen", proxyAddr,
			"--peers", ctrlAddr,
			"--hosts", hostsFile,
			"--net-key", nkFile,
		})
	}()
	time.Sleep(100 * time.Millisecond)
	// Trigger non-.ipvp rejection (403)
	prResp, err := client.Get("http://" + proxyAddr + "/")
	if err == nil {
		_ = prResp.Body.Close()
	}
	sendSIGTERM()
	select {
	case <-doneProxy:
	case <-time.After(3 * time.Second):
		t.Fatal("cmdProxy did not exit on SIGTERM")
	}

	// 6. cmdServeDemo (tls-tcp) + cmdDial against a live peer node
	peer, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	nc := mustLoadNetCipher(nkFile)
	peer.SetNetCipher(nc)
	peerStop := make(chan struct{})
	go peer.Serve(peerStop)
	defer func() {
		close(peerStop)
		_ = peer.Close()
	}()

	demoTLSAddr := freeTCPPort(t)
	doneDemo := make(chan struct{})
	go func() {
		defer close(doneDemo)
		cmdServeDemo([]string{
			"--key", keyFile,
			"--service", "api",
			"--proto", "tls-tcp",
			"--listen", demoTLSAddr,
			"--peers", peer.Addr(),
			"--net-key", nkFile,
		})
	}()
	time.Sleep(250 * time.Millisecond)
	cmdDial([]string{
		"--name", "api." + zoneID,
		"--peers", peer.Addr(),
		"--net-key", nkFile,
		"--timeout", "2s",
	})
	sendSIGTERM()
	select {
	case <-doneDemo:
	case <-time.After(3 * time.Second):
		t.Fatal("cmdServeDemo tls-tcp did not exit on SIGTERM")
	}

	// 7. cmdServeDemo (quic) + cmdDial auto-selecting QUIC
	demoQUICAddr := freeUDPPort(t)
	doneQUIC := make(chan struct{})
	go func() {
		defer close(doneQUIC)
		cmdServeDemo([]string{
			"--key", keyFile,
			"--service", "files",
			"--proto", "quic",
			"--listen", demoQUICAddr,
			"--peers", peer.Addr(),
			"--net-key", nkFile,
		})
	}()
	time.Sleep(250 * time.Millisecond)
	cmdDial([]string{
		"--name", "files." + zoneID,
		"--peers", peer.Addr(),
		"--net-key", nkFile,
		"--timeout", "2s",
	})
	sendSIGTERM()
	select {
	case <-doneQUIC:
	case <-time.After(3 * time.Second):
		t.Fatal("cmdServeDemo quic did not exit on SIGTERM")
	}

	// 8. cmdUp unified daemon
	upCtrl := freeUDPPort(t)
	upDNS := freeUDPPort(t)
	upProxy := freeTCPPort(t)
	upMetrics := freeTCPPort(t)
	doneUp := make(chan struct{})
	go func() {
		defer close(doneUp)
		cmdUp([]string{
			"--ctrl", upCtrl,
			"--dns", upDNS,
			"--proxy", upProxy,
			"--metrics", upMetrics,
			"--mcast=false",
			"--mcast6=false",
			"--net-key", nkFile,
			"--state", filepath.Join(dir, "up_state.bin"),
			"--hosts", hostsFile,
		})
	}()
	time.Sleep(180 * time.Millisecond)
	sendSIGTERM()
	select {
	case <-doneUp:
	case <-time.After(3 * time.Second):
		t.Fatal("cmdUp did not exit on SIGTERM")
	}
}
