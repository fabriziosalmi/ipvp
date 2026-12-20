package main

import (
	"crypto/rand"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestZoneRevocationInvalidatesAllChildren(t *testing.T) {
	rootPub, rootPriv := genKey(t)
	deptPub, deptPriv := genKey(t)
	appPub, appPriv := genKey(t)
	evilPub, evilPriv := genKey(t)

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
		Endpoints:    []Endpoint{{Addr: netip.MustParseAddr("127.0.0.1"), Port: 7361, Priority: 10, Weight: 1}},
		Delegations:  [][]byte{del1.Raw, del2.Raw},
	}
	env, err := rec.Sign(appPriv)
	if err != nil {
		t.Fatal(err)
	}

	cache := NewRecordCache()
	now := time.Now()
	if _, updated, err := cache.Put(env.Raw, now); err != nil || !updated {
		t.Fatalf("expected child record cached before zone revocation: updated=%v err=%v", updated, err)
	}

	// Forged zone revocation signed by evilPriv MUST fail verification.
	forged, _ := (ZoneRevocation{ParentPubKey: rootPub, ChildLabel: "dept", Seq: 1}).Sign(evilPriv)
	if _, _, err := cache.PutZoneRevocation(forged.Raw); err == nil {
		t.Fatal("forged zone revocation unexpectedly accepted")
	}
	_ = evilPub

	// Valid parent revocation of "dept" MUST invalidate cached child api.app.dept.<root> and reject new inserts.
	zr, err := (ZoneRevocation{ParentPubKey: rootPub, ChildLabel: "dept", Seq: 1}).Sign(rootPriv)
	if err != nil {
		t.Fatal(err)
	}
	if _, updated, err := cache.PutZoneRevocation(zr.Raw); err != nil || !updated {
		t.Fatalf("expected zone revocation accepted: updated=%v err=%v", updated, err)
	}
	if _, _, ok := cache.Get(fullName, now); ok {
		t.Fatal("child record remained readable after parent revoked dept zone")
	}
	if _, _, err := cache.Put(env.Raw, now); err == nil {
		t.Fatal("new insert of revoked child zone record unexpectedly succeeded")
	}
}

func TestPetnameStoreHotReload(t *testing.T) {
	hf := filepath.Join(t.TempDir(), "hosts")
	store := NewPetnameStore(hf)
	if got := store.Expand("api.casa"); got != "api.casa" {
		t.Fatalf("expected unchanged alias when file missing, got %q", got)
	}
	if err := os.WriteFile(hf, []byte("api.casa api.zone1\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if got := store.Expand("api.casa"); got != "api.zone1" {
		t.Fatalf("expected hot-reloaded api.zone1, got %q", got)
	}
	time.Sleep(15 * time.Millisecond)
	if err := os.WriteFile(hf, []byte("api.casa api.zone2-updated\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if got := store.Expand("api.casa"); got != "api.zone2-updated" {
		t.Fatalf("expected hot-reloaded api.zone2-updated, got %q", got)
	}
}

func TestRenderTerminalQR(t *testing.T) {
	out, err := RenderTerminalQR("ipvp-net://test-pairing-uri-0123456789")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "█") && !strings.Contains(out, "▀") && !strings.Contains(out, "▄") {
		t.Fatalf("expected Unicode QR block characters, got %q", out)
	}
}

func TestBlindRelayForwarding(t *testing.T) {
	relay, err := NewBlindRelay("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	stop := make(chan struct{})
	defer close(stop)
	go relay.Serve(stop)

	raddr, _ := net.ResolveUDPAddr("udp", relay.Addr())
	var grpA, grpB [RelayGroupSize]byte
	_, _ = rand.Read(grpA[:])
	_, _ = rand.Read(grpB[:])

	c1, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	c2, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	outsider, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	defer c1.Close()
	defer c2.Close()
	defer outsider.Close()

	reg := func(c *net.UDPConn, g [RelayGroupSize]byte) {
		pkt := append([]byte{RelayOpRegister}, g[:]...)
		_, _ = c.WriteToUDP(pkt, raddr)
	}
	reg(c1, grpA)
	reg(c2, grpA)
	reg(outsider, grpB)
	time.Sleep(40 * time.Millisecond)

	fwd := append([]byte{RelayOpForward}, grpA[:]...)
	fwd = append(fwd, []byte("opaque-ciphertext")...)
	_, _ = c1.WriteToUDP(fwd, raddr)

	buf := make([]byte, 256)
	_ = c2.SetReadDeadline(time.Now().Add(time.Second))
	nr, _, err := c2.ReadFromUDP(buf)
	if err != nil || string(buf[:nr]) != "opaque-ciphertext" {
		t.Fatalf("expected relay delivery to c2, got %q err=%v", string(buf[:nr]), err)
	}

	_ = outsider.SetReadDeadline(time.Now().Add(120 * time.Millisecond))
	if _, _, err := outsider.ReadFromUDP(buf); err == nil {
		t.Fatal("outsider in different group unexpectedly received relayed packet")
	}
}

func TestRenderCaddySnippetAndLocalAddrs(t *testing.T) {
	snip := RenderCaddySnippet("*.ipvp", "127.0.0.1:7380")
	if !strings.Contains(snip, "reverse_proxy 127.0.0.1:7380") || !strings.Contains(snip, "http://*.ipvp") {
		t.Fatalf("unexpected Caddy snippet: %s", snip)
	}
	_ = LocalInterfaceAddrs()
}
