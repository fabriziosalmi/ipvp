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

// relayJoin runs the REGISTER / COOKIE / REGISTER handshake and waits for REGISTERED.
func relayJoin(t *testing.T, c *net.UDPConn, relay *net.UDPAddr, g [RelayGroupSize]byte) {
	t.Helper()
	reg := make([]byte, relayRegisterSize)
	reg[0] = RelayOpRegister
	copy(reg[1:relayHeaderSize], g[:])
	_, _ = c.WriteToUDP(reg, relay)
	buf := make([]byte, 64)
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	nr, _, err := c.ReadFromUDP(buf)
	if err != nil || nr != relayRegisterSize || buf[0] != RelayOpCookie {
		t.Fatalf("expected COOKIE reply, got %x err=%v", buf[:nr], err)
	}
	copy(reg[relayHeaderSize:], buf[relayHeaderSize:nr])
	_, _ = c.WriteToUDP(reg, relay)
	nr, _, err = c.ReadFromUDP(buf)
	if err != nil || nr != relayHeaderSize || buf[0] != RelayOpRegistered {
		t.Fatalf("expected REGISTERED reply, got %x err=%v", buf[:nr], err)
	}
	_ = c.SetReadDeadline(time.Time{})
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

	listen := func() *net.UDPConn {
		c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	c1, c2, outsider, lurker := listen(), listen(), listen(), listen()
	relayJoin(t, c1, raddr, grpA)
	relayJoin(t, c2, raddr, grpA)
	relayJoin(t, outsider, raddr, grpB)
	// lurker asks for a cookie but never echoes it, as a spoofed source would: it must not join.
	reg := make([]byte, relayRegisterSize)
	reg[0] = RelayOpRegister
	copy(reg[1:relayHeaderSize], grpA[:])
	_, _ = lurker.WriteToUDP(reg, raddr)
	buf := make([]byte, 256)
	_ = lurker.SetReadDeadline(time.Now().Add(time.Second))
	if _, _, err := lurker.ReadFromUDP(buf); err != nil {
		t.Fatalf("expected COOKIE for lurker: %v", err)
	}
	// A wrong cookie must not admit either.
	reg[relayHeaderSize] = 0xff
	_, _ = lurker.WriteToUDP(reg, raddr)

	fwd := append([]byte{RelayOpForward}, grpA[:]...)
	fwd = append(fwd, []byte("opaque-ciphertext")...)
	_, _ = c1.WriteToUDP(fwd, raddr)

	_ = c2.SetReadDeadline(time.Now().Add(time.Second))
	nr, _, err := c2.ReadFromUDP(buf)
	if err != nil || string(buf[:nr]) != string(fwd) {
		t.Fatalf("expected DELIVER of c1 FORWARD to c2, got %q err=%v", string(buf[:nr]), err)
	}

	_ = outsider.SetReadDeadline(time.Now().Add(120 * time.Millisecond))
	if _, _, err := outsider.ReadFromUDP(buf); err == nil {
		t.Fatal("outsider in different group unexpectedly received relayed packet")
	}
	// Drain the COOKIE answer to the wrong-cookie REGISTER, then expect silence.
	_ = lurker.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	for {
		nr, _, err := lurker.ReadFromUDP(buf)
		if err != nil {
			break
		}
		if buf[0] == RelayOpForward {
			t.Fatalf("unregistered lurker received relayed payload %q", buf[:nr])
		}
	}
	// FORWARD from a non-member is dropped, not relayed and not a registration.
	_, _ = outsider.WriteToUDP(fwd, raddr)
	_ = c1.SetReadDeadline(time.Now().Add(120 * time.Millisecond))
	if _, _, err := c1.ReadFromUDP(buf); err == nil {
		t.Fatal("FORWARD from a non-member of the group was relayed")
	}
}

func TestBlindRelayCapsGroupSize(t *testing.T) {
	r, err := NewBlindRelay("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var g [RelayGroupSize]byte
	now := time.Now()
	admitted := 0
	for i := 0; i < maxRelayGroupSize+10; i++ {
		if r.register(g, &net.UDPAddr{IP: net.IPv4(10, 0, 0, byte(i)), Port: 7357}, now) {
			admitted++
		}
	}
	if admitted != maxRelayGroupSize {
		t.Fatalf("relay group admitted %d members, cap is %d", admitted, maxRelayGroupSize)
	}
	// Unknown opcodes and short REGISTERs get no reply.
	addr := &net.UDPAddr{IP: net.IPv4(10, 1, 0, 1), Port: 1}
	if reply, dsts := r.handlePacket(append([]byte{0x7f}, g[:]...), addr, now); reply != nil || dsts != nil {
		t.Fatal("relay answered an unknown opcode")
	}
	if reply, _ := r.handlePacket(append([]byte{RelayOpRegister}, g[:]...), addr, now); reply != nil {
		t.Fatal("relay answered a REGISTER smaller than its reply (amplification)")
	}
}

func TestRenderCaddySnippetAndLocalAddrs(t *testing.T) {
	snip := RenderCaddySnippet("*.ipvp", "127.0.0.1:7380")
	if !strings.Contains(snip, "reverse_proxy 127.0.0.1:7380") || !strings.Contains(snip, "http://*.ipvp") {
		t.Fatalf("unexpected Caddy snippet: %s", snip)
	}
	_ = LocalInterfaceAddrs()
}
