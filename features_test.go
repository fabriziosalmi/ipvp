package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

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
	// The default --strict-token asks an unproven address for its token first.
	resp, err := DecodeFrame(buf[:nr])
	if err != nil || resp.Type != MsgChallenge || len(resp.Payload) != tokenSize {
		t.Fatalf("expected a %d-byte MsgChallenge, got err=%v type=%d", tokenSize, err, resp.Type)
	}
	req, _ = EncodeFrame(Frame{Type: MsgFindNode, Payload: append(target[:], resp.Payload...)})
	_, _ = c.Write(req)
	if nr, err = c.Read(buf); err != nil {
		t.Fatalf("FIND_NODE with token read failed: %v", err)
	}
	resp, err = DecodeFrame(buf[:nr])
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
