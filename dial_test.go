package main

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"runtime"
	"testing"
	"time"
)

func closedPort(t *testing.T, network string) netip.AddrPort {
	t.Helper()
	if network == "udp" {
		c, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ap := netip.MustParseAddrPort(c.LocalAddr().String())
		_ = c.Close()
		return ap
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ap := netip.MustParseAddrPort(l.Addr().String())
	_ = l.Close()
	return ap
}

// The QUIC dial returns when the caller's context ends, even with attempts still waiting
// for their stagger slot: each attempt reports exactly one result.
func TestQUICDialReturnsWhenTheContextEnds(t *testing.T) {
	pub, _ := genKey(t)
	var eps []Endpoint
	for range 3 {
		ap := closedPort(t, "udp")
		eps = append(eps, Endpoint{Addr: ap.Addr(), Port: ap.Port(), Priority: 10, Weight: 100})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, _, err := HappyEyeballsDialQUICPinned(ctx, eps, pub, time.Second)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("dial to closed ports succeeded")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the QUIC dial did not return 3s after its 100ms context ended")
	}
}

// A dial won by the first endpoint leaves nothing running: the attempts still waiting for
// their slot report a result, so the goroutine that closes runner-ups ends too.
func TestPinnedDialLeavesNoGoroutineBehind(t *testing.T) {
	pub, priv := genKey(t)
	cert, err := BuildSelfSignedTLSCert(priv, "svc")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}})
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
			go func() { _ = c.(*tls.Conn).Handshake(); _ = c.Close() }()
		}
	}()
	srv := netip.MustParseAddrPort(ln.Addr().String())
	eps := []Endpoint{{Addr: srv.Addr(), Port: srv.Port(), Priority: 1, Weight: 100}}
	for range 3 {
		ap := closedPort(t, "tcp")
		eps = append(eps, Endpoint{Addr: ap.Addr(), Port: ap.Port(), Priority: 10, Weight: 100})
	}
	settle := func() int {
		time.Sleep(300 * time.Millisecond)
		return runtime.NumGoroutine()
	}
	before := settle()
	const dials = 20
	for range dials {
		conn, _, err := HappyEyeballsDialPinned(eps, pub, time.Second, 200*time.Millisecond)
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.Close()
	}
	if after := settle(); after > before+dials/4 {
		t.Fatalf("%d dials left %d goroutines running (before %d, after %d)", dials, after-before, before, after)
	}
}
