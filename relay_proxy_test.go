package main

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"
)

// startRelayNode starts a node joined to the relay. Each setup function runs on the node
// before it serves, so a test changes a field without racing the serving goroutines.
func startRelayNode(t *testing.T, nc *NetCipher, relayAddr string, stop chan struct{}, setup ...func(*Node)) *Node {
	t.Helper()
	n, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.Close() })
	n.SetNetCipher(nc)
	for _, f := range setup {
		f(n)
	}
	if err := n.EnableRelay(relayAddr); err != nil {
		t.Fatal(err)
	}
	go n.Serve(stop)
	go n.ServeRelay(stop)
	deadline := time.Now().Add(2 * time.Second)
	for !n.RelayJoined() {
		if time.Now().After(deadline) {
			t.Fatal("node did not join the relay")
		}
		time.Sleep(10 * time.Millisecond)
	}
	return n
}

// Two nodes that share only a net_key and a relay address (no --peers, no multicast)
// exchange records through the blind relay; a late joiner catches up on join.
func TestRelayConnectsIsolatedNodes(t *testing.T) {
	relay, err := NewBlindRelay("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	stop := make(chan struct{})
	defer close(stop)
	go relay.Serve(stop)

	key, _ := GenerateNetKey()
	nc, _ := NewNetCipher(key)
	a := startRelayNode(t, nc, relay.Addr(), stop)
	b := startRelayNode(t, nc, relay.Addr(), stop)
	if len(a.Peers()) != 0 || len(b.Peers()) != 0 {
		t.Fatalf("relayed members must not enter the routing table: a=%v b=%v", a.Peers(), b.Peers())
	}

	raw, name := signedLeaf(t, "wan", 1, 300, 0)
	if err := a.StoreErr(raw); err != nil {
		t.Fatal(err)
	}
	waitCached := func(n *Node) bool {
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if _, _, ok := n.Cache.Get(name, time.Now()); ok {
				return true
			}
			time.Sleep(10 * time.Millisecond)
		}
		return false
	}
	if !waitCached(b) {
		t.Fatal("record stored on A never reached B through the relay")
	}
	got, _, err := ResolveNameWithCipher(name, []string{b.Addr()}, time.Second, "", nc)
	if err != nil || got.FullName != name {
		t.Fatalf("resolve on B after relay replication: rec=%v err=%v", got.FullName, err)
	}

	c := startRelayNode(t, nc, relay.Addr(), stop)
	if !waitCached(c) {
		t.Fatal("late joiner C did not receive existing records on join")
	}
}

func TestEnableRelayRequiresNetKey(t *testing.T) {
	n, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	if err := n.EnableRelay("127.0.0.1:7359"); err == nil {
		t.Fatal("relay enabled without net_key: payloads would cross the relay unsealed")
	}
}

// A CONNECT tunnel with steady traffic must outlive the idle window; an idle one must close.
func TestProxyTunnelIdleTimeoutNotLifetimeCap(t *testing.T) {
	old := proxyTunnelIdle
	proxyTunnelIdle = 250 * time.Millisecond
	defer func() { proxyTunnelIdle = old }()

	pub, priv := genKey(t)
	fullName := "idle." + ZoneID(pub)
	cert, err := BuildSelfSignedTLSCert(priv, fullName)
	if err != nil {
		t.Fatal(err)
	}
	backendLn, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}})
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
		_, _ = io.Copy(c, c) // echo until closed
	}()
	ap := netip.MustParseAddrPort(backendLn.Addr().String())
	rec := ServiceRecord{ZonePubKey: pub, RootPubKey: pub, FullName: fullName, Proto: ProtoTLSTCP, Seq: 1, TTL: 300,
		TargetPubKey: pub, Endpoints: []Endpoint{{Addr: ap.Addr(), Port: ap.Port(), Priority: 10, Weight: 1}}}
	proxyLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()
	resolve := func(string) (ServiceRecord, error) { return rec, nil }
	psrv := &http.Server{Handler: NewPinnedProxyHandler(resolve, 2*time.Second, 50*time.Millisecond)}
	go func() { _ = psrv.Serve(proxyLn) }()
	defer psrv.Close()

	conn, err := net.DialTimeout("tcp", proxyLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "CONNECT idle.ipvp:443 HTTP/1.1\r\nHost: idle.ipvp:443\r\n\r\n")
	br := bufio.NewReader(conn)
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if line == "\r\n" {
			break
		}
	}
	out := make([]byte, 16)
	// 8 round trips 100ms apart: 800ms of activity, more than 3x the idle window.
	for i := 0; i < 8; i++ {
		time.Sleep(100 * time.Millisecond)
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		if _, err := io.WriteString(conn, "tick"); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
		if _, err := io.ReadFull(br, out[:4]); err != nil || string(out[:4]) != "tick" {
			t.Fatalf("active tunnel closed after %d round trips: %q err=%v", i, out[:4], err)
		}
	}
	// Now go idle: the proxy must close the tunnel (EOF), well before our own 2s read deadline.
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, err = br.ReadByte()
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("idle tunnel stayed open")
	}
	if err == nil {
		t.Fatal("unexpected data on idle tunnel")
	}
}
