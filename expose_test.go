package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type exposeRig struct {
	rec  ServiceRecord
	st   *exposeStats
	hits *atomic.Int64
	addr string
	pub  ed25519.PublicKey
}

// startExpose runs a plain HTTP service on loopback and an expose in front of it.
func startExpose(t *testing.T, nc *NetCipher) *exposeRig {
	t.Helper()
	hits := &atomic.Int64{}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprintf(w, "plain app %s", r.URL.Path)
	}))
	t.Cleanup(up.Close)
	upstream := netip.MustParseAddrPort(up.Listener.Addr().String())
	pub, priv := genKey(t)
	name := "web." + ZoneID(pub)
	cfg, err := exposeTLSConfig(priv, name)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	st := &exposeStats{}
	go func() { _ = ServeExposed(ln, cfg, upstream, nc, st) }()
	eps, err := exposeEndpoints(ln.Addr(), nil, false)
	if err != nil {
		t.Fatal(err)
	}
	rec := ServiceRecord{ZonePubKey: pub, RootPubKey: pub, FullName: name, Proto: ProtoTLSTCP,
		Seq: 1, TTL: 120, TargetPubKey: pub, Endpoints: eps}
	return &exposeRig{rec: rec, st: st, hits: hits, addr: ln.Addr().String(), pub: pub}
}

func proxyGet(t *testing.T, rig *exposeRig, nc *NetCipher) (int, string) {
	t.Helper()
	h := NewPinnedProxyHandler(func(string) (ServiceRecord, error) { return rig.rec, nil },
		2*time.Second, 50*time.Millisecond, nc)
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, httptest.NewRequest(http.MethodGet, "http://web.zone.ipvp/hello", nil))
	body, _ := io.ReadAll(rw.Result().Body)
	return rw.Result().StatusCode, string(body)
}

func testNetCipher(t *testing.T, b byte) *NetCipher {
	t.Helper()
	nc, err := NewNetCipher(bytes.Repeat([]byte{b}, NetKeySize))
	if err != nil {
		t.Fatal(err)
	}
	return nc
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

// The proxy reaches a plain HTTP service of this machine through expose, with the net_key.
func TestExposeServesALocalServiceThroughTheProxy(t *testing.T) {
	a := testNetCipher(t, 1)
	rig := startExpose(t, a)
	code, body := proxyGet(t, rig, a)
	if code != http.StatusOK || body != "plain app /hello" {
		t.Fatalf("got %d %q, want 200 \"plain app /hello\"", code, body)
	}
	if rig.hits.Load() != 1 || rig.st.served.Load() != 1 {
		t.Fatalf("hits=%d served=%d, want 1 and 1", rig.hits.Load(), rig.st.served.Load())
	}
}

// Nothing reaches the local service unless the client proves this net_key on this session.
func TestExposeRefusesClientsWithoutTheNetKey(t *testing.T) {
	a := testNetCipher(t, 1)
	rig := startExpose(t, a)
	for _, tc := range []struct {
		name string
		nc   *NetCipher
	}{{"no net_key", nil}, {"another net_key", testNetCipher(t, 2)}} {
		if code, body := proxyGet(t, rig, tc.nc); code == http.StatusOK {
			t.Errorf("%s: proxy got %d %q, want a refusal", tc.name, code, body)
		}
	}

	assertUpgradeReply(t, rig)

	// A proof read on one session must not open another.
	first, err := tls.Dial("tcp", rig.addr, PinnedTLSConfig(rig.pub))
	if err != nil {
		t.Fatal(err)
	}
	stolen, _ := exposeProof(first.ConnectionState(), a)
	second, err := tls.Dial("tcp", rig.addr, PinnedTLSConfig(rig.pub))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = second.Write(append(stolen[:], "GET / HTTP/1.0\r\n\r\n"...))
	if n, _ := second.Read(make([]byte, 64)); n > 0 {
		t.Errorf("a proof from another session got %d bytes back", n)
	}
	_ = first.Close()
	_ = second.Close()

	waitFor(t, "five refusals", func() bool { return rig.st.refused.Load() >= 5 })
	if rig.hits.Load() != 0 || rig.st.served.Load() != 0 {
		t.Fatalf("refused clients reached the service: hits=%d served=%d", rig.hits.Load(), rig.st.served.Load())
	}
	if code, _ := proxyGet(t, rig, a); code != http.StatusOK {
		t.Fatalf("the holder of the net_key was refused after the attempts: %d", code)
	}
}

// assertUpgradeReply plays a client that predates expose (v0.8.1 and older: no ALPN, an
// HTTP request right after the handshake). It must get a 426 that says to upgrade.
func assertUpgradeReply(t *testing.T, rig *exposeRig) {
	t.Helper()
	noALPN := PinnedTLSConfig(rig.pub)
	noALPN.NextProtos = nil
	c, err := tls.Dial("tcp", rig.addr, noALPN)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = io.WriteString(c, "GET /an-old-client-request-line HTTP/1.1\r\nHost: web\r\nConnection: close\r\n\r\n")
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("an old client got no readable reply: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusUpgradeRequired || !strings.Contains(string(body), "upgrade ipvp") {
		t.Fatalf("an old client got %d %q, want 426 and an upgrade hint", resp.StatusCode, body)
	}
}

// Without a net_key expose starts only when asked to be open, and then anyone connects.
func TestExposeWithoutNetKeyIsOpenOnlyWhenAsked(t *testing.T) {
	a := testNetCipher(t, 1)
	if err := checkExposeAccess(nil, false, "127.0.0.1:3000"); err == nil || !strings.Contains(err.Error(), "--public") {
		t.Fatalf("no net_key and no --public: err=%v, want a refusal naming --public", err)
	}
	if err := checkExposeAccess(a, true, "127.0.0.1:3000"); err == nil {
		t.Fatal("--public with a net_key was accepted")
	}
	if checkExposeAccess(nil, true, "x") != nil || checkExposeAccess(a, false, "x") != nil {
		t.Fatal("a valid access mode was refused")
	}
	rig := startExpose(t, nil)
	for _, nc := range []*NetCipher{nil, a} {
		if code, body := proxyGet(t, rig, nc); code != http.StatusOK || body != "plain app /hello" {
			t.Fatalf("open expose: got %d %q", code, body)
		}
	}
	// A client that does not speak the expose protocol would have the first 32 bytes of its
	// request taken as the proof: it is refused instead of reaching the service garbled.
	assertUpgradeReply(t, rig)
	waitFor(t, "the refusal", func() bool { return rig.st.refused.Load() >= 1 })
	if rig.hits.Load() != 2 {
		t.Fatalf("hits=%d, want only the 2 proxied requests", rig.hits.Load())
	}
}

// --ttl 0 would publish an expired record, that is a revocation of the name.
func TestExposeTTLBounds(t *testing.T) {
	for _, tc := range []struct {
		ttl uint
		ok  bool
	}{{0, false}, {9, false}, {10, true}, {120, true}, {MaxTTLSeconds, true}, {MaxTTLSeconds + 1, false}, {1 << 33, false}} {
		got, err := exposeTTL(tc.ttl)
		if (err == nil) != tc.ok || (tc.ok && uint(got) != tc.ttl) {
			t.Errorf("exposeTTL(%d) = %d, %v; want ok=%v", tc.ttl, got, err, tc.ok)
		}
	}
}

func TestExposeUpstreamMustBeLoopback(t *testing.T) {
	for _, tc := range []struct {
		in string
		ok bool
	}{
		{"127.0.0.1:3000", true},
		{"[::1]:3000", true},
		{"[::ffff:127.0.0.1]:3000", true},
		{"127.0.0.1:0", false},
		{"192.168.1.10:3000", false},
		{"0.0.0.0:3000", false},
		{"localhost:3000", false},
		{"127.0.0.1", false},
	} {
		if _, err := parseExposeUpstream(tc.in); (err == nil) != tc.ok {
			t.Errorf("parseExposeUpstream(%q) err=%v, want ok=%v", tc.in, err, tc.ok)
		}
	}
}

// Connections beyond the cap are closed at once, and the slots come back when others close.
func TestExposeCapsConcurrentConnections(t *testing.T) {
	old := maxExposeConns
	maxExposeConns = 2
	defer func() { maxExposeConns = old }()
	a := testNetCipher(t, 1)
	rig := startExpose(t, a)
	var held []net.Conn
	for range 2 {
		c, err := net.Dial("tcp", rig.addr)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
	}
	time.Sleep(100 * time.Millisecond)
	if code, _ := proxyGet(t, rig, a); code == http.StatusOK {
		t.Fatal("a third connection was served with the cap at 2")
	}
	if rig.st.busy.Load() < 1 || rig.hits.Load() != 0 {
		t.Fatalf("busy=%d hits=%d, want busy>=1 and no hit", rig.st.busy.Load(), rig.hits.Load())
	}
	for _, c := range held {
		_ = c.Close()
	}
	waitFor(t, "a free slot", func() bool { code, _ := proxyGet(t, rig, a); return code == http.StatusOK })
}

// A failed dial says what each endpoint answered, not only the last error.
func TestDialFailureNamesEveryEndpoint(t *testing.T) {
	plain, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer plain.Close()
	go func() {
		for {
			c, err := plain.Accept()
			if err != nil {
				return
			}
			_, _ = io.WriteString(c, "HTTP/1.0 200 OK\r\n\r\nplain")
			_ = c.Close()
		}
	}()
	gone, _ := net.Listen("tcp", "127.0.0.1:0")
	goneAddr := gone.Addr().String()
	_ = gone.Close()
	pub, _ := genKey(t)
	var eps []Endpoint
	for _, s := range []string{plain.Addr().String(), goneAddr} {
		ap := netip.MustParseAddrPort(s)
		eps = append(eps, Endpoint{Addr: ap.Addr(), Port: ap.Port(), Priority: 10, Weight: 100})
	}
	_, _, err = HappyEyeballsDialPinned(eps, pub, time.Second, 20*time.Millisecond)
	if err == nil {
		t.Fatal("dial succeeded against a plain TCP service and a closed port")
	}
	for _, want := range []string{"all 2 IPVP endpoints failed", plain.Addr().String(), goneAddr} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q: %v", want, err)
		}
	}
}

func TestExposeEndpoints(t *testing.T) {
	one, err := exposeEndpoints(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4443}, nil, false)
	if err != nil || len(one) != 1 || one[0].AddrPort() != "127.0.0.1:4443" {
		t.Fatalf("loopback listener: %v %v", one, err)
	}
	set, err := exposeEndpoints(nil, []string{"192.0.2.7:9443"}, false)
	if err != nil || len(set) != 1 || set[0].AddrPort() != "192.0.2.7:9443" {
		t.Fatalf("override: %v %v", set, err)
	}
	if _, err := exposeEndpoints(nil, []string{"bogus"}, false); err == nil {
		t.Fatal("an invalid --endpoints entry was accepted")
	}
	all, err := exposeEndpoints(&net.TCPAddr{IP: net.IPv6unspecified, Port: 4443}, nil, false)
	if err != nil || len(all) == 0 {
		t.Fatalf("unspecified listener: %v %v", all, err)
	}
	for _, ep := range all {
		if ep.Port != 4443 || ep.Addr.IsUnspecified() {
			t.Fatalf("unspecified listener published %v", ep)
		}
	}
}

// Every command in `ipvp help` is dispatched, and every dispatched command is in the help.
func TestEveryHelpedCommandIsDispatched(t *testing.T) {
	r, w, _ := os.Pipe()
	orig := os.Stdout
	os.Stdout = w
	usage()
	os.Stdout = orig
	_ = w.Close()
	out, _ := io.ReadAll(r)
	helped := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		if f := strings.Fields(line); strings.HasPrefix(line, "  ") && len(f) > 0 && f[0] != "ipvp" {
			helped[f[0]] = true
		}
	}
	for name := range helped {
		if _, ok := commands[name]; !ok {
			t.Errorf("help lists %q but main does not dispatch it", name)
		}
	}
	for name := range commands {
		if !helped[name] {
			t.Errorf("main dispatches %q but help does not list it", name)
		}
	}
}

// With no listen address, expose publishes the default-route address of each family, not
// every interface: Tailscale, container and VM bridges stay out of the record.
func TestExposeDefaultPublishesOneAddressPerFamily(t *testing.T) {
	eps, err := exposeEndpoints(&net.TCPAddr{IP: net.IPv6unspecified, Port: 4443}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	known := map[netip.Addr]bool{netip.MustParseAddr("127.0.0.1"): true}
	for _, a := range LocalInterfaceAddrs() {
		known[a] = true
	}
	perFamily := map[byte]int{}
	for _, ep := range eps {
		perFamily[ep.Family()]++
		if !known[ep.Addr] {
			t.Errorf("published %v, which is not an address of this host", ep.Addr)
		}
	}
	t.Logf("published %v (interfaces: %v)", eps, LocalInterfaceAddrs())
	if len(primaryAddrs()) > 0 && (perFamily[4] > 1 || perFamily[6] > 1) {
		t.Fatalf("published %v: want at most one address per family", eps)
	}
}
