package main

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

// ExposeALPN marks a pinned TLS endpoint that fronts a local service (ipvp expose).
// A client that negotiates it sends a 32-byte proof right after the handshake, and
// nothing reaches the local service before the proof is checked.
const ExposeALPN = "ipvp-expose/1"

const (
	exposeProofSize   = 32
	exposeEKMLabel    = "EXPORTER-ipvp-expose-v1"
	exposeAdmitWithin = 10 * time.Second // TLS handshake plus proof
	exposeUpstreamTO  = 5 * time.Second
)

// maxExposeConns bounds the connections one expose holds at once, from accept to close.
var maxExposeConns = 128

var (
	errExposeALPN  = errors.New("expose: client did not negotiate " + ExposeALPN)
	errExposeProof = errors.New("expose: client did not prove the net_key")
)

// exposeUpgradeReply tells a client that predates expose why it gets nothing: an older
// ipvp proxy relays it to the browser instead of an empty reply.
const exposeUpgradeReply = "HTTP/1.1 426 Upgrade Required\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n" +
	"this service is published with ipvp expose: the client must send the " + ExposeALPN + " proof, upgrade ipvp\n"

// exposeProof binds the net_key to one TLS session: HMAC-SHA256, keyed with a subkey of
// the net_key, over 32 bytes of exported keying material. A proof read on one session is
// useless on any other. Without a net_key (an open network) the proof is 32 zero bytes.
func exposeProof(cs tls.ConnectionState, nc *NetCipher) ([exposeProofSize]byte, error) {
	var out [exposeProofSize]byte
	if nc == nil {
		return out, nil
	}
	ekm, err := cs.ExportKeyingMaterial(exposeEKMLabel, nil, 32)
	if err != nil {
		return out, err
	}
	sub := hmac.New(sha256.New, nc.key[:])
	sub.Write([]byte("ipvp-expose-key-v1"))
	mac := hmac.New(sha256.New, sub.Sum(nil))
	mac.Write(ekm)
	copy(out[:], mac.Sum(nil))
	return out, nil
}

// GreetExposed sends the expose proof when the server negotiated ExposeALPN. For any
// other pinned service it sends nothing.
func GreetExposed(conn *tls.Conn, nc *NetCipher, timeout time.Duration) error {
	cs := conn.ConnectionState()
	if cs.NegotiatedProtocol != ExposeALPN {
		return nil
	}
	proof, err := exposeProof(cs, nc)
	if err != nil {
		return err
	}
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	_, err = conn.Write(proof[:])
	_ = conn.SetWriteDeadline(time.Time{})
	return err
}

// parseExposeUpstream accepts only a literal loopback ip:port: expose publishes a
// service of this machine, it is not a way into other hosts.
func parseExposeUpstream(s string) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(strings.TrimSpace(s))
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("--to %q: want a literal loopback ip:port such as 127.0.0.1:3000", s)
	}
	if ap.Port() == 0 || !ap.Addr().Unmap().IsLoopback() {
		return netip.AddrPort{}, fmt.Errorf("--to %q: only a loopback address with a port is accepted", s)
	}
	return ap, nil
}

// checkExposeAccess refuses an open expose unless asked for: without a net_key anyone
// who resolves the name reaches the local service.
func checkExposeAccess(nc *NetCipher, public bool, upstream string) error {
	if nc == nil && !public {
		return fmt.Errorf("no net_key: anyone who resolves the name could reach %s. Run ipvp init --private, "+
			"pass --net-key, or accept an open service with --public", upstream)
	}
	if nc != nil && public {
		return errors.New("--public needs --net-key \"\": with a net_key only its holders can connect")
	}
	return nil
}

// minExposeTTL keeps the record alive: it is re-signed every ttl/2 seconds, at least 5.
const minExposeTTL = 10

// exposeTTL checks --ttl: 0 would publish an expired record (a revocation of the name),
// and the record format caps it at MaxTTLSeconds.
func exposeTTL(ttl uint) (uint32, error) {
	if ttl < minExposeTTL || ttl > MaxTTLSeconds {
		return 0, fmt.Errorf("--ttl %d: want %d to %d seconds", ttl, minExposeTTL, MaxTTLSeconds)
	}
	return uint32(ttl), nil
}

// exposeTLSConfig serves the zone key and offers only ExposeALPN.
func exposeTLSConfig(priv ed25519.PrivateKey, name string) (*tls.Config, error) {
	cert, err := BuildSelfSignedTLSCert(priv, name)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{ExposeALPN},
	}, nil
}

// primaryAddrs returns, per family, the source address the system picks toward an
// off-link destination: the address of the default route. Connecting a UDP socket sends
// no packet. Tailscale, container and VM bridges are left out unless they carry it.
func primaryAddrs() []netip.Addr {
	var out []netip.Addr
	for _, probe := range []string{"192.0.2.1:9", "[2001:db8::1]:9"} {
		c, err := net.Dial("udp", probe)
		if err != nil {
			continue
		}
		if ua, ok := c.LocalAddr().(*net.UDPAddr); ok {
			if a, ok := netip.AddrFromSlice(ua.IP); ok {
				if a = a.Unmap(); !a.IsLoopback() && !a.IsUnspecified() && !a.IsLinkLocalUnicast() {
					out = append(out, a)
				}
			}
		}
		_ = c.Close()
	}
	return out
}

// tailnetPrefixes are the ranges Tailscale gives its nodes.
var tailnetPrefixes = []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("fd7a:115c:a1e0::/48")}

// tailnetAddrs returns the addresses of addrs that are in a Tailscale range.
func tailnetAddrs(addrs []netip.Addr) []netip.Addr {
	var out []netip.Addr
	for _, a := range addrs {
		for _, p := range tailnetPrefixes {
			if p.Contains(a) {
				out = append(out, a)
				break
			}
		}
	}
	return out
}

// exposeEndpoints lists what the record publishes: the override when given, else the
// listen address, or the default-route address of each family when it listens on every
// interface (all interface addresses when there is no default route). With tailnet, the
// host's Tailscale addresses follow, so devices of the network that share a tailnet reach
// the service from other networks.
func exposeEndpoints(listen net.Addr, override []string, tailnet bool) ([]Endpoint, error) {
	aps := make([]netip.AddrPort, 0, len(override))
	for _, s := range override {
		ap, err := netip.ParseAddrPort(s)
		if err != nil || ap.Port() == 0 {
			return nil, fmt.Errorf("invalid endpoint %q", s)
		}
		aps = append(aps, ap)
	}
	if len(aps) == 0 {
		tcp, ok := listen.(*net.TCPAddr)
		if !ok {
			return nil, fmt.Errorf("listener address %v is not TCP", listen)
		}
		ap := tcp.AddrPort()
		addrs := []netip.Addr{ap.Addr().Unmap()}
		if ap.Addr().IsUnspecified() {
			if addrs = primaryAddrs(); len(addrs) == 0 {
				addrs = LocalInterfaceAddrs()
			}
			if tailnet {
				for _, t := range tailnetAddrs(LocalInterfaceAddrs()) {
					if !slices.Contains(addrs, t) {
						addrs = append(addrs, t)
					}
				}
			}
			if len(addrs) == 0 {
				addrs = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
			}
		}
		aps = make([]netip.AddrPort, 0, len(addrs))
		for _, a := range addrs {
			aps = append(aps, netip.AddrPortFrom(a, ap.Port()))
		}
	}
	eps := make([]Endpoint, 0, len(aps))
	for _, ap := range aps {
		eps = append(eps, Endpoint{Addr: ap.Addr().Unmap(), Port: ap.Port(), Priority: 10, Weight: 100})
	}
	return eps, nil
}

// exposeStats counts what an expose did with the connections it accepted.
type exposeStats struct {
	served, refused, upstreamFailed, busy atomic.Int64
}

// ServeExposed admits a client only after it negotiated ExposeALPN and sent a valid
// proof; only then does it dial upstream and copy both ways. It returns when ln closes.
func ServeExposed(ln net.Listener, cfg *tls.Config, upstream netip.AddrPort, nc *NetCipher, st *exposeStats) error {
	slots := make(chan struct{}, maxExposeConns)
	for {
		raw, err := ln.Accept()
		if err != nil {
			return err
		}
		select {
		case slots <- struct{}{}:
		default:
			st.busy.Add(1)
			_ = raw.Close()
			continue
		}
		go func() {
			defer func() { <-slots }()
			serveExposedConn(raw, cfg, upstream, nc, st)
		}()
	}
}

func serveExposedConn(raw net.Conn, cfg *tls.Config, upstream netip.AddrPort, nc *NetCipher, st *exposeStats) {
	defer raw.Close()
	tc := tls.Server(raw, cfg)
	_ = tc.SetDeadline(time.Now().Add(exposeAdmitWithin))
	if err := admitExposeClient(tc, nc); err != nil {
		st.refused.Add(1)
		if errors.Is(err, errExposeALPN) {
			_, _ = io.WriteString(tc, exposeUpgradeReply)
		}
		return
	}
	_ = tc.SetDeadline(time.Time{})
	up, err := net.DialTimeout("tcp", upstream.String(), exposeUpstreamTO)
	if err != nil {
		st.upstreamFailed.Add(1)
		return
	}
	defer up.Close()
	st.served.Add(1)
	done := make(chan struct{}, 2)
	go func() {
		copyIdle(up, tc, tc, proxyTunnelIdle)
		if c, ok := up.(*net.TCPConn); ok {
			_ = c.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		copyIdle(tc, up, up, proxyTunnelIdle)
		_ = tc.CloseWrite()
		done <- struct{}{}
	}()
	<-done
	<-done
}

// admitExposeClient runs the handshake and checks the proof under the deadline set by
// the caller. Without a net_key the 32 bytes are read and ignored.
func admitExposeClient(tc *tls.Conn, nc *NetCipher) error {
	if err := tc.Handshake(); err != nil {
		return err
	}
	cs := tc.ConnectionState()
	if cs.NegotiatedProtocol != ExposeALPN {
		return errExposeALPN
	}
	var got [exposeProofSize]byte
	if _, err := io.ReadFull(tc, got[:]); err != nil {
		return err
	}
	if nc == nil {
		return nil
	}
	want, err := exposeProof(cs, nc)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
		return errExposeProof
	}
	return nil
}

// exposeCheckEvery is how often an expose looks at this host's addresses and the clock;
// exposeNow is the wall clock it reads. Tests set both.
var (
	exposeCheckEvery = 5 * time.Second
	exposeNow        = func() time.Time { return time.Now().Round(0) }
)

// keepRecordFresh re-signs rec with a higher seq every ttl/2 seconds (at least 5) until
// stop closes, so the record never expires while its service runs. The ttl/2 is measured
// on the wall clock: a ticker runs on a clock that stops while the machine sleeps, so a
// machine that slept past ttl/2 publishes at its first look after it wakes, not up to
// ttl/2 later. When current is not nil (the endpoints come from this host's addresses), it
// also publishes at once when current returns another set, as after a change of network.
func keepRecordFresh(node *Node, rec ServiceRecord, priv ed25519.PrivateKey, ttl uint, current func() []Endpoint, stop <-chan struct{}) {
	refresh := time.Duration(max(5, int(ttl)/2)) * time.Second
	t := time.NewTicker(min(exposeCheckEvery, refresh))
	defer t.Stop()
	published := exposeNow()
	var note string
	publish := func(now time.Time, why string) {
		rec.Seq++
		rec.IssuedAt = time.Now().Unix()
		if _, _, err := storeFitted(node, rec, priv, &note); err != nil {
			log.Printf("[ipvp-expose] %s not published: %v", rec.FullName, err)
		}
		published = now
		if why != "" {
			log.Printf("[ipvp-expose] %s: published %s again (seq %d)", why, rec.FullName, rec.Seq)
		}
	}
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			now := exposeNow()
			if current != nil {
				if eps := current(); len(eps) > 0 && !sameEndpoints(eps, rec.Endpoints) {
					why := fmt.Sprintf("endpoints %s -> %s", endpointList(rec.Endpoints), endpointList(eps))
					rec.Endpoints = eps
					publish(now, why)
					continue
				}
			}
			if now.Sub(published) >= refresh {
				publish(now, "")
			}
		}
	}
}

func sameEndpoints(a, b []Endpoint) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func endpointList(eps []Endpoint) string {
	s := make([]string, len(eps))
	for i, ep := range eps {
		s[i] = netip.AddrPortFrom(ep.Addr, ep.Port).String()
	}
	return strings.Join(s, ",")
}
