package main

import (
	"bufio"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"time"
)

var hopByHopHeaders = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Proxy-Connection",
	"Te",
	"Trailers",
	"Transfer-Encoding",
	"Upgrade",
}

// proxyTunnelIdle closes a CONNECT tunnel after this long without traffic in a direction.
// It is an idle timeout, not a lifetime cap: active tunnels (WebSocket, downloads) stay open.
var proxyTunnelIdle = 60 * time.Second

// copyIdle copies src to dst, extending srcConn's read deadline on every chunk.
func copyIdle(dst net.Conn, src io.Reader, srcConn net.Conn, idle time.Duration) {
	buf := make([]byte, 32*1024)
	for {
		_ = srcConn.SetReadDeadline(time.Now().Add(idle))
		nr, err := src.Read(buf)
		if nr > 0 {
			_ = dst.SetWriteDeadline(time.Now().Add(idle))
			if _, werr := dst.Write(buf[:nr]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func stripHopByHop(h http.Header) {
	for _, k := range hopByHopHeaders {
		h.Del(k)
	}
}

func extractTargetHost(r *http.Request) string {
	host := r.URL.Hostname()
	if host == "" {
		host = r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
	}
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

// NewPinnedProxyHandler returns an HTTP handler that accepts *.ipvp requests
// (both plain HTTP forwarding and HTTPS CONNECT tunneling), resolves them via IPVP,
// and enforces Happy Eyeballs dual-stack dialing with mandatory TLS 1.3 Ed25519 pubkey pinning.
// Requests targeting non-.ipvp hosts are rejected with 403 (never an open proxy).
// With a net cipher it proves the net_key to `ipvp expose` endpoints.
func NewPinnedProxyHandler(
	resolver func(name string) (ServiceRecord, error),
	timeout time.Duration,
	stagger time.Duration,
	netCipher ...*NetCipher,
) http.Handler {
	var nc *NetCipher
	if len(netCipher) > 0 {
		nc = netCipher[0]
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := extractTargetHost(r)
		if !strings.HasSuffix(host, ".ipvp") {
			http.Error(w, "ipvp-proxy: only *.ipvp targets are permitted\n", http.StatusForbidden)
			return
		}
		name := strings.TrimSuffix(host, ".ipvp")
		rec, err := resolver(name)
		if err != nil {
			http.Error(w, fmt.Sprintf("ipvp-proxy: resolve failed for %q: %v\n", name, err), http.StatusBadGateway)
			return
		}
		conn, ep, err := HappyEyeballsDialPinned(rec.Endpoints, rec.TargetPubKey, timeout, stagger, rec.NextTargetPubKey)
		if err != nil {
			http.Error(w, fmt.Sprintf("ipvp-proxy: pinned dial failed for %q: %v\n", rec.FullName, err), http.StatusBadGateway)
			return
		}
		if err := GreetExposed(conn, nc, timeout); err != nil {
			_ = conn.Close()
			http.Error(w, fmt.Sprintf("ipvp-proxy: expose greeting failed for %q: %v\n", rec.FullName, err), http.StatusBadGateway)
			return
		}

		// Handle CONNECT tunneling over the pinned TLS 1.3 connection.
		if r.Method == http.MethodConnect {
			hj, ok := w.(http.Hijacker)
			if !ok {
				_ = conn.Close()
				http.Error(w, "ipvp-proxy: hijacking unsupported\n", http.StatusInternalServerError)
				return
			}
			clientConn, clientBuf, err := hj.Hijack()
			if err != nil {
				_ = conn.Close()
				http.Error(w, fmt.Sprintf("ipvp-proxy: hijack failed: %v\n", err), http.StatusBadGateway)
				return
			}
			_, _ = io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\nX-IPVP-Pinned: tls1.3-ed25519\r\n\r\n")
			_ = clientConn.SetDeadline(time.Time{})
			go func() {
				defer conn.Close()
				defer clientConn.Close()
				// Read from clientBuf so any bytes pipelined after CONNECT headers are preserved.
				copyIdle(conn, clientBuf.Reader, clientConn, proxyTunnelIdle)
			}()
			go func() {
				defer conn.Close()
				defer clientConn.Close()
				copyIdle(clientConn, conn, conn, proxyTunnelIdle)
			}()
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(timeout))

		// Build upstream HTTP/1.1 request with origin-form target.
		outReq := r.Clone(r.Context())
		outReq.RequestURI = ""
		outReq.URL.Scheme = "https"
		outReq.URL.Host = rec.FullName
		outReq.Host = rec.FullName
		outReq.Close = true
		stripHopByHop(outReq.Header)

		if err := outReq.Write(conn); err != nil {
			http.Error(w, fmt.Sprintf("ipvp-proxy: upstream write failed: %v\n", err), http.StatusBadGateway)
			return
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), outReq)
		if err != nil {
			http.Error(w, fmt.Sprintf("ipvp-proxy: upstream read failed: %v\n", err), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()

		stripHopByHop(resp.Header)
		for k, vals := range resp.Header {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.Header().Set("X-IPVP-Resolved", rec.FullName)
		w.Header().Set("X-IPVP-Endpoint", fmt.Sprintf("v%d:%s", ep.Family(), ep.AddrPort()))
		w.Header().Set("X-IPVP-Pinned", "tls1.3-ed25519")
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	})
}

func ServePinnedProxy(
	listenAddr string,
	peers []string,
	mcastAddr string,
	hostsPath string,
	timeout time.Duration,
	stop <-chan struct{},
	netCipher ...*NetCipher,
) error {
	var nc *NetCipher
	if len(netCipher) > 0 {
		nc = netCipher[0]
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return err
	}
	defer ln.Close()

	petnames := NewPetnameStore(hostsPath)
	handler := NewPinnedProxyHandler(func(name string) (ServiceRecord, error) {
		expanded := petnames.Expand(name)
		rec, _, err := ResolveNameWithCipher(expanded, peers, timeout, mcastAddr, nc)
		return rec, err
	}, timeout, 200*time.Millisecond, nc)

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	go func() {
		<-stop
		_ = srv.Close()
	}()
	log.Printf("[ipvp-proxy] listening on http://%s for *.ipvp (peers=%v, mcast=%q, private=%v)", ln.Addr(), peers, mcastAddr, nc != nil)
	err = srv.Serve(ln)
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}
