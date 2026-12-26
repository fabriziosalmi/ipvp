package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/quic-go/quic-go"
)

const IPVPQUICALPN = "ipvp/1"

// ListenQUICPinned starts a native QUIC/TLS 1.3 listener bound to the node's Ed25519 key.
func ListenQUICPinned(addr string, priv ed25519.PrivateKey, commonName string) (*quic.Listener, error) {
	cert, err := BuildSelfSignedTLSCert(priv, commonName)
	if err != nil {
		return nil, err
	}
	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{IPVPQUICALPN},
	}
	return quic.ListenAddr(addr, tlsCfg, &quic.Config{
		MaxIdleTimeout: 30 * time.Second,
	})
}

// HappyEyeballsDialQUICPinned races IPv6 and IPv4 endpoints over native QUIC with
// mandatory TLS 1.3 Ed25519 pubkey pinning (and optional rotation grace key).
func HappyEyeballsDialQUICPinned(
	ctx context.Context,
	eps []Endpoint,
	expectedPub ed25519.PublicKey,
	stagger time.Duration,
	nextPub ...ed25519.PublicKey,
) (*quic.Conn, Endpoint, error) {
	if len(eps) == 0 {
		return nil, Endpoint{}, errors.New("no endpoints to dial")
	}
	if stagger <= 0 {
		stagger = 200 * time.Millisecond
	}
	ordered := SortEndpoints(eps)
	tlsCfg := PinnedTLSConfig(expectedPub, nextPub...)
	tlsCfg.NextProtos = []string{IPVPQUICALPN}

	type result struct {
		conn *quic.Conn
		ep   Endpoint
		err  error
	}
	// Every attempt sends exactly one result, also when the context ends first.
	resCh := make(chan result, len(ordered))
	dialCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	for i, ep := range ordered {
		go func(idx int, target Endpoint) {
			if idx > 0 {
				t := time.NewTimer(time.Duration(idx) * stagger)
				select {
				case <-dialCtx.Done():
					t.Stop()
					resCh <- result{err: dialCtx.Err(), ep: target}
					return
				case <-t.C:
				}
			}
			conn, err := quic.DialAddr(dialCtx, target.AddrPort(), tlsCfg, &quic.Config{
				MaxIdleTimeout: 30 * time.Second,
			})
			if err != nil {
				resCh <- result{err: err, ep: target}
				return
			}
			if err := dialCtx.Err(); err != nil {
				_ = conn.CloseWithError(0, "cancelled")
				resCh <- result{err: err, ep: target}
				return
			}
			resCh <- result{conn: conn, ep: target} // a runner-up is closed by its reader
		}(i, ep)
	}

	failures := make([]string, 0, len(ordered))
	for i := range ordered {
		r := <-resCh
		if r.err == nil && r.conn != nil {
			// Close any runner-up QUIC connections that complete after the winner is selected.
			if remaining := len(ordered) - i - 1; remaining > 0 {
				go func(rem int) {
					for range rem {
						if extra := <-resCh; extra.conn != nil {
							_ = extra.conn.CloseWithError(0, "runner-up")
						}
					}
				}(remaining)
			}
			return r.conn, r.ep, nil
		}
		failures = append(failures, fmt.Sprintf("%s: %v", r.ep.AddrPort(), r.err))
	}
	return nil, Endpoint{}, fmt.Errorf("all %d IPVP QUIC endpoints failed: %s", len(ordered), strings.Join(failures, "; "))
}
