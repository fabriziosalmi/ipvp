package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"sort"
	"strings"
	"time"
)

// BuildSelfSignedTLSCert generates a self-signed TLS 1.3 certificate bound to the node's Ed25519 key.
func BuildSelfSignedTLSCert(priv ed25519.PrivateKey, commonName string) (tls.Certificate, error) {
	pub := priv.Public().(ed25519.PublicKey)
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    time.Now().Add(-5 * time.Minute),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}, nil
}

// PinnedTLSConfig builds a strict TLS 1.3 client config that pins the leaf certificate's Ed25519 pubkey.
// No CA is consulted; only exact constant-time equality against expectedPub (or optional nextPub for rotation) passes.
func PinnedTLSConfig(expectedPub ed25519.PublicKey, nextPub ...ed25519.PublicKey) *tls.Config {
	var alt ed25519.PublicKey
	if len(nextPub) > 0 && len(nextPub[0]) == ed25519.PublicKeySize {
		alt = nextPub[0]
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		// ExposeALPN lets an `ipvp expose` endpoint ask for the client's proof; a server
		// with no ALPN ignores the list, and one speaking only http/1.1 still matches.
		NextProtos:         []string{ExposeALPN, "http/1.1"},
		InsecureSkipVerify: true, // #nosec G402 -- CA chain unused; Ed25519 pubkey verified strictly in VerifyConnection below.
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("ipvp pin failed: server presented no certificate")
			}
			leaf := cs.PeerCertificates[0]
			got, ok := leaf.PublicKey.(ed25519.PublicKey)
			if !ok {
				return fmt.Errorf("ipvp pin failed: expected Ed25519 cert pubkey, got %T", leaf.PublicKey)
			}
			if subtle.ConstantTimeCompare(got, expectedPub) == 1 {
				return nil
			}
			if len(alt) == ed25519.PublicKeySize && subtle.ConstantTimeCompare(got, alt) == 1 {
				return nil
			}
			return errors.New("ipvp pin failed: server Ed25519 pubkey mismatch (possible MITM)")
		},
	}
}

// SortEndpoints orders endpoints by priority ascending, then IPv6 before IPv4, then weight descending.
func SortEndpoints(eps []Endpoint) []Endpoint {
	out := make([]Endpoint, len(eps))
	copy(out, eps)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority < out[j].Priority
		}
		if out[i].Family() != out[j].Family() {
			return out[i].Family() == 6
		}
		return out[i].Weight > out[j].Weight
	})
	return out
}

// errDialSuperseded is the result of an attempt that never started: another one won.
var errDialSuperseded = errors.New("not attempted: another endpoint answered first")

// HappyEyeballsDialPinned dials IPv6 and IPv4 endpoints with a staggered race and mandatory TLS 1.3 pubkey pinning.
func HappyEyeballsDialPinned(
	eps []Endpoint,
	expectedPub ed25519.PublicKey,
	timeout time.Duration,
	stagger time.Duration,
	nextPub ...ed25519.PublicKey,
) (*tls.Conn, Endpoint, error) {
	if len(eps) == 0 {
		return nil, Endpoint{}, errors.New("no endpoints to dial")
	}
	if stagger <= 0 {
		stagger = 200 * time.Millisecond
	}
	ordered := SortEndpoints(eps)
	tlsCfg := PinnedTLSConfig(expectedPub, nextPub...)

	type dialResult struct {
		conn *tls.Conn
		ep   Endpoint
		err  error
	}
	// Every attempt sends exactly one result into a channel sized for all of them, so the
	// loop below and the goroutine that closes runner-ups always get what they wait for.
	resCh := make(chan dialResult, len(ordered))
	done := make(chan struct{})
	defer close(done)

	for i, ep := range ordered {
		go func(idx int, target Endpoint) {
			if idx > 0 {
				t := time.NewTimer(time.Duration(idx) * stagger)
				select {
				case <-done:
					t.Stop()
					resCh <- dialResult{err: errDialSuperseded, ep: target}
					return
				case <-t.C:
				}
			}
			d := &net.Dialer{Timeout: timeout}
			rawConn, err := d.Dial("tcp", target.AddrPort())
			if err != nil {
				resCh <- dialResult{err: err, ep: target}
				return
			}
			tc := tls.Client(rawConn, tlsCfg)
			_ = tc.SetDeadline(time.Now().Add(timeout))
			if err := tc.Handshake(); err != nil {
				_ = rawConn.Close()
				resCh <- dialResult{err: err, ep: target}
				return
			}
			_ = tc.SetDeadline(time.Time{})
			resCh <- dialResult{conn: tc, ep: target} // a runner-up is closed by its reader
		}(i, ep)
	}

	failures := make([]string, 0, len(ordered))
	for i := range ordered {
		r := <-resCh
		if r.err == nil && r.conn != nil {
			// Close any runner-up connections that complete after the winner is selected.
			if remaining := len(ordered) - i - 1; remaining > 0 {
				go func(rem int) {
					for range rem {
						if extra := <-resCh; extra.conn != nil {
							_ = extra.conn.Close()
						}
					}
				}(remaining)
			}
			return r.conn, r.ep, nil
		}
		failures = append(failures, fmt.Sprintf("%s: %v", r.ep.AddrPort(), r.err))
	}
	return nil, Endpoint{}, fmt.Errorf("all %d IPVP endpoints failed: %s", len(ordered), strings.Join(failures, "; "))
}
