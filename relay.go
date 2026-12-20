package main

import (
	"errors"
	"log"
	"net"
	"sync"
	"time"
)

// BlindRelay is a minimal DERP-lite UDP relay for peers behind NAT.
// It never holds net_key and never decrypts payloads: it only forwards opaque datagrams
// among clients sharing the same 16-byte group token.
//
// Wire format:
//
//	REGISTER: [0x01][group 16B]
//	FORWARD:  [0x02][group 16B][opaque payload <= MaxDatagram]
const (
	RelayOpRegister byte = 0x01
	RelayOpForward  byte = 0x02
	RelayGroupSize       = 16
	maxRelayClients      = 512
	relayClientTTL       = 60 * time.Second
)

type relayPeer struct {
	addr     *net.UDPAddr
	lastSeen time.Time
}

type BlindRelay struct {
	conn    *net.UDPConn
	limiter *ipRateLimiter

	mu     sync.Mutex
	groups map[[RelayGroupSize]byte]map[string]relayPeer
}

func NewBlindRelay(listenAddr string) (*BlindRelay, error) {
	ua, err := net.ResolveUDPAddr("udp", listenAddr)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", ua)
	if err != nil {
		return nil, err
	}
	return &BlindRelay{
		conn:    conn,
		limiter: newIPRateLimiter(120, 240),
		groups:  make(map[[RelayGroupSize]byte]map[string]relayPeer),
	}, nil
}

func (r *BlindRelay) Addr() string {
	return r.conn.LocalAddr().String()
}

func (r *BlindRelay) Close() error {
	return r.conn.Close()
}

func (r *BlindRelay) totalClientsLocked() int {
	n := 0
	for _, g := range r.groups {
		n += len(g)
	}
	return n
}

func (r *BlindRelay) register(group [RelayGroupSize]byte, addr *net.UDPAddr, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if g, ok := r.groups[group]; ok {
		g[addr.String()] = relayPeer{addr: addr, lastSeen: now}
		return
	}
	if r.totalClientsLocked() >= maxRelayClients {
		r.pruneLocked(now)
		if r.totalClientsLocked() >= maxRelayClients {
			return
		}
	}
	r.groups[group] = map[string]relayPeer{
		addr.String(): {addr: addr, lastSeen: now},
	}
}

func (r *BlindRelay) targets(group [RelayGroupSize]byte, sender string, now time.Time) []*net.UDPAddr {
	r.mu.Lock()
	defer r.mu.Unlock()
	g, ok := r.groups[group]
	if !ok {
		return nil
	}
	out := make([]*net.UDPAddr, 0, len(g))
	for k, p := range g {
		if now.Sub(p.lastSeen) > relayClientTTL {
			delete(g, k)
			continue
		}
		if k != sender {
			out = append(out, p.addr)
		}
	}
	return out
}

func (r *BlindRelay) pruneLocked(now time.Time) {
	for gid, g := range r.groups {
		for k, p := range g {
			if now.Sub(p.lastSeen) > relayClientTTL {
				delete(g, k)
			}
		}
		if len(g) == 0 {
			delete(r.groups, gid)
		}
	}
}

func (r *BlindRelay) Serve(stop <-chan struct{}) {
	log.Printf("[ipvp-relay] blind UDP relay listening on %s", r.Addr())
	buf := make([]byte, MaxDatagram+1+RelayGroupSize+16)
	for {
		select {
		case <-stop:
			return
		default:
		}
		_ = r.conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
		nr, raddr, err := r.conn.ReadFromUDP(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return
		}
		if nr < 1+RelayGroupSize || nr > 1+RelayGroupSize+MaxDatagram {
			continue
		}
		now := time.Now()
		if raddr != nil && !r.limiter.Allow(raddr.IP.String(), now) {
			continue
		}
		op := buf[0]
		var gid [RelayGroupSize]byte
		copy(gid[:], buf[1:1+RelayGroupSize])
		r.register(gid, raddr, now)
		if op != RelayOpForward || nr == 1+RelayGroupSize {
			continue
		}
		payload := buf[1+RelayGroupSize : nr]
		for _, dst := range r.targets(gid, raddr.String(), now) {
			_, _ = r.conn.WriteToUDP(payload, dst)
		}
	}
}
