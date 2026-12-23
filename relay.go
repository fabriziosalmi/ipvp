package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"log"
	"net"
	"sync"
	"time"
)

// BlindRelay is a minimal DERP-lite UDP relay for peers behind NAT.
// It never holds net_key and never decrypts payloads: it only forwards opaque datagrams
// among clients that proved they own their address and share the same 16-byte group token.
//
// Wire format (every client packet is at least as large as the relay reply it can trigger):
//
//	REGISTER   client -> relay: [0x01][group 16B][cookie 16B]   cookie all-zero = request a cookie
//	COOKIE     relay -> client: [0x03][group 16B][cookie 16B]   HMAC(secret, group|ip|port|minute)
//	REGISTERED relay -> client: [0x04][group 16B]
//	FORWARD    client -> relay: [0x02][group 16B][opaque payload <= MaxDatagram]  registered senders only
//	DELIVER    relay -> client: [0x02][group 16B][opaque payload]                 to every other member
const (
	RelayOpRegister   byte = 0x01
	RelayOpForward    byte = 0x02
	RelayOpCookie     byte = 0x03
	RelayOpRegistered byte = 0x04

	RelayGroupSize    = 16
	RelayCookieSize   = 16
	relayRegisterSize = 1 + RelayGroupSize + RelayCookieSize
	relayHeaderSize   = 1 + RelayGroupSize

	maxRelayClients   = 512
	maxRelayGroupSize = 32
	relayClientTTL    = 60 * time.Second
)

type relayPeer struct {
	addr     *net.UDPAddr
	lastSeen time.Time
}

type BlindRelay struct {
	conn    *net.UDPConn
	limiter *ipRateLimiter
	secret  [32]byte

	mu     sync.Mutex
	groups map[[RelayGroupSize]byte]map[string]relayPeer
	total  int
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
	r := &BlindRelay{
		conn:    conn,
		limiter: newIPRateLimiter(120, 240),
		groups:  make(map[[RelayGroupSize]byte]map[string]relayPeer),
	}
	if _, err := rand.Read(r.secret[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return r, nil
}

func (r *BlindRelay) Addr() string {
	return r.conn.LocalAddr().String()
}

func (r *BlindRelay) Close() error {
	return r.conn.Close()
}

// cookie binds a registration to the exact source address and group for the current minute.
func (r *BlindRelay) cookie(group [RelayGroupSize]byte, addr *net.UDPAddr, minute int64) [RelayCookieSize]byte {
	mac := hmac.New(sha256.New, r.secret[:])
	mac.Write(group[:])
	mac.Write(addr.IP.To16())
	var tail [10]byte
	binary.BigEndian.PutUint16(tail[0:2], uint16(addr.Port))
	binary.BigEndian.PutUint64(tail[2:10], uint64(minute))
	mac.Write(tail[:])
	var out [RelayCookieSize]byte
	copy(out[:], mac.Sum(nil))
	return out
}

func (r *BlindRelay) validCookie(group [RelayGroupSize]byte, addr *net.UDPAddr, got []byte, now time.Time) bool {
	m := now.Unix() / 60
	cur := r.cookie(group, addr, m)
	prev := r.cookie(group, addr, m-1)
	return hmac.Equal(got, cur[:]) || hmac.Equal(got, prev[:])
}

// register admits addr into group, or refreshes it. It returns false when a cap is reached.
func (r *BlindRelay) register(group [RelayGroupSize]byte, addr *net.UDPAddr, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := addr.String()
	g, ok := r.groups[group]
	if ok {
		if _, member := g[key]; member {
			g[key] = relayPeer{addr: addr, lastSeen: now}
			return true
		}
	}
	if r.total >= maxRelayClients || (ok && len(g) >= maxRelayGroupSize) {
		r.pruneLocked(now)
		g, ok = r.groups[group]
		if r.total >= maxRelayClients || (ok && len(g) >= maxRelayGroupSize) {
			return false
		}
	}
	if !ok {
		g = make(map[string]relayPeer)
		r.groups[group] = g
	}
	g[key] = relayPeer{addr: addr, lastSeen: now}
	r.total++
	return true
}

// targets returns the live members of group other than sender, or ok=false if sender is not a member.
func (r *BlindRelay) targets(group [RelayGroupSize]byte, sender *net.UDPAddr, now time.Time) (out []*net.UDPAddr, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	g, exists := r.groups[group]
	if !exists {
		return nil, false
	}
	key := sender.String()
	self, member := g[key]
	if !member || now.Sub(self.lastSeen) > relayClientTTL {
		return nil, false
	}
	g[key] = relayPeer{addr: self.addr, lastSeen: now}
	out = make([]*net.UDPAddr, 0, len(g))
	for k, p := range g {
		if now.Sub(p.lastSeen) > relayClientTTL {
			delete(g, k)
			r.total--
			continue
		}
		if k != key {
			out = append(out, p.addr)
		}
	}
	return out, true
}

func (r *BlindRelay) pruneLocked(now time.Time) {
	for gid, g := range r.groups {
		for k, p := range g {
			if now.Sub(p.lastSeen) > relayClientTTL {
				delete(g, k)
				r.total--
			}
		}
		if len(g) == 0 {
			delete(r.groups, gid)
		}
	}
}

// handlePacket processes one client datagram and returns the reply (nil for none).
func (r *BlindRelay) handlePacket(pkt []byte, raddr *net.UDPAddr, now time.Time) (reply []byte, deliver []*net.UDPAddr) {
	if len(pkt) < relayHeaderSize {
		return nil, nil
	}
	var gid [RelayGroupSize]byte
	copy(gid[:], pkt[1:relayHeaderSize])
	switch pkt[0] {
	case RelayOpRegister:
		if len(pkt) != relayRegisterSize {
			return nil, nil
		}
		got := pkt[relayHeaderSize:]
		if r.validCookie(gid, raddr, got, now) {
			if !r.register(gid, raddr, now) {
				return nil, nil
			}
			return append([]byte{RelayOpRegistered}, gid[:]...), nil
		}
		c := r.cookie(gid, raddr, now.Unix()/60)
		reply = make([]byte, 0, relayRegisterSize)
		reply = append(reply, RelayOpCookie)
		reply = append(reply, gid[:]...)
		return append(reply, c[:]...), nil
	case RelayOpForward:
		if len(pkt) == relayHeaderSize {
			return nil, nil
		}
		dsts, ok := r.targets(gid, raddr, now)
		if !ok {
			return nil, nil
		}
		return nil, dsts
	}
	return nil, nil
}

func (r *BlindRelay) Serve(stop <-chan struct{}) {
	log.Printf("[ipvp-relay] blind UDP relay listening on %s", r.Addr())
	buf := make([]byte, relayHeaderSize+MaxDatagram+1)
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
			select {
			case <-stop:
			default:
				log.Printf("[ipvp-relay] exiting on read error: %v", err)
			}
			return
		}
		if raddr == nil || nr > relayHeaderSize+MaxDatagram {
			continue
		}
		now := time.Now()
		if !r.limiter.Allow(raddr.IP.String(), now) {
			continue
		}
		reply, dsts := r.handlePacket(buf[:nr], raddr, now)
		if reply != nil {
			_, _ = r.conn.WriteToUDP(reply, raddr)
		}
		for _, dst := range dsts {
			// DELIVER reuses the FORWARD header so clients can tell relay control from payload.
			_, _ = r.conn.WriteToUDP(buf[:nr], dst)
		}
	}
}
