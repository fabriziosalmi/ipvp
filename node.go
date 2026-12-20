package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"strconv"
	"sync"
	"time"
)

const (
	DefaultMulticastAddr  = "239.255.73.57:7356"
	DefaultMulticastAddr6 = "[ff02::7357]:7356"
	tokenSize             = 16
)

// ipRateLimiter is a lightweight per-IP token bucket for UDP control-plane anti-flood/amplification.
type ipRateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*tokenBucket
	rate    float64
	burst   float64
}

type tokenBucket struct {
	tokens float64
	last   time.Time
}

func newIPRateLimiter(rate, burst float64) *ipRateLimiter {
	return &ipRateLimiter{
		buckets: make(map[string]*tokenBucket),
		rate:    rate,
		burst:   burst,
	}
}

const (
	maxRateBuckets = 4096
	maxPeers       = 512
)

func (l *ipRateLimiter) Allow(ip string, now time.Time) bool {
	if l == nil {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[ip]
	if !ok {
		if len(l.buckets) >= maxRateBuckets {
			// Evict stale buckets idle > 1 minute to bound memory under spoofed IP floods.
			for k, v := range l.buckets {
				if now.Sub(v.last) > time.Minute {
					delete(l.buckets, k)
				}
			}
			if len(l.buckets) >= maxRateBuckets {
				return false
			}
		}
		l.buckets[ip] = &tokenBucket{tokens: l.burst - 1, last: now}
		return true
	}
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * l.rate
		if b.tokens > l.burst {
			b.tokens = l.burst
		}
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// Node is a decentralized IPVP control-plane peer speaking binary TLV over UDP.
type Node struct {
	ID           [32]byte
	Conn         *net.UDPConn
	McastConn    *net.UDPConn
	McastAddr    *net.UDPAddr
	Mcast6Conn   *net.UDPConn
	Mcast6Addr   *net.UDPAddr
	Cache        *RecordCache
	NetCipher    *NetCipher // Optional offline-shared AES-256-GCM admission key (fail-closed silent drop).
	RequireToken bool       // When true, unverified callers must echo a stateless MsgChallenge token on FIND_RECORD.
	tokenSecret  [32]byte
	limiter      *ipRateLimiter
	stats        nodeCounters

	mu           sync.RWMutex
	rt           *RoutingTable
	pendingPings map[string]time.Time
}

func NewNode(listenAddr string, seedPeers []string) (*Node, error) {
	uaddr, err := net.ResolveUDPAddr("udp", listenAddr)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", uaddr)
	if err != nil {
		return nil, err
	}
	selfID := sha256.Sum256([]byte(conn.LocalAddr().String()))
	n := &Node{
		ID:           selfID,
		Conn:         conn,
		Cache:        NewRecordCache(),
		limiter:      newIPRateLimiter(100, 200),
		stats:        nodeCounters{startedAt: time.Now()},
		rt:           NewRoutingTable(selfID, maxPeers),
		pendingPings: make(map[string]time.Time),
	}
	_, _ = rand.Read(n.tokenSecret[:])
	for _, p := range seedPeers {
		if p == "" {
			continue
		}
		addr, err := net.ResolveUDPAddr("udp", p)
		if err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("invalid peer %q: %w", p, err)
		}
		n.AddPeer(addr)
	}
	return n, nil
}

func (n *Node) Addr() string {
	return n.Conn.LocalAddr().String()
}

func (n *Node) CtrlPort() uint16 {
	if ua, ok := n.Conn.LocalAddr().(*net.UDPAddr); ok {
		return uint16(ua.Port)
	}
	return 0
}

// EnableMulticast joins an IPv4 multicast group for zero-config LAN peer discovery.
func (n *Node) EnableMulticast(mcastAddr string) error {
	if mcastAddr == "" {
		mcastAddr = DefaultMulticastAddr
	}
	gaddr, err := net.ResolveUDPAddr("udp4", mcastAddr)
	if err != nil {
		return fmt.Errorf("resolve multicast addr %q: %w", mcastAddr, err)
	}
	mc, err := net.ListenMulticastUDP("udp4", nil, gaddr)
	if err != nil {
		return fmt.Errorf("listen multicast %q: %w", mcastAddr, err)
	}
	_ = mc.SetReadBuffer(256 * 1024)
	n.McastConn = mc
	n.McastAddr = gaddr
	return nil
}

// EnableMulticast6 joins an IPv6 link-local multicast group for zero-config LAN discovery.
func (n *Node) EnableMulticast6(mcastAddr string) error {
	if mcastAddr == "" {
		mcastAddr = DefaultMulticastAddr6
	}
	gaddr, err := net.ResolveUDPAddr("udp6", mcastAddr)
	if err != nil {
		return fmt.Errorf("resolve ipv6 multicast addr %q: %w", mcastAddr, err)
	}
	var iface *net.Interface
	ifaces, err := net.Interfaces()
	if err == nil {
		for i := range ifaces {
			if ifaces[i].Flags&net.FlagUp == 0 || ifaces[i].Flags&net.FlagMulticast == 0 || ifaces[i].Flags&net.FlagLoopback != 0 {
				continue
			}
			addrs, err := ifaces[i].Addrs()
			if err != nil {
				continue
			}
			hasV6 := false
			for _, a := range addrs {
				if ipnet, ok := a.(*net.IPNet); ok && ipnet.IP != nil && ipnet.IP.To4() == nil && ipnet.IP.To16() != nil {
					hasV6 = true
					break
				}
			}
			if hasV6 {
				iface = &ifaces[i]
				break
			}
		}
	}
	if iface != nil && gaddr.Zone == "" {
		gaddr.Zone = iface.Name
	}
	mc, err := net.ListenMulticastUDP("udp6", iface, gaddr)
	if err != nil {
		return fmt.Errorf("listen ipv6 multicast %q: %w", mcastAddr, err)
	}
	_ = mc.SetReadBuffer(256 * 1024)
	n.Mcast6Conn = mc
	n.Mcast6Addr = gaddr
	return nil
}

func (n *Node) issueToken(ip net.IP, now time.Time) [tokenSize]byte {
	var buf [32 + 16 + 8]byte
	copy(buf[:32], n.tokenSecret[:])
	if ip != nil {
		copy(buf[32:48], ip.To16())
	}
	binary.BigEndian.PutUint64(buf[48:56], uint64(now.Unix()/60))
	sum := sha256.Sum256(buf[:])
	var tok [tokenSize]byte
	copy(tok[:], sum[:tokenSize])
	return tok
}

func (n *Node) verifyToken(ip net.IP, got []byte, now time.Time) bool {
	if len(got) != tokenSize || ip == nil {
		return false
	}
	cur := n.issueToken(ip, now)
	prev := n.issueToken(ip, now.Add(-time.Minute))
	return subtle.ConstantTimeCompare(got, cur[:]) == 1 || subtle.ConstantTimeCompare(got, prev[:]) == 1
}

func (n *Node) recordPingNonce(nonce []byte, now time.Time) {
	if len(nonce) < 8 {
		return
	}
	key := hex.EncodeToString(nonce[:8])
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.pendingPings) >= maxPeers {
		for k, exp := range n.pendingPings {
			if now.After(exp) {
				delete(n.pendingPings, k)
			}
		}
	}
	n.pendingPings[key] = now.Add(30 * time.Second)
}

func (n *Node) consumePingNonce(nonce []byte, now time.Time) bool {
	if len(nonce) < 8 {
		return false
	}
	key := hex.EncodeToString(nonce[:8])
	n.mu.Lock()
	defer n.mu.Unlock()
	exp, ok := n.pendingPings[key]
	if !ok {
		return false
	}
	delete(n.pendingPings, key)
	return !now.After(exp)
}

// SendPing sends a unicast PING and records its nonce for strict PONG verification.
func (n *Node) SendPing(addr *net.UDPAddr) error {
	var payload [10]byte
	_, _ = rand.Read(payload[:8])
	binary.BigEndian.PutUint16(payload[8:10], n.CtrlPort())
	n.recordPingNonce(payload[:8], time.Now())
	return n.SendFrame(addr, Frame{Type: MsgPing, Payload: payload[:]})
}

// SetNetCipher enables fail-closed AES-256-GCM packet auth/encryption and blind HMAC cache keys.
func (n *Node) SetNetCipher(nc *NetCipher) {
	n.NetCipher = nc
	if nc != nil {
		n.Cache.hashFn = nc.BlindNameHash
	} else {
		n.Cache.hashFn = NameHash
	}
}

func (n *Node) sealIfNeeded(frameBytes []byte) ([]byte, error) {
	if n.NetCipher == nil {
		return frameBytes, nil
	}
	return n.NetCipher.Seal(frameBytes, time.Now())
}

func (n *Node) openIfNeeded(raw []byte) ([]byte, error) {
	if n.NetCipher == nil {
		return raw, nil
	}
	return n.NetCipher.Open(raw, time.Now())
}

func (n *Node) broadcastPingTo(mc *net.UDPConn, gaddr *net.UDPAddr) error {
	if mc == nil || gaddr == nil {
		return nil
	}
	var payload [10]byte
	_, _ = rand.Read(payload[:8])
	binary.BigEndian.PutUint16(payload[8:10], n.CtrlPort())
	n.recordPingNonce(payload[:8], time.Now())
	b, err := EncodeFrame(Frame{Type: MsgPing, Payload: payload[:]})
	if err != nil {
		return err
	}
	wire, err := n.sealIfNeeded(b)
	if err != nil {
		return err
	}
	if len(wire) > MaxDatagram {
		return fmt.Errorf("multicast ping exceeds MaxDatagram (%d)", len(wire))
	}
	_, err = n.Conn.WriteToUDP(wire, gaddr)
	return err
}

func (n *Node) ServeMulticast(stop <-chan struct{}) {
	n.serveMulticastLoop(n.McastConn, n.McastAddr, stop)
}

func (n *Node) ServeMulticast6(stop <-chan struct{}) {
	n.serveMulticastLoop(n.Mcast6Conn, n.Mcast6Addr, stop)
}

func (n *Node) serveMulticastLoop(mc *net.UDPConn, gaddr *net.UDPAddr, stop <-chan struct{}) {
	if mc == nil || gaddr == nil {
		return
	}
	if err := n.broadcastPingTo(mc, gaddr); err != nil {
		log.Printf("[ipvp-node %s] initial multicast beacon failed (%s): %v", n.Addr(), gaddr, err)
	}
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				if err := n.broadcastPingTo(mc, gaddr); err != nil {
					log.Printf("[ipvp-node %s] multicast beacon failed (%s): %v", n.Addr(), gaddr, err)
				}
			}
		}
	}()

	buf := make([]byte, 2048)
	for {
		select {
		case <-stop:
			return
		default:
		}
		_ = mc.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
		nr, raddr, err := mc.ReadFromUDP(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			log.Printf("[ipvp-node %s] multicast loop exiting on read error: %v", n.Addr(), err)
			return
		}
		if nr > MaxDatagram {
			continue
		}
		if raddr != nil && !n.limiter.Allow(raddr.IP.String(), time.Now()) {
			continue
		}
		rawPkt, err := n.openIfNeeded(buf[:nr])
		if err != nil {
			n.stats.netDropped.Add(1)
			continue
		}
		f, err := DecodeFrame(rawPkt)
		if err != nil {
			continue
		}
		if f.Type == MsgPing && len(f.Payload) >= 10 {
			peerPort := int(binary.BigEndian.Uint16(f.Payload[8:10]))
			if peerPort > 0 {
				peerAddr := &net.UDPAddr{IP: raddr.IP, Port: peerPort, Zone: raddr.Zone}
				// Ignore self-echoed multicast packets (same unicast control port + local IP).
				if peerPort == int(n.CtrlPort()) && isLocalIP(raddr.IP) {
					continue
				}
				isNew := n.addPeerTracked(peerAddr)
				if pong, err := MakePongFrame(n.CtrlPort(), f.Payload[:8]); err == nil {
					if wire, err := n.sealIfNeeded(pong); err == nil {
						_, _ = n.Conn.WriteToUDP(wire, peerAddr)
					}
				}
				if isNew {
					log.Printf("[ipvp-node %s] discovered LAN peer %s via multicast", n.Addr(), peerAddr)
					// Gossip active records to the newly discovered peer.
					for _, raw := range n.Cache.AllActive(time.Now()) {
						_ = n.SendFrame(peerAddr, Frame{Type: MsgStore, Payload: raw})
					}
				}
			}
			continue
		}
		if f.Type == MsgFindRecord && len(f.Payload) == 32 {
			n.handleFrame(f, raddr)
		}
	}
}

func (n *Node) AddPeer(addr *net.UDPAddr) {
	_ = n.addPeerTracked(addr)
}

func (n *Node) addPeerTracked(addr *net.UDPAddr) bool {
	if addr == nil || addr.String() == n.Conn.LocalAddr().String() {
		return false
	}
	return n.rt.Insert(addr)
}

func (n *Node) Peers() []*net.UDPAddr {
	return n.rt.All()
}

func (n *Node) ClosestPeers(target [32]byte, k int) []*net.UDPAddr {
	return n.rt.Closest(target, k)
}

func (n *Node) SendFrame(addr *net.UDPAddr, f Frame) error {
	b, err := EncodeFrame(f)
	if err != nil {
		return err
	}
	wire, err := n.sealIfNeeded(b)
	if err != nil {
		return err
	}
	if len(wire) > MaxDatagram {
		return fmt.Errorf("frame exceeds MaxDatagram (%d > %d)", len(wire), MaxDatagram)
	}
	_, err = n.Conn.WriteToUDP(wire, addr)
	if err == nil {
		n.stats.packetsOut.Add(1)
	}
	return err
}

func (n *Node) Announce(rawEnv []byte) {
	f := Frame{Type: MsgAnnounce, Payload: rawEnv}
	for _, p := range n.Peers() {
		_ = n.SendFrame(p, f)
	}
}

func (n *Node) Store(rawEnv []byte) {
	if err := n.StoreErr(rawEnv); err != nil {
		log.Printf("[ipvp-node %s] store failed: %v", n.Addr(), err)
	}
}

// StoreErr verifies, caches, and replicates a signed envelope to XOR-closest peers.
func (n *Node) StoreErr(rawEnv []byte) error {
	rec, err := VerifyAndDecodeServiceRecord(rawEnv)
	if err != nil {
		return err
	}
	if _, _, err := n.Cache.Put(rawEnv, time.Now()); err != nil {
		return err
	}
	target := n.Cache.keyFor(rec.FullName)
	f := Frame{Type: MsgStore, Payload: rawEnv}
	var lastErr error
	for _, p := range n.ClosestPeers(target, 6) {
		if err := n.SendFrame(p, f); err != nil {
			lastErr = err
		}
	}
	return lastErr
}

func (n *Node) Serve(stop <-chan struct{}) {
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case now := <-t.C:
				n.Cache.Prune(now)
			}
		}
	}()

	buf := make([]byte, 2048)
	for {
		select {
		case <-stop:
			return
		default:
		}
		_ = n.Conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
		nr, raddr, err := n.Conn.ReadFromUDP(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return
		}
		if nr > MaxDatagram {
			n.stats.invalidFrames.Add(1)
			continue
		}
		if raddr != nil && !n.limiter.Allow(raddr.IP.String(), time.Now()) {
			n.stats.rateLimited.Add(1)
			continue
		}
		rawPkt, err := n.openIfNeeded(buf[:nr])
		if err != nil {
			n.stats.netDropped.Add(1)
			continue
		}
		f, err := DecodeFrame(rawPkt)
		if err != nil {
			n.stats.invalidFrames.Add(1)
			continue
		}
		n.stats.packetsIn.Add(1)
		// Do NOT add sender to peer table until frame passes type-specific validation in handleFrame.
		n.handleFrame(f, raddr)
	}
}

func (n *Node) handleFrame(f Frame, raddr *net.UDPAddr) {
	now := time.Now()
	switch f.Type {
	case MsgPing:
		n.handlePing(f, raddr)
	case MsgPong:
		n.handlePong(f, raddr, now)
	case MsgAnnounce, MsgStore:
		n.handleStore(f, raddr, now)
	case MsgFindRecord:
		n.handleFindRecord(f, raddr, now)
	case MsgFindNode:
		n.handleFindNode(f, raddr)
	}
}

func (n *Node) handlePing(f Frame, raddr *net.UDPAddr) {
	var nonce []byte
	if len(f.Payload) >= 8 {
		nonce = f.Payload[:8]
	}
	// Reply with PONG without admitting the sender until it proves reachability
	// via a valid PONG nonce or a cryptographically verified ANNOUNCE/STORE.
	if pong, err := MakePongFrame(n.CtrlPort(), nonce); err == nil {
		if wire, err := n.sealIfNeeded(pong); err == nil {
			_, _ = n.Conn.WriteToUDP(wire, raddr)
		}
	}
}

func (n *Node) handlePong(f Frame, raddr *net.UDPAddr, now time.Time) {
	if len(f.Payload) >= 10 && n.consumePingNonce(f.Payload[:8], now) {
		n.stats.pongsAccepted.Add(1)
		if pp := int(binary.BigEndian.Uint16(f.Payload[8:10])); pp > 0 {
			n.AddPeer(&net.UDPAddr{IP: raddr.IP, Port: pp})
		}
		return
	}
	n.stats.pongsRejected.Add(1)
}

func (n *Node) handleStore(f Frame, raddr *net.UDPAddr, now time.Time) {
	if len(f.Payload) > 0 && f.Payload[0] == EnvZoneRevocation {
		zr, updated, err := n.Cache.PutZoneRevocation(f.Payload)
		if err != nil {
			n.stats.invalidRecords.Add(1)
			return
		}
		if !updated {
			return
		}
		n.stats.revocationsStored.Add(1)
		n.AddPeer(raddr)
		log.Printf("[ipvp-node %s] stored zone revocation %s.%s seq=%d from %s",
			n.Addr(), zr.ChildLabel, ZoneID(zr.ParentPubKey), zr.Seq, raddr)
		gossip := Frame{Type: MsgStore, Payload: f.Payload}
		for _, p := range n.Peers() {
			if p.String() != raddr.String() {
				_ = n.SendFrame(p, gossip)
			}
		}
		return
	}
	rec, updated, err := n.Cache.Put(f.Payload, now)
	if err != nil {
		n.stats.invalidRecords.Add(1)
		return
	}
	if !updated {
		return
	}
	if rec.TTL == 0 {
		n.stats.revocationsStored.Add(1)
	} else {
		n.stats.recordsStored.Add(1)
	}
	n.AddPeer(raddr)
	log.Printf("[ipvp-node %s] stored %s seq=%d ttl=%d endpoints=%d from %s",
		n.Addr(), rec.FullName, rec.Seq, rec.TTL, len(rec.Endpoints), raddr)
	gossip := Frame{Type: MsgStore, Payload: f.Payload}
	for _, p := range n.Peers() {
		if p.String() != raddr.String() {
			_ = n.SendFrame(p, gossip)
		}
	}
}

func (n *Node) handleFindRecord(f Frame, raddr *net.UDPAddr, now time.Time) {
	if len(f.Payload) != 32 && len(f.Payload) != 32+tokenSize {
		return
	}
	if n.RequireToken && !n.checkChallengeToken(f.Payload, raddr, now) {
		return
	}
	var h [32]byte
	copy(h[:], f.Payload[:32])
	var fields []tlvField
	if _, raw, ok := n.Cache.GetOrRevokedByHash(h, now); ok {
		fields = append(fields, tlvField{Tag: TagRespEnvelope, Val: raw})
	} else {
		fields = n.peerReferrals(h, raddr, 5)
	}
	if payload, err := encodeTLVs(fields); err == nil {
		_ = n.SendFrame(raddr, Frame{Type: MsgRecordResp, Payload: payload})
	}
}

func (n *Node) checkChallengeToken(payload []byte, raddr *net.UDPAddr, now time.Time) bool {
	var tok []byte
	if len(payload) == 32+tokenSize {
		tok = payload[32:]
	}
	if n.verifyToken(raddr.IP, tok, now) {
		return true
	}
	challenge := n.issueToken(raddr.IP, now)
	n.stats.challengesSent.Add(1)
	_ = n.SendFrame(raddr, Frame{Type: MsgChallenge, Payload: challenge[:]})
	return false
}

func (n *Node) handleFindNode(f Frame, raddr *net.UDPAddr) {
	if len(f.Payload) != 32 {
		return
	}
	var target [32]byte
	copy(target[:], f.Payload)
	if payload, err := encodeTLVs(n.peerReferrals(target, raddr, 8)); err == nil {
		_ = n.SendFrame(raddr, Frame{Type: MsgNodeResp, Payload: payload})
	}
}

func (n *Node) peerReferrals(target [32]byte, exclude *net.UDPAddr, k int) []tlvField {
	var fields []tlvField
	for _, p := range n.ClosestPeers(target, k) {
		if p.String() != exclude.String() {
			fields = append(fields, tlvField{Tag: TagRespPeerAddr, Val: []byte(p.String())})
		}
	}
	return fields
}

func (n *Node) Close() error {
	if n.McastConn != nil {
		_ = n.McastConn.Close()
	}
	if n.Mcast6Conn != nil {
		_ = n.Mcast6Conn.Close()
	}
	return n.Conn.Close()
}

// ResolveName queries seed peers and/or LAN multicast until a valid signed record is found.
func ResolveName(name string, seedPeers []string, timeout time.Duration, mcastAddr ...string) (ServiceRecord, []byte, error) {
	mcAddr := ""
	if len(mcastAddr) > 0 {
		mcAddr = mcastAddr[0]
	}
	return ResolveNameWithCipher(name, seedPeers, timeout, mcAddr, nil)
}

type resolveState struct {
	target       [32]byte
	hashFn       func(string) [32]byte
	visited      map[string]bool
	responses    map[string]bool
	queue        []*net.UDPAddr
	found        bool
	firstFoundAt time.Time
	bestRec      ServiceRecord
	bestRaw      []byte
}

func (rs *resolveState) flushQueue(uconn *net.UDPConn, req []byte) {
	for len(rs.queue) > 0 {
		addr := rs.queue[0]
		rs.queue = rs.queue[1:]
		key := addr.String()
		if rs.visited[key] {
			continue
		}
		rs.visited[key] = true
		_, _ = uconn.WriteToUDP(req, addr)
	}
}

func (rs *resolveState) considerEnvelope(raw []byte) {
	rec, err := VerifyAndDecodeServiceRecord(raw)
	if err != nil || rs.hashFn(rec.FullName) != rs.target {
		return
	}
	// Revocation tombstones (ttl==0) always override stale active records at equal or lower seq.
	if rec.TTL == 0 {
		if !rs.found || rec.Seq >= rs.bestRec.Seq {
			if !rs.found {
				rs.firstFoundAt = time.Now()
			}
			rs.bestRec = rec
			rs.bestRaw = nil
			rs.found = true
		}
		return
	}
	if rec.IsExpired(time.Now()) {
		return
	}
	if !rs.found || rec.Seq > rs.bestRec.Seq {
		if !rs.found {
			rs.firstFoundAt = time.Now()
		}
		rs.bestRec = rec
		rs.bestRaw = make([]byte, len(raw))
		copy(rs.bestRaw, raw)
		rs.found = true
	}
}

func (rs *resolveState) processFields(fields []tlvField) {
	for _, fld := range fields {
		switch fld.Tag {
		case TagRespEnvelope:
			rs.considerEnvelope(fld.Val)
		case TagRespPeerAddr:
			if paddr, err := net.ResolveUDPAddr("udp", string(fld.Val)); err == nil && !rs.visited[paddr.String()] {
				rs.queue = append(rs.queue, paddr)
			}
		}
	}
}

func (rs *resolveState) doneWaiting() bool {
	return rs.found && len(rs.queue) == 0 && len(rs.responses) >= len(rs.visited)
}

func prepareFindRequest(target [32]byte, token []byte, nc *NetCipher) ([]byte, error) {
	payload := make([]byte, 32+len(token))
	copy(payload[:32], target[:])
	copy(payload[32:], token)
	req, err := EncodeFrame(Frame{Type: MsgFindRecord, Payload: payload})
	if err != nil || nc == nil {
		return req, err
	}
	return nc.Seal(req, time.Now())
}

func seedResolveQueue(seedPeers []string) []*net.UDPAddr {
	queue := make([]*net.UDPAddr, 0, len(seedPeers))
	for _, p := range seedPeers {
		if p == "" {
			continue
		}
		if addr, err := net.ResolveUDPAddr("udp", p); err == nil {
			queue = append(queue, addr)
		}
	}
	return queue
}

func nextResolveWait(rs *resolveState, collectGrace time.Duration) (time.Duration, bool) {
	wait := 150 * time.Millisecond
	if !rs.found {
		return wait, true
	}
	rem := time.Until(rs.firstFoundAt.Add(collectGrace))
	if rem <= 0 || len(rs.responses) >= len(rs.visited) {
		return 0, false
	}
	if rem < wait {
		return rem, true
	}
	return wait, true
}

func decodeResolveFrame(raw []byte, nc *NetCipher) (Frame, bool) {
	if nc != nil {
		var err error
		if raw, err = nc.Open(raw, time.Now()); err != nil {
			return Frame{}, false
		}
	}
	f, err := DecodeFrame(raw)
	return f, err == nil
}

func ResolveNameWithCipher(
	name string,
	seedPeers []string,
	timeout time.Duration,
	mcAddr string,
	nc *NetCipher,
) (ServiceRecord, []byte, error) {
	if len(seedPeers) == 0 && mcAddr == "" {
		return ServiceRecord{}, nil, errors.New("no peers or multicast address configured for resolution")
	}
	uconn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return ServiceRecord{}, nil, err
	}
	defer uconn.Close()

	hashFn := NameHash
	if nc != nil {
		hashFn = nc.BlindNameHash
	}
	rs := &resolveState{
		target:    hashFn(name),
		hashFn:    hashFn,
		visited:   make(map[string]bool),
		responses: make(map[string]bool),
		queue:     seedResolveQueue(seedPeers),
	}
	req, err := prepareFindRequest(rs.target, nil, nc)
	if err != nil {
		return ServiceRecord{}, nil, err
	}
	if mcAddr != "" {
		if gaddr, err := net.ResolveUDPAddr("udp4", mcAddr); err == nil {
			_, _ = uconn.WriteToUDP(req, gaddr)
		}
	}

	deadline := time.Now().Add(timeout)
	const collectGrace = 120 * time.Millisecond
	buf := make([]byte, 2048)

	for time.Now().Before(deadline) {
		rs.flushQueue(uconn, req)
		wait, keepWaiting := nextResolveWait(rs, collectGrace)
		if !keepWaiting {
			break
		}
		_ = uconn.SetReadDeadline(time.Now().Add(wait))
		nr, raddr, err := uconn.ReadFromUDP(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				if rs.found || len(rs.queue) == 0 {
					break
				}
				continue
			}
			return ServiceRecord{}, nil, err
		}
		if nr > MaxDatagram {
			continue
		}
		f, ok := decodeResolveFrame(buf[:nr], nc)
		if !ok {
			continue
		}
		if f.Type == MsgChallenge && len(f.Payload) == tokenSize && raddr != nil {
			if retryReq, err := prepareFindRequest(rs.target, f.Payload, nc); err == nil {
				_, _ = uconn.WriteToUDP(retryReq, raddr)
			}
			continue
		}
		if f.Type != MsgRecordResp {
			continue
		}
		if raddr != nil {
			rs.responses[raddr.String()] = true
		}
		if fields, err := decodeTLVs(f.Payload); err == nil {
			rs.processFields(fields)
		}
		if rs.doneWaiting() {
			break
		}
	}
	if rs.found {
		if rs.bestRec.TTL == 0 {
			return ServiceRecord{}, nil, fmt.Errorf("record %q has been revoked (seq=%d)", name, rs.bestRec.Seq)
		}
		return rs.bestRec, rs.bestRaw, nil
	}
	return ServiceRecord{}, nil, fmt.Errorf("record not found for %q (mcast=%q)", name, strconv.Quote(mcAddr))
}

func MakePongFrame(ctrlPort uint16, nonce []byte) ([]byte, error) {
	var payload [10]byte
	if len(nonce) >= 8 {
		copy(payload[:8], nonce[:8])
	}
	binary.BigEndian.PutUint16(payload[8:10], ctrlPort)
	return EncodeFrame(Frame{Type: MsgPong, Payload: payload[:]})
}

func isLocalIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	ifaddrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range ifaddrs {
		if ipnet, ok := a.(*net.IPNet); ok && ipnet.IP.Equal(ip) {
			return true
		}
	}
	return false
}
