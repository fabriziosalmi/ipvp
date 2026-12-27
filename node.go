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
	"sync"
	"time"
)

const (
	DefaultMulticastAddr  = "239.255.73.57:7356"
	DefaultMulticastAddr6 = "[ff02::7357]:7356"
	tokenSize             = 16
	// defaultStrictToken is the --strict-token default of every node: NewNode, the `node`
	// flag and the `up` config (strict_token) all start from it.
	defaultStrictToken = true
)

// Node is a decentralized IPVP control-plane peer speaking binary TLV over UDP.
type Node struct {
	ID         [32]byte
	Conn       *net.UDPConn
	McastConn  *net.UDPConn
	McastAddr  *net.UDPAddr
	Mcast6Conn *net.UDPConn
	Mcast6Addr *net.UDPAddr
	Cache      *RecordCache
	NetCipher  *NetCipher // Optional offline-shared AES-256-GCM admission key (fail-closed silent drop).
	// RequireToken (true unless the caller turns it off) makes an unproven address echo a
	// stateless MsgChallenge token before FIND_RECORD or FIND_NODE is answered.
	RequireToken bool
	tokenSecret  [32]byte
	limiter      *ipRateLimiter
	stats        nodeCounters
	relay        *relayLink   // Optional blind relay membership (EnableRelay).
	replay       *replayCache // Nonces of opened sealed datagrams (used with NetCipher).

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
		RequireToken: defaultStrictToken,
		replay:       newReplayCache(),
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
		n.rt.Pin(addr)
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

// localDialAddr turns a listen address into one local clients can send to: an unspecified
// host (":7357", "0.0.0.0", "[::]") becomes 127.0.0.1, because macOS refuses sendto [::].
func localDialAddr(listenAddr string) string {
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return listenAddr
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		return net.JoinHostPort("127.0.0.1", port)
	}
	return listenAddr
}

func (n *Node) sealIfNeeded(frameBytes []byte) ([]byte, error) {
	if n.NetCipher == nil {
		return frameBytes, nil
	}
	return n.NetCipher.Seal(frameBytes, time.Now())
}

// openIfNeeded authenticates a sealed datagram and refuses one whose nonce this node has
// already opened, so a captured datagram cannot be replayed inside the timestamp window.
func (n *Node) openIfNeeded(raw []byte) ([]byte, error) {
	if n.NetCipher == nil {
		return raw, nil
	}
	now := time.Now()
	plain, err := n.NetCipher.Open(raw, now)
	if err != nil {
		n.stats.netDropped.Add(1)
		return nil, err
	}
	switch n.replay.check(raw[:NetNonceSize], now) {
	case replaySeen:
		n.stats.replaysDropped.Add(1)
		return nil, errReplayed
	case replayFull:
		n.stats.replayCacheFull.Add(1)
		return nil, errReplayCacheFull
	}
	return plain, nil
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
				// The group socket also accepts unicast, and the source IP and the advertised
				// port are the sender's choice: a PING here proves nothing. Answer with one
				// probe PING, the same size as the PING received, and admit the peer (and push
				// the cache) only when it echoes the nonce from that address (handlePong).
				n.probePeer(peerAddr)
			}
			continue
		}
		switch f.Type {
		case MsgFindRecord:
			if len(f.Payload) == 32 {
				n.handleFrame(f, raddr)
			}
		case MsgAnnounce, MsgStore:
			// revoke/rotate/revoke-zone/announce-host --mcast publish straight to the group.
			n.handleFrame(f, raddr)
		}
	}
}

// pushCacheTo sends zone revocations, then active records, to a newly discovered peer.
func (n *Node) pushCacheTo(addr *net.UDPAddr) {
	for _, raw := range n.Cache.AllZoneRevocations() {
		_ = n.SendFrame(addr, Frame{Type: MsgStore, Payload: raw})
	}
	for _, raw := range n.Cache.AllActive(time.Now()) {
		_ = n.SendFrame(addr, Frame{Type: MsgStore, Payload: raw})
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

// markSeen records a verified PONG from addr; it returns true if addr is a new peer.
func (n *Node) markSeen(addr *net.UDPAddr, now time.Time) bool {
	if addr == nil || addr.String() == n.Conn.LocalAddr().String() {
		return false
	}
	return n.rt.Seen(addr, now)
}

// sweepPeers drops the peers that stopped answering and PINGs the ones not seen lately.
func (n *Node) sweepPeers(now time.Time) {
	ping, dropped := n.rt.Sweep(now)
	for _, p := range dropped {
		log.Printf("[ipvp-node %s] dropped peer %s (no PONG for %s)", n.Addr(), p, peerDeadAfter)
	}
	for _, p := range ping {
		_ = n.SendPing(p)
	}
}

// LivePeers counts the peers that answered a PING within peerDeadAfter of now.
func (n *Node) LivePeers(now time.Time) int {
	return n.rt.Live(now)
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
	err = n.writeWire(wire, addr)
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
	n.sendViaRelay(f)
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
	n.sendViaRelay(f)
	return lastErr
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
