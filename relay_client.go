package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"log"
	"net"
	"sync"
	"time"
)

const (
	relayKeepalive    = 20 * time.Second // well under relayClientTTL
	relayPushInterval = 2 * time.Second  // at most one join-triggered cache push per window
)

// RelayGroup derives the 16-byte relay group token from the network key, so every member of
// a private network lands in the same relay group without ever showing net_key to the relay.
func (nc *NetCipher) RelayGroup() [RelayGroupSize]byte {
	mac := hmac.New(sha256.New, nc.key[:])
	mac.Write([]byte("ipvp-relay-group-v1"))
	var g [RelayGroupSize]byte
	copy(g[:], mac.Sum(nil))
	return g
}

// relayLink is a node's membership in one blind relay group.
type relayLink struct {
	addr  *net.UDPAddr
	group [RelayGroupSize]byte

	mu       sync.Mutex
	joined   bool
	lastPush time.Time
}

// EnableRelay makes the node a member of the blind relay group derived from its net_key.
// Every gossip frame is also forwarded through the relay, and frames delivered by the relay
// are handled as if they came from a peer, with replies sent back through the relay.
func (n *Node) EnableRelay(relayAddr string) error {
	if n.NetCipher == nil {
		return errors.New("relay requires --net-key: the relay group and payload sealing derive from it")
	}
	ua, err := net.ResolveUDPAddr("udp", relayAddr)
	if err != nil {
		return fmt.Errorf("resolve relay %q: %w", relayAddr, err)
	}
	n.relay = &relayLink{addr: ua, group: n.NetCipher.RelayGroup()}
	return nil
}

// RelayJoined reports whether the relay confirmed our registration.
func (n *Node) RelayJoined() bool {
	if n.relay == nil {
		return false
	}
	n.relay.mu.Lock()
	defer n.relay.mu.Unlock()
	return n.relay.joined
}

func (n *Node) isRelay(addr *net.UDPAddr) bool {
	return n.relay != nil && addr != nil && addr.Port == n.relay.addr.Port && addr.IP.Equal(n.relay.addr.IP)
}

func (n *Node) relayRegister(cookie []byte) {
	pkt := make([]byte, relayRegisterSize)
	pkt[0] = RelayOpRegister
	copy(pkt[1:relayHeaderSize], n.relay.group[:])
	copy(pkt[relayHeaderSize:], cookie)
	_, _ = n.Conn.WriteToUDP(pkt, n.relay.addr)
}

// ServeRelay keeps the relay registration alive until stop is closed.
func (n *Node) ServeRelay(stop <-chan struct{}) {
	if n.relay == nil {
		return
	}
	n.relayRegister(nil)
	t := time.NewTicker(relayKeepalive)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			n.relayRegister(nil)
		}
	}
}

// writeWire sends an already sealed datagram, wrapping it as a relay FORWARD when addr is the relay.
func (n *Node) writeWire(wire []byte, addr *net.UDPAddr) error {
	dst := addr
	if n.isRelay(addr) {
		pkt := make([]byte, 0, relayHeaderSize+len(wire))
		pkt = append(pkt, RelayOpForward)
		pkt = append(pkt, n.relay.group[:]...)
		wire, dst = append(pkt, wire...), n.relay.addr
	}
	sent, err := n.Conn.WriteToUDP(wire, dst)
	n.stats.bytesOut.Add(uint64(max(sent, 0)))
	return err
}

// sendViaRelay forwards f to every other member of the relay group, once joined.
func (n *Node) sendViaRelay(f Frame) {
	if n.RelayJoined() {
		_ = n.SendFrame(n.relay.addr, f)
	}
}

// handleRelayPacket processes a datagram whose UDP source is the relay. It returns the inner
// sealed datagram for normal processing when the packet is a DELIVER, or nil.
func (n *Node) handleRelayPacket(pkt []byte) []byte {
	if len(pkt) < relayHeaderSize || !hmac.Equal(pkt[1:relayHeaderSize], n.relay.group[:]) {
		return nil
	}
	switch pkt[0] {
	case RelayOpCookie:
		if len(pkt) == relayRegisterSize {
			n.relayRegister(pkt[relayHeaderSize:])
		}
	case RelayOpRegistered:
		n.relay.mu.Lock()
		first := !n.relay.joined
		n.relay.joined = true
		n.relay.mu.Unlock()
		if first {
			log.Printf("[ipvp-node %s] joined relay %s", n.Addr(), n.relay.addr)
			// Announce ourselves: members answer a relayed PING by pushing their records.
			_ = n.SendPing(n.relay.addr)
			n.pushCacheViaRelay(time.Now(), true)
		}
	case RelayOpForward:
		if len(pkt) > relayHeaderSize {
			return pkt[relayHeaderSize:]
		}
	}
	return nil
}

// pushCacheViaRelay sends zone revocations and active records to the relay group. Pushes
// triggered by other members joining (a relayed PING) happen at most once per
// relayPushInterval, so a burst of joins cannot turn into a burst of pushes; our own
// one-time push on joining (own=true) is not throttled and does not consume the window.
func (n *Node) pushCacheViaRelay(now time.Time, own bool) {
	if !n.RelayJoined() {
		return
	}
	if !own {
		n.relay.mu.Lock()
		if !n.relay.lastPush.IsZero() && now.Sub(n.relay.lastPush) < relayPushInterval {
			n.relay.mu.Unlock()
			return
		}
		n.relay.lastPush = now
		n.relay.mu.Unlock()
	}
	for _, raw := range n.Cache.AllZoneRevocations() {
		_ = n.SendFrame(n.relay.addr, Frame{Type: MsgStore, Payload: raw})
	}
	for _, raw := range n.Cache.AllActive(now) {
		_ = n.SendFrame(n.relay.addr, Frame{Type: MsgStore, Payload: raw})
	}
}
