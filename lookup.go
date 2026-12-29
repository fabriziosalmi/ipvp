package main

import (
	"net"
	"sync"
	"time"
)

// When a lookup from this machine misses, the node asks around before it answers: the relay
// group and the multicast groups it listens on. A datagram lost on the way, or a member that
// joined the relay while pushes were held back, then costs one lookup and not a TTL. The
// answers are stored as a STORE would be, and the local client is answered as soon as one
// arrives, or after lookupWait with what the node has.
//
// Only a client on loopback starts this, so a query that arrives from the network never
// makes the node ask the network in turn; and only under a net_key (asksAround).

const (
	lookupWait = 500 * time.Millisecond
	maxLookups = 64
)

type lookups struct {
	mu      sync.Mutex
	waiting map[[32]byte]chan struct{}
}

// asksAround: only under a net_key, where a datagram that did not open under it is dropped,
// so a forged answer or challenge cannot make the node send for it. The relay needs one too.
func (n *Node) asksAround() bool {
	return n.NetCipher != nil && (n.RelayJoined() || n.McastConn != nil || n.Mcast6Conn != nil)
}

// askAround starts a lookup of h, or joins the one under way. The channel closes when an
// answer for h is cached. It reports false when maxLookups are under way.
func (n *Node) askAround(h [32]byte) (chan struct{}, bool) {
	n.lk.mu.Lock()
	if n.lk.waiting == nil {
		n.lk.waiting = make(map[[32]byte]chan struct{})
	}
	if ch, ok := n.lk.waiting[h]; ok {
		n.lk.mu.Unlock()
		return ch, true
	}
	if len(n.lk.waiting) >= maxLookups {
		n.lk.mu.Unlock()
		return nil, false
	}
	ch := make(chan struct{})
	n.lk.waiting[h] = ch
	n.lk.mu.Unlock()

	f := Frame{Type: MsgFindRecord, Payload: h[:]}
	n.sendViaRelay(f)
	if n.McastConn != nil && n.McastAddr != nil {
		_ = n.SendFrame(n.McastAddr, f)
	}
	if n.Mcast6Conn != nil && n.Mcast6Addr != nil {
		_ = n.SendFrame(n.Mcast6Addr, f)
	}
	return ch, true
}

// answerLater answers the local client once the lookup of h ends.
func (n *Node) answerLater(h [32]byte, ch chan struct{}, raddr *net.UDPAddr) {
	t := time.NewTimer(lookupWait)
	select {
	case <-ch:
	case <-t.C:
	}
	t.Stop()
	n.lk.mu.Lock()
	if n.lk.waiting[h] == ch {
		delete(n.lk.waiting, h)
	}
	n.lk.mu.Unlock()
	n.replyFindRecord(h, raddr, time.Now())
}

func (n *Node) lookupsUnderWay() bool {
	n.lk.mu.Lock()
	defer n.lk.mu.Unlock()
	return len(n.lk.waiting) > 0
}

// handleLookupAnswer stores the envelopes of an answer while lookups are under way, then
// ends each lookup it answered. Outside a lookup an answer is ignored, as before.
func (n *Node) handleLookupAnswer(f Frame, now time.Time) {
	if !n.lookupsUnderWay() {
		return
	}
	fields, err := decodeTLVs(f.Payload)
	if err != nil {
		return
	}
	for _, fl := range fields {
		if fl.Tag != TagRespEnvelope {
			continue
		}
		if _, _, err := n.Cache.Put(fl.Val, now); err != nil {
			_, _, _ = n.Cache.PutZoneRevocation(fl.Val)
		}
	}
	n.lk.mu.Lock()
	defer n.lk.mu.Unlock()
	for h, ch := range n.lk.waiting {
		if _, ok := n.Cache.LookupForPeer(h, now); ok {
			close(ch)
			delete(n.lk.waiting, h)
		}
	}
}

// handleLookupChallenge asks again, with the token, a node on a multicast group that
// answered a lookup with a challenge. A challenge through the relay is not expected: queries
// that come through it are answered without one.
func (n *Node) handleLookupChallenge(f Frame, raddr *net.UDPAddr) {
	if len(f.Payload) != tokenSize || raddr == nil || n.isRelay(raddr) {
		return
	}
	n.lk.mu.Lock()
	hashes := make([][32]byte, 0, len(n.lk.waiting))
	for h := range n.lk.waiting {
		hashes = append(hashes, h)
	}
	n.lk.mu.Unlock()
	for _, h := range hashes {
		payload := append(append(make([]byte, 0, 32+tokenSize), h[:]...), f.Payload...)
		_ = n.SendFrame(raddr, Frame{Type: MsgFindRecord, Payload: payload})
	}
}
