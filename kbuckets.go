package main

import (
	"crypto/sha256"
	"math/bits"
	"net"
	"sort"
	"sync"
	"time"
)

const (
	numKBuckets = 256
	kBucketSize = 20

	// A peer is seen only when it echoes the nonce of a PING sent to it (handlePong).
	// The sweep pings a peer not seen for peerRefreshAfter and drops one not seen for
	// peerDeadAfter; a full bucket gives up an entry not seen for peerReplaceAfter.
	peerRefreshAfter = 30 * time.Second
	peerDeadAfter    = 120 * time.Second
	peerReplaceAfter = 60 * time.Second
)

// peerInfo is what the table knows about one address besides its bucket.
type peerInfo struct {
	added  time.Time // when it entered the table
	seen   time.Time // its last verified PONG; zero until the first
	pinned bool      // a configured seed: never dropped by the sweep, never saved
}

// RoutingTable is a thread-safe Kademlia-style 256-bucket XOR routing table.
type RoutingTable struct {
	selfID   [32]byte
	maxPeers int

	mu      sync.RWMutex
	buckets [numKBuckets][]*net.UDPAddr
	info    map[string]*peerInfo
	total   int
}

func NewRoutingTable(selfID [32]byte, maxPeers int) *RoutingTable {
	if maxPeers <= 0 {
		maxPeers = 512
	}
	return &RoutingTable{
		selfID:   selfID,
		maxPeers: maxPeers,
		info:     make(map[string]*peerInfo),
	}
}

// BucketIndex returns the Kademlia bucket index [0..255] for target relative to self,
// where 0 is the closest bit difference and 255 is the most significant bit difference.
// Returns -1 if self == target.
func BucketIndex(self, target [32]byte) int {
	for i := 0; i < 32; i++ {
		x := self[i] ^ target[i]
		if x != 0 {
			lz := bits.LeadingZeros8(x)
			return (31-i)*8 + (7 - lz)
		}
	}
	return -1
}

// PeerID hashes a peer's canonical UDP address string into a 32-byte Kademlia ID.
func PeerID(addr *net.UDPAddr) [32]byte {
	return sha256.Sum256([]byte(addr.String()))
}

// Insert adds or promotes addr to the tail (most-recently-seen) of its k-bucket, as an
// address not seen yet: a seed, or a peer read from the state file. It never displaces
// another entry. Returns true if addr was newly inserted.
func (rt *RoutingTable) Insert(addr *net.UDPAddr) bool {
	return rt.put(addr, time.Now(), false)
}

// Seen records a verified PONG from addr at now. A new address enters the table; when
// its bucket is full it takes the place of the entry seen least recently, if that one
// was never seen or not for peerReplaceAfter, and is refused otherwise. Returns true if
// addr is admitted now: newly inserted, or in the table but never seen before or not for
// peerDeadAfter, as a configured seed is.
func (rt *RoutingTable) Seen(addr *net.UDPAddr, now time.Time) bool {
	return rt.put(addr, now, true)
}

func (rt *RoutingTable) put(addr *net.UDPAddr, now time.Time, seen bool) bool {
	if addr == nil {
		return false
	}
	id := PeerID(addr)
	idx := BucketIndex(rt.selfID, id)
	if idx < 0 {
		return false
	}
	key := addr.String()

	rt.mu.Lock()
	defer rt.mu.Unlock()

	b := rt.buckets[idx]
	for i, existing := range b {
		if existing.String() == key {
			// Move to tail (most recently seen).
			copy(b[i:], b[i+1:])
			b[len(b)-1] = addr
			rt.buckets[idx] = b
			if !seen {
				return false
			}
			// A configured seed is in the table before it ever answers; its first
			// answer, or its first after peerDeadAfter of silence (a phone back from
			// the background), admits it as a new peer would be, so it gets our cache.
			pi := rt.info[key]
			back := pi.seen.IsZero() || now.Sub(pi.seen) > peerDeadAfter
			pi.seen = now
			return back
		}
	}
	if len(b) >= kBucketSize {
		victim := -1
		if seen {
			victim = rt.stalestLocked(b, now)
		}
		if victim < 0 {
			return false
		}
		delete(rt.info, b[victim].String())
		b = append(b[:victim:victim], b[victim+1:]...)
		rt.total--
	}
	if rt.total >= rt.maxPeers {
		rt.buckets[idx] = b
		return false
	}
	rt.buckets[idx] = append(b, addr)
	pi := &peerInfo{added: now}
	if seen {
		pi.seen = now
	}
	rt.info[key] = pi
	rt.total++
	return true
}

// stalestLocked returns the index in b of the unpinned entry seen least recently, if it
// was never seen or not for peerReplaceAfter, or -1.
func (rt *RoutingTable) stalestLocked(b []*net.UDPAddr, now time.Time) int {
	victim := -1
	var oldest time.Time
	for i, e := range b {
		pi := rt.info[e.String()]
		if pi.pinned || (!pi.seen.IsZero() && now.Sub(pi.seen) <= peerReplaceAfter) {
			continue
		}
		if victim < 0 || pi.seen.Before(oldest) {
			victim, oldest = i, pi.seen
		}
	}
	return victim
}

// Pin marks addr, already in the table, as a configured seed.
func (rt *RoutingTable) Pin(addr *net.UDPAddr) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if pi, ok := rt.info[addr.String()]; ok {
		pi.pinned = true
	}
}

// Sweep drops every unpinned entry not seen for peerDeadAfter (counted from when it
// entered the table if it was never seen) and returns the entries left to PING: those
// never seen or not for peerRefreshAfter.
func (rt *RoutingTable) Sweep(now time.Time) (ping, dropped []*net.UDPAddr) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	for idx, b := range rt.buckets {
		if len(b) == 0 {
			continue
		}
		kept := make([]*net.UDPAddr, 0, len(b))
		for _, a := range b {
			pi := rt.info[a.String()]
			last := pi.seen
			if last.IsZero() {
				last = pi.added
			}
			if !pi.pinned && now.Sub(last) > peerDeadAfter {
				dropped = append(dropped, a)
				delete(rt.info, a.String())
				rt.total--
				continue
			}
			kept = append(kept, a)
			if pi.seen.IsZero() || now.Sub(pi.seen) > peerRefreshAfter {
				ping = append(ping, a)
			}
		}
		rt.buckets[idx] = kept
	}
	return ping, dropped
}

// Quiet reports whether addr is worth a PING: not in the table, or not seen for
// peerRefreshAfter (never, for a seed or a peer read from the state file).
func (rt *RoutingTable) Quiet(addr *net.UDPAddr, now time.Time) bool {
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	pi, ok := rt.info[addr.String()]
	return !ok || pi.seen.IsZero() || now.Sub(pi.seen) > peerRefreshAfter
}

// Live counts the entries seen within peerDeadAfter of now.
func (rt *RoutingTable) Live(now time.Time) int {
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	n := 0
	for _, pi := range rt.info {
		if !pi.seen.IsZero() && now.Sub(pi.seen) <= peerDeadAfter {
			n++
		}
	}
	return n
}

// Persistable returns the unpinned entries seen within peerDeadAfter of now: the ones
// worth writing to the state file. Seeds come back from the configuration.
func (rt *RoutingTable) Persistable(now time.Time) []*net.UDPAddr {
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	var out []*net.UDPAddr
	for i := 0; i < numKBuckets; i++ {
		for _, a := range rt.buckets[i] {
			pi := rt.info[a.String()]
			if !pi.pinned && !pi.seen.IsZero() && now.Sub(pi.seen) <= peerDeadAfter {
				out = append(out, a)
			}
		}
	}
	return out
}

// Contains reports whether addr is already in the table.
func (rt *RoutingTable) Contains(addr *net.UDPAddr) bool {
	if addr == nil {
		return false
	}
	idx := BucketIndex(rt.selfID, PeerID(addr))
	if idx < 0 {
		return false
	}
	key := addr.String()
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	for _, existing := range rt.buckets[idx] {
		if existing.String() == key {
			return true
		}
	}
	return false
}

func (rt *RoutingTable) All() []*net.UDPAddr {
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	out := make([]*net.UDPAddr, 0, rt.total)
	for i := 0; i < numKBuckets; i++ {
		out = append(out, rt.buckets[i]...)
	}
	return out
}

func (rt *RoutingTable) Len() int {
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	return rt.total
}

// Closest returns up to k peers sorted by ascending XOR distance to target.
// Live peers come first, so an address that never answered or went quiet takes a slot
// only when there are fewer than k live ones (a seed not yet answered, for one).
func (rt *RoutingTable) Closest(target [32]byte, k int) []*net.UDPAddr {
	if k <= 0 {
		return nil
	}
	now := time.Now()
	rt.mu.RLock()
	peers := make([]*net.UDPAddr, 0, rt.total)
	live := make(map[string]bool, rt.total)
	for i := 0; i < numKBuckets; i++ {
		for _, a := range rt.buckets[i] {
			peers = append(peers, a)
			pi := rt.info[a.String()]
			live[a.String()] = !pi.seen.IsZero() && now.Sub(pi.seen) <= peerDeadAfter
		}
	}
	rt.mu.RUnlock()
	sort.Slice(peers, func(i, j int) bool {
		li, lj := live[peers[i].String()], live[peers[j].String()]
		if li != lj {
			return li
		}
		di := XORDistance(target, PeerID(peers[i]))
		dj := XORDistance(target, PeerID(peers[j]))
		return XORLess(di, dj)
	})
	if len(peers) > k {
		return peers[:k]
	}
	return peers
}
