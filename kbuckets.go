package main

import (
	"crypto/sha256"
	"math/bits"
	"net"
	"sort"
	"sync"
)

const (
	numKBuckets = 256
	kBucketSize = 20
)

// RoutingTable is a thread-safe Kademlia-style 256-bucket XOR routing table.
type RoutingTable struct {
	selfID   [32]byte
	maxPeers int

	mu      sync.RWMutex
	buckets [numKBuckets][]*net.UDPAddr
	total   int
}

func NewRoutingTable(selfID [32]byte, maxPeers int) *RoutingTable {
	if maxPeers <= 0 {
		maxPeers = 512
	}
	return &RoutingTable{
		selfID:   selfID,
		maxPeers: maxPeers,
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

// Insert adds or promotes addr to the tail (most-recently-seen) of its k-bucket.
// Returns true if addr was newly inserted.
func (rt *RoutingTable) Insert(addr *net.UDPAddr) bool {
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
			return false
		}
	}
	if rt.total >= rt.maxPeers || len(b) >= kBucketSize {
		return false
	}
	rt.buckets[idx] = append(b, addr)
	rt.total++
	return true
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
func (rt *RoutingTable) Closest(target [32]byte, k int) []*net.UDPAddr {
	if k <= 0 {
		return nil
	}
	peers := rt.All()
	sort.Slice(peers, func(i, j int) bool {
		di := XORDistance(target, PeerID(peers[i]))
		dj := XORDistance(target, PeerID(peers[j]))
		return XORLess(di, dj)
	})
	if len(peers) > k {
		return peers[:k]
	}
	return peers
}
