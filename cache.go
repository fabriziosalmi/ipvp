package main

import (
	"crypto/subtle"
	"errors"
	"sync"
	"time"
)

type cachedEntry struct {
	Record   ServiceRecord
	Raw      []byte
	StoredAt time.Time
	Revoked  bool
}

const maxCacheEntries = 4096

// RecordCache stores cryptographically verified IPVP records with monotonic seq enforcement.
type RecordCache struct {
	mu          sync.RWMutex
	entries     map[[32]byte]cachedEntry
	zoneRevokes map[[32]byte]ZoneRevocation
	hashFn      func(string) [32]byte
}

func NewRecordCache() *RecordCache {
	return &RecordCache{
		entries:     make(map[[32]byte]cachedEntry),
		zoneRevokes: make(map[[32]byte]ZoneRevocation),
		hashFn:      NameHash,
	}
}

// PutZoneRevocation verifies and records a parent-signed child-zone revocation tombstone.
// Any cached or future ServiceRecord whose delegation chain crosses (parent, child_label) is rejected.
func (c *RecordCache) PutZoneRevocation(raw []byte) (ZoneRevocation, bool, error) {
	zr, err := VerifyAndDecodeZoneRevocation(raw)
	if err != nil {
		return ZoneRevocation{}, false, err
	}
	key := ZoneRevocationKey(zr.ParentPubKey, zr.ChildLabel)
	c.mu.Lock()
	defer c.mu.Unlock()
	if prev, ok := c.zoneRevokes[key]; ok && zr.Seq <= prev.Seq {
		return prev, false, nil
	}
	c.zoneRevokes[key] = zr
	return zr, true, nil
}

func (c *RecordCache) isDelegationRevokedLocked(rec ServiceRecord) bool {
	if len(c.zoneRevokes) == 0 || len(rec.Delegations) == 0 {
		return false
	}
	for _, rawDel := range rec.Delegations {
		del, err := VerifyAndDecodeDelegation(rawDel)
		if err != nil {
			return true
		}
		if _, revoked := c.zoneRevokes[ZoneRevocationKey(del.ParentPubKey, del.ChildLabel)]; revoked {
			return true
		}
	}
	return false
}

func (c *RecordCache) keyFor(name string) [32]byte {
	if c.hashFn != nil {
		return c.hashFn(name)
	}
	return NameHash(name)
}

// Put verifies the raw signed envelope and stores it only if it passes monotonicity checks.
func (c *RecordCache) Put(raw []byte, now time.Time) (ServiceRecord, bool, error) {
	rec, err := VerifyAndDecodeServiceRecord(raw)
	if err != nil {
		return ServiceRecord{}, false, err
	}
	key := c.keyFor(rec.FullName)

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.isDelegationRevokedLocked(rec) {
		return ServiceRecord{}, false, errors.New("delegated child zone has been revoked by parent")
	}

	if prev, ok := c.entries[key]; ok {
		// Enforce matching root identity for the same full name (defense in depth).
		if subtle.ConstantTimeCompare(prev.Record.RootPubKey, rec.RootPubKey) != 1 {
			return ServiceRecord{}, false, errors.New("root pubkey mismatch for cached name")
		}
		// Reject replays with lower or equal seq (unless identical bytes).
		if rec.Seq < prev.Record.Seq {
			return ServiceRecord{}, false, errors.New("stale sequence number (possible replay)")
		}
		if rec.Seq == prev.Record.Seq {
			return prev.Record, false, nil
		}
	}

	if _, exists := c.entries[key]; !exists && len(c.entries) >= maxCacheEntries {
		c.pruneLocked(now)
		if len(c.entries) >= maxCacheEntries {
			return ServiceRecord{}, false, errors.New("record cache full")
		}
	}

	cp := make([]byte, len(raw))
	copy(cp, raw)
	revoked := rec.TTL == 0
	c.entries[key] = cachedEntry{
		Record:   rec,
		Raw:      cp,
		StoredAt: now,
		Revoked:  revoked,
	}
	return rec, true, nil
}

// Prune removes expired non-revoked records and very old revocation tombstones.
func (c *RecordCache) Prune(now time.Time) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pruneLocked(now)
}

func (c *RecordCache) pruneLocked(now time.Time) int {
	removed := 0
	for k, e := range c.entries {
		if !e.Revoked && e.Record.IsExpired(now) {
			delete(c.entries, k)
			removed++
		} else if e.Revoked && now.Sub(e.StoredAt) > 24*time.Hour {
			delete(c.entries, k)
			removed++
		}
	}
	return removed
}

// Get returns a verified, non-expired, non-revoked record by its 32-byte name hash.
func (c *RecordCache) GetByHash(h [32]byte, now time.Time) (ServiceRecord, []byte, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	e, ok := c.entries[h]
	if !ok {
		return ServiceRecord{}, nil, false
	}
	if e.Revoked || e.Record.IsExpired(now) || c.isDelegationRevokedLocked(e.Record) {
		return ServiceRecord{}, nil, false
	}
	cp := make([]byte, len(e.Raw))
	copy(cp, e.Raw)
	return e.Record, cp, true
}

// GetOrRevokedByHash returns active records OR signed revocation tombstones (ttl=0)
// so peers and resolvers can reject stale lower-seq records from other nodes.
func (c *RecordCache) GetOrRevokedByHash(h [32]byte, now time.Time) (ServiceRecord, []byte, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	e, ok := c.entries[h]
	if !ok {
		return ServiceRecord{}, nil, false
	}
	if !e.Revoked && e.Record.IsExpired(now) {
		return ServiceRecord{}, nil, false
	}
	cp := make([]byte, len(e.Raw))
	copy(cp, e.Raw)
	return e.Record, cp, true
}

func (c *RecordCache) Get(name string, now time.Time) (ServiceRecord, []byte, bool) {
	return c.GetByHash(c.keyFor(name), now)
}

func (c *RecordCache) AllActive(now time.Time) [][]byte {
	c.mu.RLock()
	defer c.mu.RUnlock()
	var out [][]byte
	for _, e := range c.entries {
		if e.Revoked || e.Record.IsExpired(now) || c.isDelegationRevokedLocked(e.Record) {
			continue
		}
		cp := make([]byte, len(e.Raw))
		copy(cp, e.Raw)
		out = append(out, cp)
	}
	return out
}

// AllForPersistence returns active records plus revoked tombstones (to preserve anti-replay seq across restarts).
func (c *RecordCache) AllForPersistence(now time.Time) [][]byte {
	c.mu.RLock()
	defer c.mu.RUnlock()
	var out [][]byte
	for _, e := range c.entries {
		if !e.Revoked && e.Record.IsExpired(now) {
			continue
		}
		cp := make([]byte, len(e.Raw))
		copy(cp, e.Raw)
		out = append(out, cp)
	}
	return out
}

// XORDistance computes Kademlia-style XOR distance between two 32-byte IDs.
func XORDistance(a, b [32]byte) [32]byte {
	var d [32]byte
	for i := range a {
		d[i] = a[i] ^ b[i]
	}
	return d
}

func XORLess(a, b [32]byte) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}
