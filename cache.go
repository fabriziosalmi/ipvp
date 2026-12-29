package main

import (
	"crypto/subtle"
	"errors"
	"sync"
	"sync/atomic"
	"time"
)

type cachedEntry struct {
	Record   ServiceRecord
	Raw      []byte
	StoredAt time.Time
	Revoked  bool
	// Own: published by this node, never evicted. chain: the zone revocation keys of the
	// record's delegation hops. used: unix time of the last lookup that answered with it.
	Own   bool
	chain [][32]byte
	used  *atomic.Int64
}

const (
	maxCacheEntries    = 4096
	maxZoneRevocations = 1024
	// expiredRetention keeps an expired record as a seq high-water mark long enough that any
	// older, lower-seq record signed for the same name has expired too (TTL cap + clock skew).
	expiredRetention = (MaxTTLSeconds + MaxClockSkewSec) * time.Second
)

type zoneRevEntry struct {
	ZR  ZoneRevocation
	Raw []byte
}

// RecordCache stores cryptographically verified IPVP records with monotonic seq enforcement.
type RecordCache struct {
	mu          sync.RWMutex
	entries     map[[32]byte]cachedEntry
	zoneRevokes map[[32]byte]zoneRevEntry
	evicted     int // entries dropped to make room
	hashFn      func(string) [32]byte
}

func NewRecordCache() *RecordCache {
	return &RecordCache{
		entries:     make(map[[32]byte]cachedEntry),
		zoneRevokes: make(map[[32]byte]zoneRevEntry),
		hashFn:      NameHash,
	}
}

// PutZoneRevocation verifies and records a parent-signed child-zone revocation tombstone.
// Any cached or future ServiceRecord whose delegation chain crosses (parent, child_label) is rejected.
// The table is capped at maxZoneRevocations: when it is full, an expired revocation, then
// one that cuts no cached record, makes room; only then is a new key refused.
func (c *RecordCache) PutZoneRevocation(raw []byte) (ZoneRevocation, bool, error) {
	return c.PutZoneRevocationAt(raw, time.Now())
}

// PutZoneRevocationAt is PutZoneRevocation at time now. A revocation older than
// zoneRevocationLife is refused: every delegation it could cut has expired.
func (c *RecordCache) PutZoneRevocationAt(raw []byte, now time.Time) (ZoneRevocation, bool, error) {
	zr, err := VerifyAndDecodeZoneRevocation(raw)
	if err != nil {
		return ZoneRevocation{}, false, err
	}
	if zoneRevocationExpired(zr, now) {
		return ZoneRevocation{}, false, errors.New("zone revocation expired")
	}
	key := ZoneRevocationKey(zr.ParentPubKey, zr.ChildLabel)
	c.mu.Lock()
	defer c.mu.Unlock()
	prev, exists := c.zoneRevokes[key]
	if exists && zr.Seq <= prev.ZR.Seq {
		return prev.ZR, false, nil
	}
	if !exists && len(c.zoneRevokes) >= maxZoneRevocations && !c.makeRoomForRevocationLocked(now) {
		return ZoneRevocation{}, false, errors.New("zone revocation table full")
	}
	cp := make([]byte, len(raw))
	copy(cp, raw)
	c.zoneRevokes[key] = zoneRevEntry{ZR: zr, Raw: cp}
	return zr, true, nil
}

// AllZoneRevocations returns every stored zone revocation envelope (for persistence and gossip).
func (c *RecordCache) AllZoneRevocations() [][]byte {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([][]byte, 0, len(c.zoneRevokes))
	now := time.Now()
	for _, e := range c.zoneRevokes {
		if zoneRevocationExpired(e.ZR, now) {
			continue
		}
		cp := make([]byte, len(e.Raw))
		copy(cp, e.Raw)
		out = append(out, cp)
	}
	return out
}

// revokingEnvelopesLocked returns the zone revocation envelopes that cut rec's delegation chain.
// A chain hop that no longer verifies counts as revoked, with no envelope to show for it.
func (c *RecordCache) revokingEnvelopesLocked(rec ServiceRecord) (revoked bool, envs [][]byte) {
	if len(c.zoneRevokes) == 0 || len(rec.Delegations) == 0 {
		return false, nil
	}
	for _, rawDel := range rec.Delegations {
		del, err := VerifyAndDecodeDelegation(rawDel)
		if err != nil {
			return true, envs
		}
		e, ok := c.zoneRevokes[ZoneRevocationKey(del.ParentPubKey, del.ChildLabel)]
		if ok && !zoneRevocationExpired(e.ZR, time.Now()) {
			revoked = true
			envs = append(envs, e.Raw)
		}
	}
	return revoked, envs
}

func (c *RecordCache) isDelegationRevokedLocked(rec ServiceRecord) bool {
	revoked, _ := c.revokingEnvelopesLocked(rec)
	return revoked
}

func (c *RecordCache) keyFor(name string) [32]byte {
	if c.hashFn != nil {
		return c.hashFn(name)
	}
	return NameHash(name)
}

// Put verifies the raw signed envelope and stores it only if it passes monotonicity checks.
func (c *RecordCache) Put(raw []byte, now time.Time) (ServiceRecord, bool, error) {
	return c.put(raw, now, false)
}

// PutOwn is Put for a record this node publishes: it is never evicted to make room.
func (c *RecordCache) PutOwn(raw []byte, now time.Time) (ServiceRecord, bool, error) {
	return c.put(raw, now, true)
}

func (c *RecordCache) put(raw []byte, now time.Time, own bool) (ServiceRecord, bool, error) {
	rec, err := VerifyAndDecodeServiceRecord(raw)
	if err != nil {
		return ServiceRecord{}, false, err
	}
	key := c.keyFor(rec.FullName)
	chain := chainKeys(rec)

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.isDelegationRevokedLocked(rec) {
		return ServiceRecord{}, false, errors.New("delegated child zone has been revoked by parent")
	}

	used := &atomic.Int64{}
	if prev, ok := c.entries[key]; ok {
		if prev.used != nil {
			used = prev.used
		}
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
		c.pruneLocked(now, false)
		if len(c.entries) >= maxCacheEntries {
			// Under pressure, give up seq high-water marks of expired records before refusing.
			c.pruneLocked(now, true)
		}
		if len(c.entries) >= maxCacheEntries && !c.evictRecordLocked(now) {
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
		Own:      own,
		chain:    chain,
		used:     used,
	}
	return rec, true, nil
}

// Prune removes revocation tombstones older than 24h, expired records whose seq
// high-water mark is no longer needed (see expiredRetention) and expired zone revocations.
func (c *RecordCache) Prune(now time.Time) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pruneLocked(now, false)
}

// pruneLocked with force=true also drops expired records still inside their retention window.
func (c *RecordCache) pruneLocked(now time.Time, force bool) int {
	removed := 0
	for k, e := range c.entries {
		drop := false
		switch {
		case e.Revoked:
			drop = now.Sub(e.StoredAt) > 24*time.Hour
		case e.Record.IsExpired(now):
			expiredAt := time.Unix(e.Record.IssuedAt+int64(e.Record.TTL), 0)
			drop = force || now.Sub(expiredAt) > expiredRetention
		}
		if drop {
			delete(c.entries, k)
			removed++
		}
	}
	for k, e := range c.zoneRevokes {
		if zoneRevocationExpired(e.ZR, now) {
			delete(c.zoneRevokes, k)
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
	e.markUsed(now)
	cp := make([]byte, len(e.Raw))
	copy(cp, e.Raw)
	return e.Record, cp, true
}

// LookupForPeer answers a FIND_RECORD: the active record or its ttl=0 tombstone, so that
// resolvers can reject stale lower-seq copies held by other nodes. When the record's
// delegation chain crosses a revoked zone, the record is withheld and the zone revocation
// envelopes are returned instead, so the resolver learns why.
func (c *RecordCache) LookupForPeer(h [32]byte, now time.Time) (envs [][]byte, ok bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	e, found := c.entries[h]
	if !found || (!e.Revoked && e.Record.IsExpired(now)) {
		return nil, false
	}
	if revoked, zrs := c.revokingEnvelopesLocked(e.Record); revoked {
		return zrs, len(zrs) > 0
	}
	e.markUsed(now)
	cp := make([]byte, len(e.Raw))
	copy(cp, e.Raw)
	return [][]byte{cp}, true
}

func (c *RecordCache) Get(name string, now time.Time) (ServiceRecord, []byte, bool) {
	return c.GetByHash(c.keyFor(name), now)
}

func (c *RecordCache) AllActive(now time.Time) [][]byte {
	c.mu.RLock()
	defer c.mu.RUnlock()
	var out [][]byte
	for _, e := range c.entries {
		if !c.activeLocked(e, now) {
			continue
		}
		cp := make([]byte, len(e.Raw))
		copy(cp, e.Raw)
		out = append(out, cp)
	}
	return out
}

// AllForPersistence returns every retained entry: active records, revocation tombstones and
// expired records still acting as seq high-water marks, so anti-replay survives restarts.
func (c *RecordCache) AllForPersistence() [][]byte {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([][]byte, 0, len(c.entries))
	for _, e := range c.entries {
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

// activeLocked: neither revoked, nor expired, nor cut by a zone revocation.
func (c *RecordCache) activeLocked(e cachedEntry, now time.Time) bool {
	return !e.Revoked && !e.Record.IsExpired(now) && !c.isDelegationRevokedLocked(e.Record)
}

// ActiveRecords returns the decoded records that AllActive returns as envelopes.
func (c *RecordCache) ActiveRecords(now time.Time) []ServiceRecord {
	c.mu.RLock()
	defer c.mu.RUnlock()
	var out []ServiceRecord
	for _, e := range c.entries {
		if c.activeLocked(e, now) {
			out = append(out, e.Record)
		}
	}
	return out
}
