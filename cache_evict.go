package main

import (
	"time"
)

// Without a net_key anyone can sign records and zone revocations for zones of their own,
// and keys cost nothing, so both tables can be filled. A full table makes room instead of
// refusing what comes next, and it gives up first what matters least to this node.

const (
	// zoneRevocationLife: a zone revocation cuts the delegations issued before it, and each
	// of them lasts at most MaxTTLSeconds, checked on the same clock with MaxClockSkewSec of
	// slack either way. After that it cuts nothing a parent did not sign since.
	zoneRevocationLife = (MaxTTLSeconds + 2*MaxClockSkewSec) * time.Second
	// recentUse: a record a lookup answered with within this window is kept.
	recentUse = 10 * time.Minute
)

func zoneRevocationExpired(zr ZoneRevocation, now time.Time) bool {
	return now.Unix() > zr.IssuedAt+int64(zoneRevocationLife/time.Second)
}

// chainKeys lists the zone revocation keys of rec's delegation hops.
func chainKeys(rec ServiceRecord) [][32]byte {
	var keys [][32]byte
	for _, raw := range rec.Delegations {
		if del, err := VerifyAndDecodeDelegation(raw); err == nil {
			keys = append(keys, ZoneRevocationKey(del.ParentPubKey, del.ChildLabel))
		}
	}
	return keys
}

func (e cachedEntry) markUsed(now time.Time) {
	if e.used != nil {
		e.used.Store(now.Unix())
	}
}

func (e cachedEntry) usedSince(t time.Time) bool {
	return e.used != nil && e.used.Load() >= t.Unix()
}

// evictRecordLocked drops one record to make room: the one stored longest ago among those
// this node did not publish and no lookup answered with in the last recentUse. It reports
// false when every record is this node's own or in use.
func (c *RecordCache) evictRecordLocked(now time.Time) bool {
	since := now.Add(-recentUse)
	var victim [32]byte
	var oldest time.Time
	found := false
	for k, e := range c.entries {
		if e.Own || e.usedSince(since) {
			continue
		}
		if !found || e.StoredAt.Before(oldest) {
			victim, oldest, found = k, e.StoredAt, true
		}
	}
	if found {
		delete(c.entries, victim)
		c.evicted++
	}
	return found
}

// makeRoomForRevocationLocked drops the expired zone revocations, or else the oldest one
// that cuts no cached record. It reports false when every revocation cuts one.
func (c *RecordCache) makeRoomForRevocationLocked(now time.Time) bool {
	dropped := false
	for k, e := range c.zoneRevokes {
		if zoneRevocationExpired(e.ZR, now) {
			delete(c.zoneRevokes, k)
			dropped = true
		}
	}
	if dropped {
		return true
	}
	cuts := make(map[[32]byte]bool)
	for _, e := range c.entries {
		for _, k := range e.chain {
			cuts[k] = true
		}
	}
	var victim [32]byte
	var oldest int64
	found := false
	for k, e := range c.zoneRevokes {
		if cuts[k] {
			continue
		}
		if !found || e.ZR.IssuedAt < oldest {
			victim, oldest, found = k, e.ZR.IssuedAt, true
		}
	}
	if found {
		delete(c.zoneRevokes, victim)
		c.evicted++
	}
	return found
}
