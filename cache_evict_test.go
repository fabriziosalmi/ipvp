package main

import (
	"crypto/ed25519"
	"fmt"
	"strings"
	"testing"
	"time"
)

// rootRecord signs a root-zone record named label.<zone> issued at issued.
func rootRecord(t *testing.T, label string, issued time.Time) (ServiceRecord, []byte) {
	t.Helper()
	pub, priv := genKey(t)
	rec := ServiceRecord{
		ZonePubKey: pub, RootPubKey: pub, FullName: label + "." + ZoneID(pub), Proto: ProtoTLSTCP,
		Seq: 1, TTL: 3600, IssuedAt: issued.Unix(), TargetPubKey: pub,
		Endpoints: []Endpoint{ep("192.0.2.10:8443")},
	}
	env, err := rec.Sign(priv)
	if err != nil {
		t.Fatal(err)
	}
	return rec, env.Raw
}

// revocableRecord signs api.<label>.<root> under a delegation from parent, and returns the
// revocation of that label signed at revokedAt.
func revocableRecord(t *testing.T, parent ed25519.PrivateKey, label string, revokedAt time.Time) (rec, zr []byte, name string) {
	t.Helper()
	parentPub := parent.Public().(ed25519.PublicKey)
	childPub, childPriv := genKey(t)
	del, err := (Delegation{ParentPubKey: parentPub, ChildLabel: label, ChildPubKey: childPub, Seq: 1, TTL: 3600}).Sign(parent)
	if err != nil {
		t.Fatal(err)
	}
	name = "api." + label + "." + ZoneID(parentPub)
	r := ServiceRecord{
		ZonePubKey: childPub, RootPubKey: parentPub, FullName: name, Proto: ProtoTLSTCP, Seq: 1, TTL: 3600,
		IssuedAt: time.Now().Unix(), TargetPubKey: childPub, Endpoints: []Endpoint{ep("192.0.2.10:8443")},
		Delegations: [][]byte{del.Raw},
	}
	env, err := r.Sign(childPriv)
	if err != nil {
		t.Fatal(err)
	}
	z, err := (ZoneRevocation{ParentPubKey: parentPub, ChildLabel: label, Seq: 1, IssuedAt: revokedAt.Unix()}).Sign(parent)
	if err != nil {
		t.Fatal(err)
	}
	return env.Raw, z.Raw, name
}

// fillRevocations stores n revocations that cut no cached record, issued from base on.
func fillRevocations(t *testing.T, c *RecordCache, n int, base time.Time) {
	t.Helper()
	pub, priv := genKey(t)
	for i := range n {
		zr, err := (ZoneRevocation{ParentPubKey: pub, ChildLabel: fmt.Sprintf("x%d", i), Seq: 1,
			IssuedAt: base.Add(time.Duration(i) * time.Second).Unix()}).Sign(priv)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok, err := c.PutZoneRevocation(zr.Raw); err != nil || !ok {
			t.Fatalf("filler %d: ok=%v err=%v", i, ok, err)
		}
	}
}

// A table filled by revocations of zones no one uses makes room for the next revocation
// instead of refusing it, so a real one is never locked out.
func TestAFullZoneRevocationTableMakesRoomForANewOne(t *testing.T) {
	c := NewRecordCache()
	fillRevocations(t, c, maxZoneRevocations, time.Now().Add(-time.Hour))
	_, parent := genKey(t)
	_, zr, _ := revocableRecord(t, parent, "staging", time.Now())
	if _, ok, err := c.PutZoneRevocation(zr); err != nil || !ok {
		t.Fatalf("a full table refused a new revocation: ok=%v err=%v", ok, err)
	}
	if n := len(c.zoneRevokes); n != maxZoneRevocations {
		t.Fatalf("the table holds %d, want %d", n, maxZoneRevocations)
	}
}

// What makes room is a revocation that cuts nothing cached, even when the one that does
// is older: that one keeps withholding its record.
func TestARevocationThatCutsACachedRecordIsKept(t *testing.T) {
	c := NewRecordCache()
	now := time.Now()
	_, parent := genKey(t)
	rec, zr, name := revocableRecord(t, parent, "staging", now.Add(-2*time.Hour))
	if _, _, err := c.Put(rec, now); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := c.PutZoneRevocation(zr); err != nil || !ok {
		t.Fatalf("revocation: ok=%v err=%v", ok, err)
	}
	fillRevocations(t, c, maxZoneRevocations-1, now.Add(-time.Hour))
	_, other := genKey(t)
	_, zr2, _ := revocableRecord(t, other, "next", now)
	if _, ok, err := c.PutZoneRevocation(zr2); err != nil || !ok {
		t.Fatalf("new revocation: ok=%v err=%v", ok, err)
	}
	envs, ok := c.LookupForPeer(c.keyFor(name), now)
	if !ok || len(envs) != 1 {
		t.Fatalf("lookup of %s: ok=%v, %d envelope(s)", name, ok, len(envs))
	}
	if zr, err := VerifyAndDecodeZoneRevocation(envs[0]); err != nil || zr.ChildLabel != "staging" {
		t.Fatalf("the revocation that cuts %s was dropped to make room: the record is served", name)
	}
}

// A zone revocation lasts as long as the delegations it cuts can: older than that it is
// refused, and once that old it no longer cuts a delegation the parent signed again.
func TestAZoneRevocationExpiresWithTheDelegationsItCuts(t *testing.T) {
	c := NewRecordCache()
	life := zoneRevocationLife
	_, parent := genKey(t)
	_, old, _ := revocableRecord(t, parent, "gone", time.Now().Add(-life-time.Second))
	if _, _, err := c.PutZoneRevocation(old); err == nil {
		t.Fatal("a revocation older than every delegation it could cut was stored")
	}
	rec, zr, name := revocableRecord(t, parent, "staging", time.Now().Add(-life+time.Second))
	if _, ok, err := c.PutZoneRevocation(zr); err != nil || !ok {
		t.Fatalf("a revocation inside its life was refused: ok=%v err=%v", ok, err)
	}
	if _, _, err := c.Put(rec, time.Now()); err == nil {
		t.Fatal("a record under a live revocation was stored")
	}
	// Times are whole seconds and expiry is strictly after: 2.1 s cross it.
	time.Sleep(2100 * time.Millisecond)
	if _, _, err := c.Put(rec, time.Now()); err != nil {
		t.Fatalf("a delegation signed again after the revocation expired is still cut: %v", err)
	}
	if _, _, ok := c.Get(name, time.Now()); !ok {
		t.Fatal("the record under the expired revocation is not served")
	}
	if c.Prune(time.Now()); len(c.zoneRevokes) != 0 {
		t.Fatalf("Prune kept %d expired revocation(s)", len(c.zoneRevokes))
	}
}

// A full record cache drops the record stored longest ago that this node did not publish
// and no lookup used lately, instead of refusing every new one.
func TestAFullRecordCacheEvictsTheOldestUnusedForeignRecord(t *testing.T) {
	n, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	c := n.Cache
	base := time.Now()
	at := func(i int) time.Time { return base.Add(time.Duration(i) * time.Millisecond) }
	own, ownRaw := rootRecord(t, "own", base)
	if err := n.StoreErr(ownRaw); err != nil {
		t.Fatal(err)
	}
	used, usedRaw := rootRecord(t, "used", base)
	peerUsed, peerUsedRaw := rootRecord(t, "peer", base)
	first, firstRaw := rootRecord(t, "first", base)
	for i, raw := range [][]byte{usedRaw, peerUsedRaw, firstRaw} {
		if _, _, err := c.Put(raw, at(i+1)); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, ok := c.Get(used.FullName, at(4)); !ok {
		t.Fatal("setup: used record not found")
	}
	if _, ok := c.LookupForPeer(c.keyFor(peerUsed.FullName), at(4)); !ok {
		t.Fatal("setup: peer-used record not found")
	}
	for i := len(c.entries); i < maxCacheEntries; i++ {
		_, raw := rootRecord(t, fmt.Sprintf("f%d", i), base)
		if _, _, err := c.Put(raw, at(10+i)); err != nil {
			t.Fatalf("filler %d: %v", i, err)
		}
	}
	_, newRaw := rootRecord(t, "new", base)
	if _, ok, err := c.Put(newRaw, at(10+maxCacheEntries)); err != nil || !ok {
		t.Fatalf("a full cache refused a new record: ok=%v err=%v", ok, err)
	}
	for _, r := range []ServiceRecord{own, used, peerUsed} {
		if _, _, ok := c.Get(r.FullName, at(10+maxCacheEntries)); !ok {
			t.Fatalf("%s was evicted to make room", strings.SplitN(r.FullName, ".", 2)[0])
		}
	}
	if _, _, ok := c.Get(first.FullName, at(10+maxCacheEntries)); ok {
		t.Fatal("the oldest unused foreign record was kept and another one went")
	}
}

// A record refreshed with a higher seq keeps the mark of its last lookup, or a record in
// use would become the first to go at every refresh of its publisher.
func TestALookupMarkSurvivesARefresh(t *testing.T) {
	c := NewRecordCache()
	pub, priv := genKey(t)
	now := time.Now()
	sign := func(seq uint64) []byte {
		rec := ServiceRecord{ZonePubKey: pub, RootPubKey: pub, FullName: "web." + ZoneID(pub), Proto: ProtoTLSTCP,
			Seq: seq, TTL: 3600, IssuedAt: now.Unix(), TargetPubKey: pub, Endpoints: []Endpoint{ep("192.0.2.10:8443")}}
		env, err := rec.Sign(priv)
		if err != nil {
			t.Fatal(err)
		}
		return env.Raw
	}
	if _, _, err := c.Put(sign(1), now); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := c.Get("web."+ZoneID(pub), now); !ok {
		t.Fatal("setup: record not found")
	}
	if _, ok, err := c.Put(sign(2), now.Add(time.Second)); err != nil || !ok {
		t.Fatalf("refresh: ok=%v err=%v", ok, err)
	}
	if e := c.entries[c.keyFor("web."+ZoneID(pub))]; !e.usedSince(now) {
		t.Fatal("the refresh forgot that a lookup used the record")
	}
}
