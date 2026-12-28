package main

// An expose follows its host: it publishes again when the address set changes,
// when the machine wakes up, and with --tailnet it adds the Tailscale addresses.

import (
	"crypto/ed25519"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

// freshRecord stores a signed expose record for a test zone on a fresh node and returns
// what keepRecordFresh needs, and a reader of the record the node holds.
func freshRecord(t *testing.T, eps []Endpoint) (*Node, ServiceRecord, ed25519.PrivateKey, func() ServiceRecord) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	node, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { node.Close() })
	rec := ServiceRecord{
		ZonePubKey: pub, RootPubKey: pub, FullName: "web." + ZoneID(pub), Proto: ProtoTLSTCP,
		Seq: 1000, TTL: 120, IssuedAt: time.Now().Unix(), TargetPubKey: pub, Endpoints: eps,
	}
	env, err := rec.Sign(priv)
	if err != nil {
		t.Fatal(err)
	}
	node.Store(env.Raw)
	held := func() ServiceRecord {
		r, _, _ := node.Cache.GetByHash(node.Cache.keyFor(rec.FullName), time.Now())
		return r
	}
	return node, rec, priv, held
}

func ep(s string) Endpoint {
	ap := netip.MustParseAddrPort(s)
	return Endpoint{Addr: ap.Addr(), Port: ap.Port(), Priority: 10, Weight: 100}
}

func TestExposeRecordFollowsTheHostToANewAddress(t *testing.T) {
	defer func(d time.Duration) { exposeCheckEvery = d }(exposeCheckEvery)
	exposeCheckEvery = 20 * time.Millisecond
	home, away := []Endpoint{ep("192.0.2.10:4443")}, []Endpoint{ep("198.51.100.2:4443")}
	node, rec, priv, held := freshRecord(t, home)
	var moved atomic.Bool
	current := func() []Endpoint {
		if moved.Load() {
			return away
		}
		return home
	}
	stop := make(chan struct{})
	defer close(stop)
	go keepRecordFresh(node, rec, priv, 120, current, stop)

	time.Sleep(150 * time.Millisecond)
	if got := held(); got.Seq != 1000 {
		t.Fatalf("nothing changed, yet the record was published again (seq %d)", got.Seq)
	}
	moved.Store(true)
	deadline := time.Now().Add(2 * time.Second)
	for !sameEndpoints(held().Endpoints, away) {
		if time.Now().After(deadline) {
			t.Fatalf("after the move the node still holds %s", endpointList(held().Endpoints))
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := held(); got.Seq <= 1000 {
		t.Fatalf("the moved record kept seq %d", got.Seq)
	}
}

// The refresh is measured on the wall clock, so a machine that slept past ttl/2 publishes at
// its first look after it wakes.
func TestExposeRecordIsPublishedAgainWhenTheMachineWakesUp(t *testing.T) {
	defer func(d time.Duration, f func() time.Time) { exposeCheckEvery, exposeNow = d, f }(exposeCheckEvery, exposeNow)
	exposeCheckEvery = 20 * time.Millisecond
	// Each check, the wall clock moves as on a machine that is awake: 5 seconds.
	base := time.Now()
	var step atomic.Int64
	var jump atomic.Int64
	exposeNow = func() time.Time {
		return base.Add(time.Duration(step.Add(1))*5*time.Second + time.Duration(jump.Load()))
	}
	node, rec, priv, held := freshRecord(t, []Endpoint{ep("192.0.2.10:4443")})
	stop := make(chan struct{})
	defer close(stop)
	go keepRecordFresh(node, rec, priv, 120, nil, stop)

	// 12 checks of 5 s make the 60 s refresh of a 120 s record.
	deadline := time.Now().Add(2 * time.Second)
	for held().Seq == 1000 {
		if time.Now().After(deadline) {
			t.Fatal("the record was not refreshed after its ttl/2")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if n := step.Load(); n < 12 {
		t.Fatalf("refreshed after %d checks (%d s): want 60 s", n, n*5)
	}
	before := held().Seq
	jump.Store(int64(time.Hour))
	deadline = time.Now().Add(2 * time.Second)
	for held().Seq == before {
		if time.Now().After(deadline) {
			t.Fatal("after an hour of sleep the record was not published again")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestTailnetAddressesAreThoseOfTailscaleRanges(t *testing.T) {
	in := []netip.Addr{
		netip.MustParseAddr("192.0.2.5"), netip.MustParseAddr("100.101.102.103"),
		netip.MustParseAddr("100.128.0.1"), netip.MustParseAddr("100.1.2.3"), netip.MustParseAddr("100.63.255.254"),
		netip.MustParseAddr("fd7a:115c:a1e0::1"),
		netip.MustParseAddr("fd00::1"),
	}
	got := tailnetAddrs(in)
	want := []netip.Addr{netip.MustParseAddr("100.101.102.103"), netip.MustParseAddr("fd7a:115c:a1e0::1")}
	if !slices.Equal(got, want) {
		t.Fatalf("tailnetAddrs = %v, want %v", got, want)
	}
}

// exposeNow must carry no monotonic reading: Sub between two such times then uses the
// wall clock, which keeps running while the machine sleeps.
func TestExposeClockIsTheWallClock(t *testing.T) {
	if n := exposeNow(); n != n.Round(0) {
		t.Fatalf("exposeNow() = %v carries a monotonic reading", n)
	}
}
