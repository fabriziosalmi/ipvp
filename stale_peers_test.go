package main

// Peer liveness. M1-M5 first measured the problem on the code before this change (a dead
// peer kept, saved, referred, crowding out a live device); they now require the fix.
// N1-N5 cover the rest of the design: seeds, refresh, loaded peers, the count, the PINGs.

import (
	"crypto/ed25519"
	"encoding/binary"
	"math/rand/v2"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"sort"
	"testing"
	"time"
)

// admitted starts an up-like node and an expose-like node seeded with it, and has the
// up-like node admit the other the way it does in the field: a PING it sent, a PONG back.
func admitted(t *testing.T) (up, ex *Node, stopUp chan struct{}, stopEx chan struct{}) {
	t.Helper()
	up, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	ex, err = NewNode("127.0.0.1:0", []string{up.Addr()})
	if err != nil {
		t.Fatal(err)
	}
	stopUp, stopEx = make(chan struct{}), make(chan struct{})
	go up.Serve(stopUp)
	go ex.Serve(stopEx)
	exAddr := ex.Conn.LocalAddr().(*net.UDPAddr)
	if err := up.SendPing(exAddr); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the up-like node to admit the expose-like node", func() bool { return up.rt.Contains(exAddr) })
	return up, ex, stopUp, stopEx
}

// M1: a peer that stopped answering is dropped by the sweep, and not saved after that.
func TestStalePeersM1ADeadPeerIsDroppedAndNotSaved(t *testing.T) {
	up, ex, stopUp, stopEx := admitted(t)
	defer close(stopUp)
	defer up.Close()
	exAddr := ex.Conn.LocalAddr().(*net.UDPAddr)
	close(stopEx)
	_ = ex.Close()

	now := time.Now()
	up.sweepPeers(now.Add(peerDeadAfter - 10*time.Second))
	if !up.rt.Contains(exAddr) {
		t.Fatal("a peer was dropped before peerDeadAfter")
	}
	up.sweepPeers(now.Add(peerDeadAfter + time.Second))
	gone := !up.rt.Contains(exAddr)
	state := filepath.Join(t.TempDir(), "state.bin")
	if err := up.SaveState(state); err != nil {
		t.Fatal(err)
	}
	fresh, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	_, peers, err := fresh.LoadState(state)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("M1 sweep at +%s: dead peer dropped = %v; peers saved and loaded after that: %d", peerDeadAfter+time.Second, gone, peers)
	if !gone || peers != 0 {
		t.Fatal("a peer that stopped answering must be dropped by the sweep and not saved")
	}
}

// M2: once dropped, a dead peer is no longer referred in NODE_RESP.
func TestStalePeersM2ADroppedPeerIsNotReferred(t *testing.T) {
	up, ex, stopUp, stopEx := admitted(t)
	defer close(stopUp)
	defer up.Close()
	exAddr := ex.Conn.LocalAddr().(*net.UDPAddr)
	close(stopEx)
	_ = ex.Close()
	up.sweepPeers(time.Now().Add(peerDeadAfter + time.Second))

	c, err := net.DialTimeout("udp", up.Addr(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	target := PeerID(exAddr)
	ask := func(payload []byte) Frame {
		req, _ := EncodeFrame(Frame{Type: MsgFindNode, Payload: payload})
		if _, err := c.Write(req); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, MaxDatagram)
		n, err := c.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		f, err := DecodeFrame(buf[:n])
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	f := ask(target[:])
	if f.Type == MsgChallenge {
		f = ask(append(target[:], f.Payload...))
	}
	if f.Type != MsgNodeResp {
		t.Fatalf("expected NODE_RESP, got type %d", f.Type)
	}
	fields, err := decodeTLVs(f.Payload)
	if err != nil {
		t.Fatal(err)
	}
	var referred []string
	for _, fl := range fields {
		if fl.Tag == TagRespPeerAddr {
			referred = append(referred, string(fl.Val))
		}
	}
	t.Logf("M2 NODE_RESP after the sweep refers %v (dead peer %s)", referred, exAddr)
	if slices.Contains(referred, exAddr.String()) {
		t.Fatal("a dropped peer must not be referred to other nodes")
	}
}

// inBucket returns an address 127.0.0.1:p that falls in bucket idx of self, starting at port.
func inBucket(self [32]byte, idx int, port *int) *net.UDPAddr {
	for ; *port < 65536; *port++ {
		a := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: *port}
		if BucketIndex(self, PeerID(a)) == idx {
			*port++
			return a
		}
	}
	panic("no port left")
}

// M3: a full bucket gives a live peer the place of an entry that is not live, and keeps
// live entries: a newcomer never pushes out a peer seen within peerReplaceAfter.
func TestStalePeersM3AFullBucketMakesRoomOnlyForALivePeer(t *testing.T) {
	var self [32]byte
	binary.BigEndian.PutUint64(self[:], 0x1234_5678_9abc_def0)
	now := time.Now()
	for _, tc := range []struct {
		name    string
		fill    func(rt *RoutingTable, a *net.UDPAddr)
		wantIn  bool
		comment string
	}{
		{"never seen", func(rt *RoutingTable, a *net.UDPAddr) { rt.Insert(a) }, true, "entries that never answered"},
		{"seen long ago", func(rt *RoutingTable, a *net.UDPAddr) {
			rt.Seen(a, now.Add(-peerReplaceAfter-time.Second))
		}, true, "entries silent for longer than peerReplaceAfter"},
		{"seen lately", func(rt *RoutingTable, a *net.UDPAddr) {
			rt.Seen(a, now.Add(-time.Second))
		}, false, "entries that answered a second ago"},
	} {
		rt := NewRoutingTable(self, 512)
		port := 20000
		for i := 0; i < kBucketSize; i++ {
			tc.fill(rt, inBucket(self, 255, &port))
		}
		live := inBucket(self, 255, &port)
		got := rt.Seen(live, now)
		t.Logf("M3 bucket 255 full of %s: live peer admitted = %v, bucket size %d", tc.comment, got, len(rt.buckets[255]))
		if got != tc.wantIn || rt.Contains(live) != tc.wantIn || len(rt.buckets[255]) != kBucketSize {
			t.Fatalf("%s: admitted=%v, want %v", tc.name, got, tc.wantIn)
		}
	}
	// Insert (a seed, a peer from the state file) never displaces anything.
	rt := NewRoutingTable(self, 512)
	port := 20000
	for i := 0; i < kBucketSize; i++ {
		rt.Insert(inBucket(self, 255, &port))
	}
	if rt.Insert(inBucket(self, 255, &port)) {
		t.Fatal("an address not seen yet displaced another entry")
	}
}

// M4: expose restarts on one Mac, each adding 127.0.0.1:p and a LAN address 192.0.2.106:p, with the
// sweep running. Measured before this change: bucket 255 full after a median of 20 restarts
// and 28% of new peers refused after 20, 82% after 80.
func TestStalePeersM4RestartsNoLongerCrowdOutNewPeers(t *testing.T) {
	const trials = 1000
	lan := net.IPv4(192, 0, 2, 106)
	for _, every := range []time.Duration{3 * time.Minute, 10 * time.Second} {
		worst := 0.0
		for trial := 0; trial < trials; trial++ {
			rng := rand.New(rand.NewPCG(uint64(trial), 0x5eed))
			var self [32]byte
			for i := range self {
				self[i] = byte(rng.UintN(256))
			}
			rt := NewRoutingTable(self, 512)
			t0 := time.Unix(1_800_000_000, 0)
			for restart := 1; restart <= 80; restart++ {
				now := t0.Add(time.Duration(restart) * every)
				rt.Sweep(now)
				p := 49152 + int(rng.UintN(16384))
				rt.Seen(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: p}, now)
				rt.Seen(&net.UDPAddr{IP: lan, Port: p}, now)
				// A new live peer is refused only by a full bucket whose entries all answered
				// within peerReplaceAfter.
				share := 0.0
				for idx := 0; idx < numKBuckets; idx++ {
					b := rt.buckets[idx]
					if len(b) >= kBucketSize && rt.stalestLocked(b, now) < 0 {
						share += 1.0 / float64(uint64(1)<<min(63, 256-idx))
					}
				}
				worst = max(worst, share)
			}
		}
		t.Logf("M4 restarts every %s, 80 restarts, %d trials: worst share of new peers refused %.1f%%", every, trials, 100*worst)
		if worst != 0 {
			t.Fatalf("restarts every %s still crowd out new peers", every)
		}
	}
}

// M5: a new device is admitted past a bucket of dead addresses and gets what the node publishes.
func TestStalePeersM5ANewDeviceGetsPublishedRecordsPastDeadAddresses(t *testing.T) {
	for _, tc := range []struct {
		name  string
		stale bool
	}{{"control", false}, {"stale", true}} {
		t.Run(tc.name, func(t *testing.T) {
			a, err := NewNode("127.0.0.1:0", nil)
			if err != nil {
				t.Fatal(err)
			}
			defer a.Close()
			var b *Node
			for b == nil {
				n, err := NewNode("127.0.0.1:0", nil)
				if err != nil {
					t.Fatal(err)
				}
				if BucketIndex(a.ID, PeerID(n.Conn.LocalAddr().(*net.UDPAddr))) == 255 {
					b = n
				} else {
					_ = n.Close()
				}
			}
			defer b.Close()
			bAddr := b.Conn.LocalAddr().(*net.UDPAddr)
			if tc.stale {
				port := 20000
				for i := 0; i < kBucketSize; i++ {
					a.rt.Insert(inBucket(a.ID, 255, &port))
				}
			}
			stop := make(chan struct{})
			defer close(stop)
			go a.Serve(stop)
			go b.Serve(stop)

			before := a.stats.pongsAccepted.Load()
			if err := a.SendPing(bAddr); err != nil {
				t.Fatal(err)
			}
			waitFor(t, "B's PONG", func() bool { return a.stats.pongsAccepted.Load() > before })
			admitted := a.rt.Contains(bAddr)

			// In the stale case, pick a record whose key does not put B among the 6 closest
			// by distance alone: only live-first ordering can then bring B in.
			var pub ed25519.PublicKey
			var priv ed25519.PrivateKey
			var name string
			for {
				pub, priv = genKey(t)
				name = "m5." + ZoneID(pub)
				target := a.Cache.keyFor(name)
				all := a.rt.All()
				sort.Slice(all, func(i, j int) bool {
					return XORLess(XORDistance(target, PeerID(all[i])), XORDistance(target, PeerID(all[j])))
				})
				rank := slices.IndexFunc(all, func(p *net.UDPAddr) bool { return p.String() == bAddr.String() })
				if !tc.stale || rank >= 6 {
					break
				}
			}
			rec := ServiceRecord{
				ZonePubKey: pub, RootPubKey: pub, FullName: name, Proto: ProtoTLSTCP,
				Seq: 1, TTL: 600, IssuedAt: time.Now().Unix(), TargetPubKey: pub,
				Endpoints: []Endpoint{{Addr: netip.MustParseAddr("127.0.0.1"), Port: 8443, Priority: 10, Weight: 1}},
			}
			env, err := rec.Sign(priv)
			if err != nil {
				t.Fatal(err)
			}
			a.Store(env.Raw)
			got := false
			for end := time.Now().Add(time.Second); time.Now().Before(end) && !got; time.Sleep(10 * time.Millisecond) {
				_, _, got = b.Cache.Get(name, time.Now())
			}
			t.Logf("M5 %s: B admitted by A = %v, B got the record A published = %v", tc.name, admitted, got)
			if !admitted || !got {
				t.Fatal("B must be admitted and get the record A publishes")
			}
		})
	}
}

// N1: a configured seed is never dropped, never saved, and not counted until it answers.
func TestPeerLivenessN1ASeedStaysButIsNotSavedOrCounted(t *testing.T) {
	n, err := NewNode("127.0.0.1:0", []string{"127.0.0.1:1"})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	seed := mustUDP("127.0.0.1:1")
	n.sweepPeers(time.Now().Add(10 * time.Minute))
	if !n.rt.Contains(seed) {
		t.Fatal("a seed silent for 10 minutes was dropped")
	}
	if len(n.rt.Persistable(time.Now())) != 0 {
		t.Fatal("a seed is written to the state file")
	}
	if n.LivePeers(time.Now()) != 0 {
		t.Fatal("a seed that never answered is counted as a live peer")
	}
}

// N2: a peer that keeps answering is never dropped; one that stops is, after peerDeadAfter.
func TestPeerLivenessN2OnlySilenceDropsAPeer(t *testing.T) {
	var self [32]byte
	rt := NewRoutingTable(self, 512)
	a, b := mustUDP("192.0.2.1:7357"), mustUDP("192.0.2.2:7357")
	t0 := time.Unix(1_800_000_000, 0)
	rt.Seen(a, t0)
	rt.Seen(b, t0)
	for s := 5 * time.Second; s <= 10*time.Minute; s += 5 * time.Second {
		rt.Seen(a, t0.Add(s)) // a multicast PONG every 5 s
		rt.Sweep(t0.Add(s))
	}
	if !rt.Contains(a) {
		t.Fatal("a peer answering every 5 s was dropped")
	}
	if rt.Contains(b) {
		t.Fatal("a peer silent for 10 minutes is still in the table")
	}
}

// N3: a peer read from the state file is not live until it answers a PING.
func TestPeerLivenessN3ALoadedPeerCountsOnlyAfterItAnswers(t *testing.T) {
	up, ex, stopUp, stopEx := admitted(t)
	defer close(stopUp)
	defer up.Close()
	defer close(stopEx)
	defer ex.Close()
	exAddr := ex.Conn.LocalAddr().(*net.UDPAddr)
	state := filepath.Join(t.TempDir(), "state.bin")
	if err := up.SaveState(state); err != nil {
		t.Fatal(err)
	}
	fresh, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	if _, peers, err := fresh.LoadState(state); err != nil || peers != 1 {
		t.Fatalf("expected the live peer to be saved and loaded, got %d %v", peers, err)
	}
	if !fresh.rt.Contains(exAddr) || fresh.LivePeers(time.Now()) != 0 {
		t.Fatal("a loaded peer must be in the table but not live before it answers")
	}
	stop := make(chan struct{})
	defer close(stop)
	go fresh.Serve(stop)
	if err := fresh.SendPing(exAddr); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the loaded peer to answer", func() bool { return fresh.LivePeers(time.Now()) == 1 })
}

// N4: the count in /status and /services is the live peers, not every address in the table.
func TestPeerLivenessN4TheCountIsLivePeers(t *testing.T) {
	up, ex, stopUp, stopEx := admitted(t)
	defer close(stopUp)
	defer up.Close()
	defer close(stopEx)
	defer ex.Close()
	up.rt.Insert(mustUDP("127.0.0.1:1")) // an address that never answered
	if got := up.Stats().Peers; got != 1 {
		t.Fatalf("/status counts %d peers, want 1 (the live one)", got)
	}
	if got := up.Services(time.Now()).Peers; got != 1 {
		t.Fatalf("/services counts %d peers, want 1", got)
	}
}

// N5: the sweep PINGs the peers not seen lately, and only those.
func TestPeerLivenessN5TheSweepPingsOnlyQuietPeers(t *testing.T) {
	var self [32]byte
	rt := NewRoutingTable(self, 512)
	t0 := time.Unix(1_800_000_000, 0)
	fresh, quiet, never := mustUDP("192.0.2.1:7357"), mustUDP("192.0.2.2:7357"), mustUDP("192.0.2.3:7357")
	rt.Seen(quiet, t0)
	rt.Seen(fresh, t0.Add(peerRefreshAfter))
	rt.put(never, t0, false)
	ping, dropped := rt.Sweep(t0.Add(peerRefreshAfter + time.Second))
	names := make([]string, 0, len(ping))
	for _, p := range ping {
		names = append(names, p.String())
	}
	sort.Strings(names)
	want := []string{never.String(), quiet.String()}
	sort.Strings(want)
	if len(dropped) != 0 || !slices.Equal(names, want) {
		t.Fatalf("sweep pinged %v and dropped %v; want the quiet and the never-seen peer, nothing dropped", names, dropped)
	}
}

// N6: a known peer that has not answered lately is probed again when it sends something,
// so a peer read from the state file is live again as soon as it beacons.
func TestPeerLivenessN6AQuietKnownPeerIsProbedWhenItSpeaks(t *testing.T) {
	up, ex, stopUp, stopEx := admitted(t)
	defer close(stopUp)
	defer up.Close()
	defer close(stopEx)
	defer ex.Close()
	exAddr := ex.Conn.LocalAddr().(*net.UDPAddr)
	state := filepath.Join(t.TempDir(), "state.bin")
	if err := up.SaveState(state); err != nil {
		t.Fatal(err)
	}
	fresh, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	if _, _, err := fresh.LoadState(state); err != nil {
		t.Fatal(err)
	}
	fresh.probePeer(exAddr) // what a multicast beacon or a STORE from exAddr leads to
	buf := make([]byte, 2048)
	_ = fresh.Conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, raddr, err := fresh.Conn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("no PONG: the quiet known peer was not probed (%v)", err)
	}
	fresh.handleDatagram(buf[:n], raddr)
	if fresh.LivePeers(time.Now()) != 1 {
		t.Fatal("the quiet known peer is not live after its PONG")
	}
}

// N7: Serve PINGs the peers read from the state file at once, not 30 s later.
func TestPeerLivenessN7ServePingsLoadedPeersAtStart(t *testing.T) {
	up, ex, stopUp, stopEx := admitted(t)
	defer close(stopUp)
	defer up.Close()
	defer close(stopEx)
	defer ex.Close()
	state := filepath.Join(t.TempDir(), "state.bin")
	if err := up.SaveState(state); err != nil {
		t.Fatal(err)
	}
	fresh, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	if _, _, err := fresh.LoadState(state); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	defer close(stop)
	go fresh.Serve(stop)
	waitFor(t, "the loaded peer to be live without any PING from the test", func() bool {
		return fresh.LivePeers(time.Now()) == 1
	})
}
