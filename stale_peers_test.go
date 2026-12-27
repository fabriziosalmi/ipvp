package main

// Measurements of stale peers, written before any fix (see the predictions kept with the
// branch). These tests describe the routing table as it behaves today: they PASS while
// the problem exists. When peers learn to expire, each assertion marked "today" flips.

import (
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

// M1: a peer that stopped answering stays in the table, and comes back from the state file.
func TestStalePeersM1ADeadPeerStaysAndIsReloaded(t *testing.T) {
	up, ex, stopUp, stopEx := admitted(t)
	defer close(stopUp)
	defer up.Close()
	exAddr := ex.Conn.LocalAddr().(*net.UDPAddr)

	close(stopEx)
	_ = ex.Close()
	before := up.stats.pongsAccepted.Load()
	for i := 0; i < 3; i++ {
		_ = up.SendPing(exAddr)
	}
	time.Sleep(time.Second)
	if up.stats.pongsAccepted.Load() != before {
		t.Fatal("a closed node answered a PING")
	}
	stillThere := up.rt.Contains(exAddr)
	t.Logf("M1 after 3 unanswered PINGs: dead peer still in the table = %v, table size %d", stillThere, up.rt.Len())
	if !stillThere {
		t.Fatal("today: nothing removes a peer that stopped answering")
	}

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
	t.Logf("M1 after SaveState/LoadState: peers loaded %d, dead peer loaded = %v", peers, fresh.rt.Contains(exAddr))
	if peers != 1 || !fresh.rt.Contains(exAddr) {
		t.Fatal("today: the dead peer is written to the state file and loaded again")
	}
}

// M2: a peer that stopped answering is still handed to others in NODE_RESP.
func TestStalePeersM2ADeadPeerIsReferred(t *testing.T) {
	up, ex, stopUp, stopEx := admitted(t)
	defer close(stopUp)
	defer up.Close()
	exAddr := ex.Conn.LocalAddr().(*net.UDPAddr)
	close(stopEx)
	_ = ex.Close()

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
	t.Logf("M2 NODE_RESP after the peer closed refers %v (dead peer %s)", referred, exAddr)
	if !slices.Contains(referred, exAddr.String()) {
		t.Fatal("today: a dead peer is still referred to other nodes")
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

// M3: a bucket full of dead addresses refuses a live peer that falls in it.
func TestStalePeersM3AFullBucketRefusesALivePeer(t *testing.T) {
	var self [32]byte
	binary.BigEndian.PutUint64(self[:], 0x1234_5678_9abc_def0)
	rt := NewRoutingTable(self, 512)
	port := 20000
	for i := 0; i < kBucketSize; i++ {
		if !rt.Insert(inBucket(self, 255, &port)) {
			t.Fatalf("insert %d refused before the bucket was full", i)
		}
	}
	live := inBucket(self, 255, &port)
	admitted := rt.Insert(live)
	t.Logf("M3 bucket 255 holds %d dead addresses; a live peer in it admitted = %v", len(rt.buckets[255]), admitted)
	if admitted || rt.Contains(live) {
		t.Fatal("today: a bucket full of dead addresses keeps a live peer out")
	}
}

// M4: how many expose restarts on one Mac fill the far buckets, and what share of new
// peers is then refused. Each restart adds 127.0.0.1:p and 192.168.0.106:p.
func TestStalePeersM4RestartsUntilNewPeersAreRefused(t *testing.T) {
	const trials = 1000
	lan := net.IPv4(192, 168, 0, 106)
	var full255, full254 []int
	checkpoints := []int{10, 20, 40, 80}
	refused := make(map[int]float64)
	for trial := 0; trial < trials; trial++ {
		rng := rand.New(rand.NewPCG(uint64(trial), 0x5eed))
		var self [32]byte
		for i := range self {
			self[i] = byte(rng.UintN(256))
		}
		rt := NewRoutingTable(self, 512)
		f255, f254 := 0, 0
		for restart := 1; restart <= 200 && (f255 == 0 || f254 == 0 || restart <= 80); restart++ {
			p := 49152 + int(rng.UintN(16384))
			rt.Insert(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: p})
			rt.Insert(&net.UDPAddr{IP: lan, Port: p})
			if f255 == 0 && len(rt.buckets[255]) >= kBucketSize {
				f255 = restart
			}
			if f254 == 0 && len(rt.buckets[254]) >= kBucketSize {
				f254 = restart
			}
			if slices.Contains(checkpoints, restart) {
				share := 0.0
				for idx := 0; idx < numKBuckets; idx++ {
					if len(rt.buckets[idx]) >= kBucketSize {
						share += 1.0 / float64(uint64(1)<<min(63, 256-idx))
					}
				}
				refused[restart] += share / trials
			}
		}
		if f255 > 0 {
			full255 = append(full255, f255)
		}
		if f254 > 0 {
			full254 = append(full254, f254)
		}
	}
	q := func(s []int, p float64) int { sort.Ints(s); return s[int(p*float64(len(s)-1))] }
	t.Logf("M4 bucket 255 full after restarts: min %d, median %d, p90 %d, max %d (%d of %d trials)",
		q(full255, 0), q(full255, 0.5), q(full255, 0.9), q(full255, 1), len(full255), trials)
	t.Logf("M4 bucket 254 full after restarts: min %d, median %d, p90 %d, max %d (%d of %d trials)",
		q(full254, 0), q(full254, 0.5), q(full254, 0.9), q(full254, 1), len(full254), trials)
	for _, c := range checkpoints {
		t.Logf("M4 after %d restarts: mean share of new peers refused %.1f%%", c, 100*refused[c])
	}
	if len(full255) != trials {
		t.Fatal("today: restarts alone fill the farthest bucket in every trial")
	}
}

// M5: a new device refused by a stale bucket does not get the records the node publishes.
func TestStalePeersM5ARefusedDeviceMissesPublishedRecords(t *testing.T) {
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

			pub, priv := genKey(t)
			name := "m5." + ZoneID(pub)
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
			if !tc.stale && (!admitted || !got) {
				t.Fatal("control: B should be admitted and get the record")
			}
			if tc.stale && (admitted || got) {
				t.Fatal("today: a stale bucket keeps a new device out of what the node publishes")
			}
		})
	}
}
