package main

import (
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A sealed datagram opens while |now - ts| <= NetMaxSkewSec, and ts may be up to
// NetMaxSkewSec ahead of its arrival, so the cache must still know a nonce
// 2*NetMaxSkewSec after it arrived, whatever traffic came in between.
func TestReplayCacheKeepsEveryNonceAsLongAsItCanOpen(t *testing.T) {
	keep := 2 * NetMaxSkewSec * time.Second
	t0 := time.Unix(1_800_000_000, 0)
	// Arrival offsets across a few rotation periods, and the gap between the other
	// datagrams that keep the cache rotating in the meantime (0 = no other traffic).
	for _, gap := range []time.Duration{0, time.Second, 37 * time.Second, replayRotation - time.Second, replayRotation} {
		for off := time.Duration(0); off < 3*replayRotation; off += 7 * time.Second {
			c := newReplayCache()
			var seq uint64
			other := func(at time.Time) {
				seq++
				var n [NetNonceSize]byte
				binary.BigEndian.PutUint64(n[4:], seq)
				n[0] = 0xff
				c.check(n[:], at)
			}
			other(t0)
			arrive := t0.Add(off)
			if gap > 0 {
				for at := t0.Add(gap); at.Before(arrive); at = at.Add(gap) {
					other(at)
				}
			}
			nonce := []byte("replay-nonce")
			if got := c.check(nonce, arrive); got != replayFresh {
				t.Fatalf("gap %v off %v: first sight = %v", gap, off, got)
			}
			if gap > 0 {
				for at := arrive.Add(gap); at.Before(arrive.Add(keep)); at = at.Add(gap) {
					other(at)
				}
			}
			if got := c.check(nonce, arrive.Add(keep)); got != replaySeen {
				t.Fatalf("gap %v off %v: nonce forgotten %v after arrival, while it can still open", gap, off, keep)
			}
		}
	}
	// And it is forgotten eventually, so memory follows traffic.
	c := newReplayCache()
	c.check([]byte("replay-nonce"), t0)
	if got := c.check([]byte("replay-nonce"), t0.Add(2*replayRotation)); got != replayFresh {
		t.Fatalf("nonce still remembered after two rotation periods: %v", got)
	}
}

// A full cache refuses new datagrams instead of forgetting a nonce that can still open.
func TestReplayCacheFailsClosedWhenFull(t *testing.T) {
	c := newReplayCache()
	now := time.Unix(1_800_000_000, 0)
	var n [NetNonceSize]byte
	for i := 0; i < maxReplayNonces; i++ {
		binary.BigEndian.PutUint32(n[:4], uint32(i))
		if got := c.check(n[:], now); got != replayFresh {
			t.Fatalf("nonce %d: %v", i, got)
		}
	}
	binary.BigEndian.PutUint32(n[:4], maxReplayNonces)
	if got := c.check(n[:], now.Add(time.Second)); got != replayFull {
		t.Fatalf("new nonce on a full cache: %v, want replayFull", got)
	}
	binary.BigEndian.PutUint32(n[:4], 7)
	if got := c.check(n[:], now.Add(time.Second)); got != replaySeen {
		t.Fatalf("known nonce on a full cache: %v, want replaySeen", got)
	}
}

// Measured on v0.7.2: one sealed FIND_RECORD sent three times got three answers, and a
// replayed PING is answered with a PONG to whatever address the replayer writes as source.
// A node now answers each sealed datagram once; a fresh seal of the same frame still works.
func TestNodeAnswersASealedDatagramOnce(t *testing.T) {
	key, _ := GenerateNetKey()
	nc, _ := NewNetCipher(key)
	node, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	node.SetNetCipher(nc)
	raw, name := signedLeaf(t, "svc", 1, 600, 0)
	if _, _, err := node.Cache.Put(raw, time.Now()); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	defer close(stop)
	go node.Serve(stop)
	cli := loopbackUDP(t)
	dst, _ := net.ResolveUDPAddr("udp", node.Addr())

	ping, _ := EncodeFrame(Frame{Type: MsgPing, Payload: make([]byte, 10)})
	sealedPing, _ := nc.Seal(ping, time.Now())
	find, _ := prepareFindRequest(nc.BlindNameHash(name), nil, nc) // answered with a CHALLENGE
	for _, tc := range []struct {
		what   string
		sealed []byte
	}{{"PING", sealedPing}, {"FIND_RECORD", find}} {
		// The first send is answered (a PING with a PONG, and under the net_key a PING of
		// the node's own to its unknown sender); the two replays get nothing.
		var got [3]int
		for i := range got {
			if _, err := cli.WriteToUDP(tc.sealed, dst); err != nil {
				t.Fatal(err)
			}
			got[i], _ = drain(cli, 150*time.Millisecond)
		}
		if got[0] == 0 || got[1] != 0 || got[2] != 0 {
			t.Errorf("%s sent 3 times: packets back per send %v, want an answer to the first only", tc.what, got)
		}
	}
	if got := node.Stats().ReplaysDropped; got != 4 {
		t.Errorf("replays_dropped = %d, want 4", got)
	}
	if got := node.Stats().NetDropped; got != 0 {
		t.Errorf("net_dropped = %d, want 0: a replay is authenticated, not forged", got)
	}
	resealed, _ := nc.Seal(ping, time.Now())
	if _, err := cli.WriteToUDP(resealed, dst); err != nil {
		t.Fatal(err)
	}
	if pkts, _ := drain(cli, 150*time.Millisecond); pkts == 0 {
		t.Errorf("a fresh seal of the same PING got no answer")
	}
}

// --strict-token is on unless turned off: in every Node, in the `node` flag and the `up`
// config (all three start from defaultStrictToken), and in a config that does not name it.
// A config that says strict_token = false keeps it off, and the resolver answers the
// challenge on its own.
func TestStrictTokenIsOnByDefault(t *testing.T) {
	node, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	if !node.RequireToken {
		t.Fatal("NewNode answers FIND_RECORD from unproven addresses by default")
	}
	if !DefaultClientConfig().StrictToken {
		t.Fatal("DefaultClientConfig has strict_token off")
	}
	dir := t.TempDir()
	for body, want := range map[string]bool{"mcast = true\n": true, "strict_token = false\n": false, "strict_token = true\n": true} {
		p := filepath.Join(dir, "config")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := LoadClientConfig(p)
		if err != nil || cfg.StrictToken != want {
			t.Fatalf("config %q: strict_token = %v (err %v), want %v", body, cfg.StrictToken, err, want)
		}
	}

	raw, name := signedLeaf(t, "svc", 1, 600, 0)
	if _, _, err := node.Cache.Put(raw, time.Now()); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	defer close(stop)
	go node.Serve(stop)
	rec, _, err := ResolveNameWithCipher(name, []string{node.Addr()}, 2*time.Second, "", nil)
	if err != nil || rec.FullName != name {
		t.Fatalf("resolve against a default node: %v", err)
	}
	if got := node.Stats().ChallengesSent; got != 1 {
		t.Fatalf("challenges_sent = %d, want 1 (one extra round trip for a new address)", got)
	}
}

// doctor warns when the config keeps strict_token off: configs written by older
// `ipvp init` runs say strict_token = false, and that explicit value wins.
func TestDoctorWarnsWhenStrictTokenIsOff(t *testing.T) {
	for _, tc := range []struct {
		line, want string
	}{
		{"", "strict_token:  on"},
		{"strict_token = false\n", "strict_token:  off"},
	} {
		dir := writeDoctorHome(t, "")
		cfgPath := filepath.Join(dir, "config")
		b, _ := os.ReadFile(cfgPath)
		if err := os.WriteFile(cfgPath, append(b, tc.line...), 0o600); err != nil {
			t.Fatal(err)
		}
		r, w, _ := os.Pipe()
		orig := os.Stdout
		os.Stdout = w
		ok := runDoctor(nil)
		os.Stdout = orig
		_ = w.Close()
		out, _ := io.ReadAll(r)
		if !ok {
			t.Fatalf("doctor failed with config line %q:\n%s", tc.line, out)
		}
		if !strings.Contains(string(out), tc.want) {
			t.Fatalf("config line %q: doctor output lacks %q:\n%s", tc.line, tc.want, out)
		}
	}
}

// `ipvp status` prints the replay counters that /status reports.
func TestStatusShowsReplayCounters(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(NodeStats{ReplaysDropped: 7, ReplayCacheFull: 5})
	}))
	defer srv.Close()
	r, w, _ := os.Pipe()
	orig := os.Stdout
	os.Stdout = w
	cmdStatus([]string{"--addr", srv.Listener.Addr().String()})
	os.Stdout = orig
	_ = w.Close()
	out, _ := io.ReadAll(r)
	for _, want := range []string{"replays_dropped=7", "replay_cache_full=5"} {
		if !strings.Contains(string(out), want) {
			t.Fatalf("status output lacks %q:\n%s", want, out)
		}
	}
}
