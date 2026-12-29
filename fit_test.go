package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fitNode is a node under a net_key, as on a private network, where datagrams are largest.
func fitNode(t *testing.T) *Node {
	t.Helper()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	nc, err := NewNetCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	n, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Close() })
	n.SetNetCipher(nc)
	return n
}

// chainRecord builds a record under a chain of hops delegations, signed by the leaf key.
func chainRecord(t *testing.T, label string, hops int, eps []Endpoint) (ServiceRecord, ed25519.PrivateKey) {
	t.Helper()
	rootPub, rootPriv, _ := ed25519.GenerateKey(rand.Reader)
	parent, zonePub, zonePriv := rootPriv, rootPub, rootPriv
	var dels [][]byte
	labels := ""
	for h := range hops {
		cp, cpriv, _ := ed25519.GenerateKey(rand.Reader)
		lbl := fmt.Sprintf("c%d", h)
		env, err := (Delegation{ParentPubKey: parent.Public().(ed25519.PublicKey), ChildLabel: lbl,
			ChildPubKey: cp, Seq: 1, TTL: 3600}).Sign(parent)
		if err != nil {
			t.Fatal(err)
		}
		dels = append(dels, env.Raw)
		parent, zonePub, zonePriv = cpriv, cp, cpriv
		labels = lbl + "." + labels
	}
	return ServiceRecord{
		ZonePubKey: zonePub, RootPubKey: rootPub, FullName: label + "." + labels + ZoneID(rootPub),
		Proto: ProtoTLSTCP, Seq: 1, TTL: 120, IssuedAt: time.Now().Unix(), TargetPubKey: zonePub,
		Endpoints: eps, Delegations: dels,
	}, zonePriv
}

func v6Endpoints(n int) []Endpoint {
	eps := make([]Endpoint, n)
	for i := range eps {
		eps[i] = ep(fmt.Sprintf("[2001:db8::%x]:8443", i+1))
	}
	return eps
}

func v4Endpoints(n int) []Endpoint {
	eps := make([]Endpoint, n)
	for i := range eps {
		eps[i] = Endpoint{Addr: netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)}), Port: 8443, Priority: 10, Weight: 100}
	}
	return eps
}

// wireSizes measures, without fit.go, the sealed STORE and FIND_RECORD answer for rec.
func wireSizes(t *testing.T, n *Node, rec ServiceRecord, priv ed25519.PrivateKey) (store, answer int) {
	t.Helper()
	env, err := rec.Sign(priv)
	if err != nil {
		t.Fatal(err)
	}
	f, _ := EncodeFrame(Frame{Type: MsgStore, Payload: env.Raw})
	s, _ := n.sealIfNeeded(f)
	tlv, _ := encodeTLVs([]tlvField{{Tag: TagRespEnvelope, Val: env.Raw}})
	g, _ := EncodeFrame(Frame{Type: MsgRecordResp, Payload: tlv})
	a, _ := n.sealIfNeeded(g)
	return len(s), len(a)
}

// mostThatFit counts, without fit.go, how many of rec's endpoints fit in one datagram.
func mostThatFit(t *testing.T, n *Node, rec ServiceRecord, priv ed25519.PrivateKey) int {
	t.Helper()
	all := rec.Endpoints
	for k := len(all); k > 0; k-- {
		rec.Endpoints = all[:k]
		if s, a := wireSizes(t, n, rec, priv); max(s, a) <= MaxDatagram {
			return k
		}
	}
	return 0
}

// A delegated record with every endpoint it may carry is larger than a datagram: endpoints
// the user listed are refused at once, with how many would fit, instead of a record that
// only the signing node ever holds.
func TestListedEndpointsThatDoNotFitAreRefused(t *testing.T) {
	n := fitNode(t)
	rec, priv := chainRecord(t, "api", MaxDelegationDepth, v6Endpoints(MaxEndpoints))
	if s, _ := wireSizes(t, n, rec, priv); s <= MaxDatagram {
		t.Fatalf("setup: the full record is a %d-byte STORE, it should not fit", s)
	}
	want := mostThatFit(t, n, rec, priv)
	_, err := signForWire(n, rec, priv)
	if err == nil {
		t.Fatal("16 listed endpoints under 4 delegations were signed, yet no datagram carries them")
	}
	if !strings.Contains(err.Error(), fmt.Sprintf("at most %d fit", want)) {
		t.Fatalf("the refusal does not say that %d fit: %v", want, err)
	}
}

// Endpoints found on the host are cut, from the end of the list, until the record travels;
// the STORE then reaches a peer.
func TestFoundEndpointsAreCutToFit(t *testing.T) {
	n := fitNode(t)
	all := v6Endpoints(MaxEndpoints)
	rec, priv := chainRecord(t, "api", MaxDelegationDepth, all)
	want := mostThatFit(t, n, rec, priv)
	env, out, err := signToFit(n, rec, priv)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != len(all)-want || !sameEndpoints(out, all[want:]) {
		t.Fatalf("left out %s, want the last %d", endpointList(out), len(all)-want)
	}
	got, err := VerifyAndDecodeServiceRecord(env.Raw)
	if err != nil || !sameEndpoints(got.Endpoints, all[:want]) {
		t.Fatalf("published %v (err %v), want the first %d endpoints", got.Endpoints, err, want)
	}
	peer, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	if err := n.SendFrame(peer.LocalAddr().(*net.UDPAddr), Frame{Type: MsgStore, Payload: env.Raw}); err != nil {
		t.Fatalf("the cut record does not travel: %v", err)
	}
}

// The answer to a FIND_RECORD wraps the record in a TLV, a few bytes more than the STORE: a
// record whose STORE just fits would still never be answered, so the answer is what counts.
func TestTheFindRecordAnswerHasToFitToo(t *testing.T) {
	n := fitNode(t)
	for size := 1; size <= 63; size++ {
		for k := 2; k <= MaxEndpoints; k++ {
			rec, priv := chainRecord(t, strings.Repeat("a", size), MaxDelegationDepth, v4Endpoints(k))
			s, a := wireSizes(t, n, rec, priv)
			if s > MaxDatagram || a <= MaxDatagram {
				continue
			}
			_, out, err := signToFit(n, rec, priv)
			if err != nil {
				t.Fatal(err)
			}
			if len(out) == 0 {
				t.Fatalf("a %d-byte STORE fits but its %d-byte answer does not, and nothing was left out", s, a)
			}
			return
		}
	}
	t.Fatal("setup: found no record whose STORE fits and whose answer does not")
}

// A host with more addresses than a record carries (a container host, say) publishes the
// first MaxEndpoints instead of failing to sign.
func TestMoreFoundAddressesThanARecordCarriesAreCutToTheMax(t *testing.T) {
	n := fitNode(t)
	rec, priv := chainRecord(t, "web", 0, v4Endpoints(MaxEndpoints+4))
	env, out, err := signToFit(n, rec, priv)
	if err != nil {
		t.Fatalf("20 found addresses: %v", err)
	}
	got, _ := VerifyAndDecodeServiceRecord(env.Raw)
	if len(got.Endpoints) != MaxEndpoints || len(out) != 4 {
		t.Fatalf("published %d and left out %d, want %d and 4", len(got.Endpoints), len(out), MaxEndpoints)
	}
}

// The refresh compares the addresses it finds with the ones it found, not with the cut list
// it published: otherwise a cut record would look changed at every look and be published
// again every 5 s.
func TestACutRecordIsNotPublishedAgainAtEveryLook(t *testing.T) {
	defer func(d time.Duration) { exposeCheckEvery = d }(exposeCheckEvery)
	exposeCheckEvery = 20 * time.Millisecond
	node, rec, priv, held := freshRecord(t, []Endpoint{ep("192.0.2.10:4443")})
	many := v4Endpoints(MaxEndpoints + 4)
	var moved atomic.Bool
	current := func() []Endpoint {
		if moved.Load() {
			return many
		}
		return rec.Endpoints
	}
	stop := make(chan struct{})
	defer close(stop)
	go keepRecordFresh(node, rec, priv, 120, current, stop)
	moved.Store(true)
	deadline := time.Now().Add(2 * time.Second)
	for len(held().Endpoints) != MaxEndpoints {
		if time.Now().After(deadline) {
			t.Fatalf("the moved record holds %d endpoints, want %d", len(held().Endpoints), MaxEndpoints)
		}
		time.Sleep(5 * time.Millisecond)
	}
	first := held().Seq
	time.Sleep(200 * time.Millisecond)
	if got := held().Seq; got != first {
		t.Fatalf("nothing changed after the move, yet the record was published %d more time(s)", got-first)
	}
}
