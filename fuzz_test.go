package main

import (
	"bytes"
	"crypto/ed25519"
	"net"
	"net/netip"
	"testing"
	"time"
)

// Fuzz targets for every decoder that reads bytes from the network. Each one checks a
// property, not only the absence of a panic: canonical round trips for the framing layers,
// "accepted means signed and in bounds" for envelopes, "no admission and no amplification"
// for the node, and "amplification factor 1" for the relay. Seed keys are derived from fixed
// seeds so a corpus entry stays meaningful across runs.
//
// Run one target: go test -run '^$' -fuzz '^FuzzServiceRecord$' -fuzztime 60s .

func seedKey(b byte) (ed25519.PublicKey, ed25519.PrivateKey) {
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize))
	return priv.Public().(ed25519.PublicKey), priv
}

// fuzzEnvelopes returns a root record, a two-hop delegated record, a tombstone, a
// delegation and a zone revocation, all signed now with fixed keys.
func fuzzEnvelopes(tb testing.TB) (rootRec, delegRec, tomb, del, zr []byte) {
	tb.Helper()
	rootPub, rootPriv := seedKey(1)
	deptPub, deptPriv := seedKey(2)
	teamPub, teamPriv := seedKey(3)
	now := time.Now().Unix()
	mustRaw := func(e Envelope, err error) []byte {
		if err != nil {
			tb.Fatal(err)
		}
		return e.Raw
	}
	eps := []Endpoint{
		{Addr: netip.MustParseAddr("192.0.2.10"), Port: 7361, Priority: 10, Weight: 1},
		{Addr: netip.MustParseAddr("2001:db8::10"), Port: 7361, Priority: 20, Weight: 1},
	}
	rootRec = mustRaw(ServiceRecord{FullName: "api." + ZoneID(rootPub), Proto: ProtoQUIC, Seq: 3, TTL: 600,
		IssuedAt: now, Endpoints: eps, NextTargetPubKey: deptPub}.Sign(rootPriv))
	tomb = mustRaw(ServiceRecord{FullName: "old." + ZoneID(rootPub), Proto: ProtoTLSTCP, Seq: 9, TTL: 0,
		IssuedAt: now}.Sign(rootPriv))
	del = mustRaw(Delegation{ParentPubKey: rootPub, ChildLabel: "dept", ChildPubKey: deptPub, Seq: 1, TTL: 3600,
		IssuedAt: now}.Sign(rootPriv))
	del2 := mustRaw(Delegation{ParentPubKey: deptPub, ChildLabel: "team", ChildPubKey: teamPub, Seq: 1, TTL: 3600,
		IssuedAt: now}.Sign(deptPriv))
	delegRec = mustRaw(ServiceRecord{ZonePubKey: teamPub, RootPubKey: rootPub,
		FullName: "svc.team.dept." + ZoneID(rootPub), Proto: ProtoTLSTCP, Seq: 1, TTL: 600, IssuedAt: now,
		Endpoints: eps[:1], Delegations: [][]byte{del, del2}}.Sign(teamPriv))
	zr = mustRaw(ZoneRevocation{ParentPubKey: rootPub, ChildLabel: "dept", Seq: 1, IssuedAt: now}.Sign(rootPriv))
	return rootRec, delegRec, tomb, del, zr
}

func addAll(f *testing.F, seeds ...[]byte) {
	for _, s := range seeds {
		f.Add(s)
	}
}

func FuzzDecodeFrame(f *testing.F) {
	ping, _ := EncodeFrame(Frame{Type: MsgPing, Payload: make([]byte, 10)})
	empty, _ := EncodeFrame(Frame{Type: MsgFindNode})
	addAll(f, ping, empty, []byte("IPVP"), nil)
	f.Fuzz(func(t *testing.T, b []byte) {
		fr, err := DecodeFrame(b)
		if err != nil {
			return
		}
		back, err := EncodeFrame(fr)
		if err != nil || !bytes.Equal(back, b) {
			t.Fatalf("accepted frame is not canonical: in=%x out=%x err=%v", b, back, err)
		}
	})
}

func FuzzDecodeTLVs(f *testing.F) {
	rootRec, _, _, _, _ := fuzzEnvelopes(f)
	env, _ := DecodeEnvelope(rootRec)
	addAll(f, env.Body, []byte{0x01, 0x00, 0x00}, []byte{0x01, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, b []byte) {
		fields, err := decodeTLVs(b)
		if err != nil {
			return
		}
		back, err := encodeTLVs(fields)
		if err != nil || !bytes.Equal(back, b) {
			t.Fatalf("accepted TLVs are not canonical: in=%x out=%x err=%v", b, back, err)
		}
	})
}

func FuzzDecodeEndpoint(f *testing.F) {
	for _, s := range []string{"192.0.2.1", "2001:db8::1", "::ffff:192.0.2.1"} {
		b, _ := encodeEndpoint(Endpoint{Addr: netip.MustParseAddr(s), Port: 7361, Priority: 1, Weight: 2})
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		ep, err := decodeEndpoint(b)
		if err != nil {
			return
		}
		back, err := encodeEndpoint(ep)
		if err != nil || !bytes.Equal(back, b) {
			t.Fatalf("accepted endpoint is not canonical: in=%x out=%x err=%v", b, back, err)
		}
	})
}

func FuzzDecodeEnvelope(f *testing.F) {
	rootRec, delegRec, tomb, del, zr := fuzzEnvelopes(f)
	addAll(f, rootRec, delegRec, tomb, del, zr)
	f.Fuzz(func(t *testing.T, b []byte) {
		env, err := DecodeEnvelope(b)
		if err != nil {
			return
		}
		if !bytes.Equal(env.Raw, b) || 3+len(env.Body)+SigSize != len(b) || len(env.Sig) != SigSize {
			t.Fatalf("envelope layout broken: len=%d body=%d sig=%d", len(b), len(env.Body), len(env.Sig))
		}
	})
}

// checkAcceptedRecord states what acceptance of a service record guarantees.
func checkAcceptedRecord(t *testing.T, b []byte, r ServiceRecord) {
	t.Helper()
	env, err := DecodeEnvelope(b)
	if err != nil || env.Kind != EnvServiceRecord || !env.Verify(r.ZonePubKey) {
		t.Fatalf("accepted a record whose envelope does not verify under its zone key")
	}
	if !isValidName(r.FullName) || !bytes.HasSuffix([]byte(r.FullName), []byte("."+ZoneID(r.RootPubKey))) {
		t.Fatalf("accepted name %q outside its root zone", r.FullName)
	}
	if r.TTL > MaxTTLSeconds || len(r.Endpoints) > MaxEndpoints || len(r.Delegations) > MaxDelegationDepth {
		t.Fatalf("accepted a record out of bounds: ttl=%d endpoints=%d hops=%d", r.TTL, len(r.Endpoints), len(r.Delegations))
	}
	if !r.ZonePubKey.Equal(r.RootPubKey) && len(r.Delegations) == 0 {
		t.Fatal("accepted a child-zone record with no delegation chain")
	}
	for _, ep := range r.Endpoints {
		if ep.Port == 0 {
			t.Fatal("accepted an endpoint with port 0")
		}
	}
	again, err := VerifyAndDecodeServiceRecord(b)
	if err != nil || again.FullName != r.FullName || again.Seq != r.Seq || len(again.Endpoints) != len(r.Endpoints) {
		t.Fatalf("decoding is not deterministic: %v", err)
	}
}

func FuzzServiceRecord(f *testing.F) {
	rootRec, delegRec, tomb, _, _ := fuzzEnvelopes(f)
	addAll(f, rootRec, delegRec, tomb)
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := VerifyAndDecodeServiceRecord(b)
		if err != nil {
			return
		}
		checkAcceptedRecord(t, b, r)
	})
}

func FuzzDelegation(f *testing.F) {
	_, _, _, del, _ := fuzzEnvelopes(f)
	f.Add(del)
	f.Fuzz(func(t *testing.T, b []byte) {
		d, err := VerifyAndDecodeDelegation(b)
		if err != nil {
			return
		}
		env, _ := DecodeEnvelope(b)
		if env.Kind != EnvDelegation || !env.Verify(d.ParentPubKey) || !isValidLabel(d.ChildLabel) || d.TTL > MaxTTLSeconds {
			t.Fatalf("accepted an unsigned or out-of-bounds delegation: %+v", d)
		}
	})
}

func FuzzZoneRevocation(f *testing.F) {
	_, _, _, _, zr := fuzzEnvelopes(f)
	f.Add(zr)
	f.Fuzz(func(t *testing.T, b []byte) {
		z, err := VerifyAndDecodeZoneRevocation(b)
		if err != nil {
			return
		}
		env, _ := DecodeEnvelope(b)
		if env.Kind != EnvZoneRevocation || !env.Verify(z.ParentPubKey) || !isValidLabel(z.ChildLabel) {
			t.Fatalf("accepted an unsigned zone revocation: %+v", z)
		}
	})
}

func FuzzNetCipherOpen(f *testing.F) {
	nc, err := NewNetCipher(bytes.Repeat([]byte{7}, NetKeySize))
	if err != nil {
		f.Fatal(err)
	}
	t0 := time.Unix(1_800_000_000, 0)
	ping, _ := EncodeFrame(Frame{Type: MsgPing, Payload: make([]byte, 10)})
	sealed, _ := nc.Seal(ping, t0)
	addAll(f, sealed, make([]byte, NetOverhead), nil)
	f.Fuzz(func(t *testing.T, b []byte) {
		out, err := nc.Open(b, t0)
		if err != nil {
			return
		}
		if len(out) != len(b)-NetOverhead {
			t.Fatalf("opened %d bytes into %d plaintext bytes", len(b), len(out))
		}
	})
}

// FuzzNodeDatagram feeds raw datagrams to a node under --strict-token. Whatever arrives,
// the sender is never admitted (admission needs the echo of a random nonce) and never gets
// more bytes back than it sent.
func FuzzNodeDatagram(f *testing.F) {
	rootRec, delegRec, tomb, _, zr := fuzzEnvelopes(f)
	for _, fr := range []Frame{
		{Type: MsgPing, Payload: make([]byte, 10)},
		{Type: MsgPong, Payload: make([]byte, 10)},
		{Type: MsgStore, Payload: rootRec},
		{Type: MsgAnnounce, Payload: delegRec},
		{Type: MsgStore, Payload: tomb},
		{Type: MsgStore, Payload: zr},
		{Type: MsgFindRecord, Payload: make([]byte, 32)},
		{Type: MsgFindRecord, Payload: make([]byte, 48)},
		{Type: MsgFindNode, Payload: make([]byte, 32)},
	} {
		b, _ := EncodeFrame(fr)
		f.Add(b)
	}
	node, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		f.Fatal(err)
	}
	defer node.Close()
	node.RequireToken = true
	node.limiter = newIPRateLimiter(1e9, 1e9) // the fuzzer is one source sending fast
	// Replies go to a closed port: the kernel drops them, and the node's own byte counter,
	// updated synchronously by writeWire, says how much it sent.
	from := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}
	f.Fuzz(func(t *testing.T, b []byte) {
		before := node.stats.bytesOut.Load()
		node.handleDatagram(b, from)
		got := int(node.stats.bytesOut.Load() - before)
		if got > len(b) {
			t.Fatalf("%d-byte datagram got %d bytes back", len(b), got)
		}
		if peers := node.Peers(); len(peers) != 0 {
			t.Fatalf("a datagram admitted %v without a PONG", peers)
		}
	})
}

// FuzzRelayPacket checks the relay's own promise: no reply larger than the packet that
// caused it, nothing delivered back to the sender, and the member caps hold.
func FuzzRelayPacket(f *testing.F) {
	r := &BlindRelay{limiter: newIPRateLimiter(1e9, 1e9), groups: make(map[[RelayGroupSize]byte]map[string]relayPeer)}
	copy(r.secret[:], bytes.Repeat([]byte{9}, 32))
	sender := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 4000}
	other := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 2), Port: 4000}
	var group [RelayGroupSize]byte
	now := time.Unix(1_800_000_000, 0)
	r.register(group, other, now)
	c := r.cookie(group, sender, now.Unix()/60)
	reg := append(append([]byte{RelayOpRegister}, group[:]...), c[:]...)
	zero := append(append([]byte{RelayOpRegister}, group[:]...), make([]byte, RelayCookieSize)...)
	fwd := append(append([]byte{RelayOpForward}, group[:]...), 1, 2, 3)
	addAll(f, reg, zero, fwd, []byte{RelayOpForward})
	f.Fuzz(func(t *testing.T, b []byte) {
		reply, deliver := r.handlePacket(b, sender, now)
		if len(reply) > len(b) {
			t.Fatalf("%d-byte packet got a %d-byte reply", len(b), len(reply))
		}
		for _, d := range deliver {
			if d.String() == sender.String() {
				t.Fatal("relay delivered a packet back to its sender")
			}
		}
		if len(deliver) > 0 && (len(b) <= relayHeaderSize || b[0] != RelayOpForward) {
			t.Fatalf("delivered a non-FORWARD packet: %x", b)
		}
		r.mu.Lock()
		total := r.total
		r.mu.Unlock()
		if total > maxRelayClients {
			t.Fatalf("relay holds %d members, cap is %d", total, maxRelayClients)
		}
	})
}

// FuzzResolverResponse runs a RECORD_RESP payload through the resolver. Accepted records
// must match the name asked for, and referrals stay literal and bounded.
func FuzzResolverResponse(f *testing.F) {
	rootRec, delegRec, tomb, _, zr := fuzzEnvelopes(f)
	rootPub, _ := seedKey(1)
	name := "api." + ZoneID(rootPub)
	for _, fields := range [][]tlvField{
		{{Tag: TagRespEnvelope, Val: rootRec}},
		{{Tag: TagRespEnvelope, Val: delegRec}, {Tag: TagRespEnvelope, Val: zr}},
		{{Tag: TagRespEnvelope, Val: tomb}},
		{{Tag: TagRespPeerAddr, Val: []byte("192.0.2.1:7357")}, {Tag: TagRespPeerAddr, Val: []byte("localhost:7357")}},
	} {
		b, _ := encodeTLVs(fields)
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		fields, err := decodeTLVs(b)
		if err != nil {
			return
		}
		rs := &resolveState{target: NameHash(name), hashFn: NameHash, visited: map[string]bool{}, responses: map[string]bool{}}
		rs.processFields(fields)
		if len(rs.queue) > maxReferralsPerResp {
			t.Fatalf("one response queued %d referrals", len(rs.queue))
		}
		for _, a := range rs.queue {
			if _, ok := parseReferral([]byte(a.String())); !ok {
				t.Fatalf("queued a referral that is not a literal unicast address: %v", a)
			}
		}
		if rs.found && rs.bestRec.FullName != name {
			t.Fatalf("resolver accepted %q while asking for %q", rs.bestRec.FullName, name)
		}
	})
}

// Every single-byte change and every truncation of a signed envelope is refused: the
// exhaustive version of what FuzzServiceRecord samples.
func TestEverySingleByteTamperIsRefused(t *testing.T) {
	rootPub, rootPriv := seedKey(1)
	deptPub, deptPriv := seedKey(2)
	now := time.Now().Unix()
	del, err := Delegation{ParentPubKey: rootPub, ChildLabel: "dept", ChildPubKey: deptPub, Seq: 1, TTL: 3600, IssuedAt: now}.Sign(rootPriv)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := ServiceRecord{ZonePubKey: deptPub, RootPubKey: rootPub, FullName: "api.dept." + ZoneID(rootPub),
		Proto: ProtoTLSTCP, Seq: 1, TTL: 600, IssuedAt: now,
		Endpoints:   []Endpoint{{Addr: netip.MustParseAddr("192.0.2.10"), Port: 7361}},
		Delegations: [][]byte{del.Raw}}.Sign(deptPriv)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := ZoneRevocation{ParentPubKey: rootPub, ChildLabel: "dept", Seq: 1, IssuedAt: now}.Sign(rootPriv)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		raw    []byte
		verify func([]byte) error
	}{
		{"service record", rec.Raw, func(b []byte) error { _, err := VerifyAndDecodeServiceRecord(b); return err }},
		{"delegation", del.Raw, func(b []byte) error { _, err := VerifyAndDecodeDelegation(b); return err }},
		{"zone revocation", zr.Raw, func(b []byte) error { _, err := VerifyAndDecodeZoneRevocation(b); return err }},
	} {
		if err := tc.verify(tc.raw); err != nil {
			t.Fatalf("%s: the untouched envelope is refused: %v", tc.name, err)
		}
		tried := 0
		for i := range tc.raw {
			for _, x := range []byte{0x01, 0x80, 0xff} {
				b := bytes.Clone(tc.raw)
				b[i] ^= x
				tried++
				if tc.verify(b) == nil {
					t.Fatalf("%s: byte %d ^ 0x%02x still verifies", tc.name, i, x)
				}
			}
		}
		for n := 0; n < len(tc.raw); n++ {
			tried++
			if tc.verify(tc.raw[:n]) == nil {
				t.Fatalf("%s: truncation to %d bytes still verifies", tc.name, n)
			}
		}
		t.Logf("%s: %d bytes, %d tampered variants, all refused", tc.name, len(tc.raw), tried)
	}
}

// The fuzz oracles only run on accepted inputs, so the seeds must be accepted.
func TestFuzzSeedsAreAccepted(t *testing.T) {
	rootRec, delegRec, tomb, del, zr := fuzzEnvelopes(t)
	for name, raw := range map[string][]byte{"root record": rootRec, "delegated record": delegRec, "tombstone": tomb} {
		r, err := VerifyAndDecodeServiceRecord(raw)
		if err != nil {
			t.Fatalf("%s seed refused: %v", name, err)
		}
		checkAcceptedRecord(t, raw, r)
	}
	if _, err := VerifyAndDecodeDelegation(del); err != nil {
		t.Fatalf("delegation seed refused: %v", err)
	}
	if _, err := VerifyAndDecodeZoneRevocation(zr); err != nil {
		t.Fatalf("zone revocation seed refused: %v", err)
	}
}
