package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
)

func ResolveName(name string, seedPeers []string, timeout time.Duration, mcastAddr ...string) (ServiceRecord, []byte, error) {
	mcAddr := ""
	if len(mcastAddr) > 0 {
		mcAddr = mcastAddr[0]
	}
	return ResolveNameWithCipher(name, seedPeers, timeout, mcAddr, nil)
}

type resolveState struct {
	target       [32]byte
	hashFn       func(string) [32]byte
	visited      map[string]bool
	responses    map[string]bool
	queue        []*net.UDPAddr
	found        bool
	firstFoundAt time.Time
	bestRec      ServiceRecord
	bestRaw      []byte
	zoneRevoked  map[[32]byte]ZoneRevocation // verified zone revocations seen in any response
	lastSent     time.Time
}

// peerAnswerWait is how long the resolver keeps waiting for a peer it asked that has not
// answered yet: longer than the lookupWait a node spends asking around before it answers.
const peerAnswerWait = lookupWait + 300*time.Millisecond

// patient reports whether a peer that was asked has not answered and may still do so.
func (rs *resolveState) patient() bool {
	return len(rs.responses) < len(rs.visited) && time.Since(rs.lastSent) < peerAnswerWait
}

func (rs *resolveState) flushQueue(uconn *net.UDPConn, req []byte) {
	for len(rs.queue) > 0 {
		addr := rs.queue[0]
		rs.queue = rs.queue[1:]
		key := addr.String()
		if rs.visited[key] {
			continue
		}
		rs.visited[key] = true
		rs.lastSent = time.Now()
		_, _ = uconn.WriteToUDP(req, addr)
	}
}

// considerZoneRevocation records a verified parent-signed zone revocation from any peer.
func (rs *resolveState) considerZoneRevocation(raw []byte) {
	zr, err := VerifyAndDecodeZoneRevocation(raw)
	if err != nil {
		return
	}
	if rs.zoneRevoked == nil {
		rs.zoneRevoked = make(map[[32]byte]ZoneRevocation)
	}
	rs.zoneRevoked[ZoneRevocationKey(zr.ParentPubKey, zr.ChildLabel)] = zr
}

// revokedBy returns the zone revocation that cuts rec's delegation chain, if any was seen.
func (rs *resolveState) revokedBy(rec ServiceRecord) (ZoneRevocation, bool) {
	for _, rawDel := range rec.Delegations {
		del, err := VerifyAndDecodeDelegation(rawDel)
		if err != nil {
			continue // already verified when the record was accepted
		}
		if zr, ok := rs.zoneRevoked[ZoneRevocationKey(del.ParentPubKey, del.ChildLabel)]; ok {
			return zr, true
		}
	}
	return ZoneRevocation{}, false
}

func (rs *resolveState) considerEnvelope(raw []byte) {
	if len(raw) > 0 && raw[0] == EnvZoneRevocation {
		rs.considerZoneRevocation(raw)
		return
	}
	rec, err := VerifyAndDecodeServiceRecord(raw)
	if err != nil || rs.hashFn(rec.FullName) != rs.target {
		return
	}
	// Revocation tombstones (ttl==0) always override stale active records at equal or lower seq.
	if rec.TTL == 0 {
		if !rs.found || rec.Seq >= rs.bestRec.Seq {
			if !rs.found {
				rs.firstFoundAt = time.Now()
			}
			rs.bestRec = rec
			rs.bestRaw = nil
			rs.found = true
		}
		return
	}
	if rec.IsExpired(time.Now()) {
		return
	}
	if !rs.found || rec.Seq > rs.bestRec.Seq {
		if !rs.found {
			rs.firstFoundAt = time.Now()
		}
		rs.bestRec = rec
		rs.bestRaw = make([]byte, len(raw))
		copy(rs.bestRaw, raw)
		rs.found = true
	}
}

// Referrals come from whoever answered, so they are bounded: honest nodes send at most 5
// per RECORD_RESP, and one resolution contacts at most maxResolvePeers addresses.
const (
	maxReferralsPerResp = 8
	maxResolvePeers     = 64
)

// parseReferral accepts only a literal unicast ip:port. A hostname would make the resolver
// run a DNS lookup chosen by a remote peer, so it is refused, like multicast and port 0.
func parseReferral(b []byte) (*net.UDPAddr, bool) {
	ap, err := netip.ParseAddrPort(string(b))
	if err != nil || ap.Port() == 0 {
		return nil, false
	}
	a := ap.Addr().Unmap()
	if a.IsUnspecified() || a.IsMulticast() {
		return nil, false
	}
	return net.UDPAddrFromAddrPort(netip.AddrPortFrom(a, ap.Port())), true
}

func (rs *resolveState) processFields(fields []tlvField) {
	referrals := 0
	for _, fld := range fields {
		switch fld.Tag {
		case TagRespEnvelope:
			rs.considerEnvelope(fld.Val)
		case TagRespPeerAddr:
			if referrals >= maxReferralsPerResp {
				continue
			}
			referrals++
			paddr, ok := parseReferral(fld.Val)
			if !ok || rs.visited[paddr.String()] || len(rs.visited)+len(rs.queue) >= maxResolvePeers {
				continue
			}
			rs.queue = append(rs.queue, paddr)
		}
	}
}

func (rs *resolveState) doneWaiting() bool {
	return rs.found && len(rs.queue) == 0 && len(rs.responses) >= len(rs.visited)
}

func prepareFindRequest(target [32]byte, token []byte, nc *NetCipher) ([]byte, error) {
	payload := make([]byte, 32+len(token))
	copy(payload[:32], target[:])
	copy(payload[32:], token)
	req, err := EncodeFrame(Frame{Type: MsgFindRecord, Payload: payload})
	if err != nil || nc == nil {
		return req, err
	}
	return nc.Seal(req, time.Now())
}

func seedResolveQueue(seedPeers []string) []*net.UDPAddr {
	queue := make([]*net.UDPAddr, 0, len(seedPeers))
	for _, p := range seedPeers {
		if p == "" {
			continue
		}
		if addr, err := net.ResolveUDPAddr("udp", p); err == nil {
			queue = append(queue, addr)
		}
	}
	return queue
}

func nextResolveWait(rs *resolveState, collectGrace time.Duration) (time.Duration, bool) {
	wait := 150 * time.Millisecond
	if !rs.found {
		return wait, true
	}
	rem := time.Until(rs.firstFoundAt.Add(collectGrace))
	if rem <= 0 || len(rs.responses) >= len(rs.visited) {
		return 0, false
	}
	if rem < wait {
		return rem, true
	}
	return wait, true
}

func decodeResolveFrame(raw []byte, nc *NetCipher) (Frame, bool) {
	if nc != nil {
		var err error
		if raw, err = nc.Open(raw, time.Now()); err != nil {
			return Frame{}, false
		}
	}
	f, err := DecodeFrame(raw)
	return f, err == nil
}

func ResolveNameWithCipher(
	name string,
	seedPeers []string,
	timeout time.Duration,
	mcAddr string,
	nc *NetCipher,
) (ServiceRecord, []byte, error) {
	if len(seedPeers) == 0 && mcAddr == "" {
		return ServiceRecord{}, nil, errors.New("no peers or multicast address configured for resolution")
	}
	uconn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return ServiceRecord{}, nil, err
	}
	defer uconn.Close()

	hashFn := NameHash
	if nc != nil {
		hashFn = nc.BlindNameHash
	}
	rs := &resolveState{
		target:    hashFn(name),
		hashFn:    hashFn,
		visited:   make(map[string]bool),
		responses: make(map[string]bool),
		queue:     seedResolveQueue(seedPeers),
	}
	req, err := prepareFindRequest(rs.target, nil, nc)
	if err != nil {
		return ServiceRecord{}, nil, err
	}
	if mcAddr != "" {
		if gaddr, err := net.ResolveUDPAddr("udp4", mcAddr); err == nil {
			_, _ = uconn.WriteToUDP(req, gaddr)
		}
	}

	deadline := time.Now().Add(timeout)
	const collectGrace = 120 * time.Millisecond
	buf := make([]byte, 2048)

	for time.Now().Before(deadline) {
		rs.flushQueue(uconn, req)
		wait, keepWaiting := nextResolveWait(rs, collectGrace)
		if !keepWaiting {
			break
		}
		_ = uconn.SetReadDeadline(time.Now().Add(wait))
		nr, raddr, err := uconn.ReadFromUDP(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				if rs.found || (len(rs.queue) == 0 && !rs.patient()) {
					break
				}
				continue
			}
			return ServiceRecord{}, nil, err
		}
		if nr > MaxDatagram {
			continue
		}
		f, ok := decodeResolveFrame(buf[:nr], nc)
		if !ok {
			continue
		}
		if f.Type == MsgChallenge && len(f.Payload) == tokenSize && raddr != nil {
			if retryReq, err := prepareFindRequest(rs.target, f.Payload, nc); err == nil {
				_, _ = uconn.WriteToUDP(retryReq, raddr)
			}
			continue
		}
		if f.Type != MsgRecordResp {
			continue
		}
		if raddr != nil {
			rs.responses[raddr.String()] = true
		}
		if fields, err := decodeTLVs(f.Payload); err == nil {
			rs.processFields(fields)
		}
		if rs.doneWaiting() {
			break
		}
	}
	return rs.result(name, mcAddr)
}

func (rs *resolveState) result(name, mcAddr string) (ServiceRecord, []byte, error) {
	if rs.found {
		if rs.bestRec.TTL == 0 {
			return ServiceRecord{}, nil, fmt.Errorf("record %q has been revoked (seq=%d)", name, rs.bestRec.Seq)
		}
		if zr, ok := rs.revokedBy(rs.bestRec); ok {
			return ServiceRecord{}, nil, fmt.Errorf("record %q is under zone %s.%s, revoked by its parent (seq=%d)",
				name, zr.ChildLabel, ZoneID(zr.ParentPubKey), zr.Seq)
		}
		return rs.bestRec, rs.bestRaw, nil
	}
	if len(rs.zoneRevoked) > 0 {
		return ServiceRecord{}, nil, fmt.Errorf("record %q withheld by peers: its zone was revoked by its parent", name)
	}
	if mcAddr == "" {
		return ServiceRecord{}, nil, fmt.Errorf("record not found for %q", name)
	}
	return ServiceRecord{}, nil, fmt.Errorf("record not found for %q (mcast=%s)", name, mcAddr)
}
