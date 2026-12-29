package main

import (
	"encoding/binary"
	"errors"
	"log"
	"net"
	"time"
)

func (n *Node) Serve(stop <-chan struct{}) {
	// PING the seeds and the peers read from the state file now, not at the first tick.
	n.sweepPeers(time.Now())
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case now := <-t.C:
				n.Cache.Prune(now)
				n.sweepPeers(now)
			}
		}
	}()

	buf := make([]byte, 2048)
	for {
		select {
		case <-stop:
			return
		default:
		}
		_ = n.Conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
		nr, raddr, err := n.Conn.ReadFromUDP(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			select {
			case <-stop:
			default:
				log.Printf("[ipvp-node %s] control loop exiting on read error: %v", n.Addr(), err)
			}
			return
		}
		n.handleDatagram(buf[:nr], raddr)
	}
}

// handleDatagram runs one received control datagram through relay unwrapping, the per-IP
// limit, the size cap, net_key opening and frame decoding, then dispatches it.
func (n *Node) handleDatagram(pkt []byte, raddr *net.UDPAddr) {
	if n.isRelay(raddr) {
		// The relay aggregates many members behind one address and enforces its own
		// per-IP limit; its payloads are still sealed with net_key and verified below.
		if pkt = n.handleRelayPacket(pkt); pkt == nil {
			return
		}
	} else if raddr != nil && !n.limiter.Allow(raddr.IP.String(), time.Now()) {
		n.stats.rateLimited.Add(1)
		return
	}
	if len(pkt) > MaxDatagram {
		n.stats.invalidFrames.Add(1)
		return
	}
	rawPkt, err := n.openIfNeeded(pkt)
	if err != nil {
		return
	}
	f, err := DecodeFrame(rawPkt)
	if err != nil {
		n.stats.invalidFrames.Add(1)
		return
	}
	n.stats.packetsIn.Add(1)
	// Do NOT add sender to peer table until frame passes type-specific validation in handleFrame.
	n.handleFrame(f, raddr)
}

func (n *Node) handleFrame(f Frame, raddr *net.UDPAddr) {
	now := time.Now()
	switch f.Type {
	case MsgPing:
		n.handlePing(f, raddr)
	case MsgPong:
		n.handlePong(f, raddr, now)
	case MsgAnnounce, MsgStore:
		n.handleStore(f, raddr, now)
	case MsgFindRecord:
		n.handleFindRecord(f, raddr, now)
	case MsgFindNode:
		n.handleFindNode(f, raddr)
	case MsgRecordResp:
		n.handleLookupAnswer(f, now)
	case MsgChallenge:
		n.handleLookupChallenge(f, raddr)
	}
}

func (n *Node) handlePing(f Frame, raddr *net.UDPAddr) {
	// A PING carries an 8-byte nonce and a 2-byte port, as large as the PONG it asks for;
	// a shorter one would get a reply larger than itself, so it is dropped.
	if len(f.Payload) < 10 {
		return
	}
	// Reply with PONG without admitting the sender until it proves reachability
	// via a valid PONG nonce or a cryptographically verified ANNOUNCE/STORE.
	if pong, err := MakePongFrame(n.CtrlPort(), f.Payload[:8]); err == nil {
		if wire, err := n.sealIfNeeded(pong); err == nil {
			_ = n.writeWire(wire, raddr)
		}
	}
	if n.isRelay(raddr) {
		// A member just joined the relay group: bring it up to date.
		n.pushCacheViaRelay(time.Now(), false)
		return
	}
	// Under a net_key the PING opened under it and passed the replay cache, so its sender
	// holds the key: PING it in turn. Once it answers it is admitted and gets our cache,
	// so a node that knows us only as a configured peer (no multicast between us) learns
	// our records as LAN neighbours do. Without a net_key a PING proves nothing, and a PING
	// back would double what a forged one gets.
	if n.NetCipher != nil {
		n.probePeer(raddr)
	}
}

func (n *Node) handlePong(f Frame, raddr *net.UDPAddr, now time.Time) {
	if len(f.Payload) >= 10 && n.consumePingNonce(f.Payload[:8], now) {
		n.stats.pongsAccepted.Add(1)
		if n.isRelay(raddr) {
			return // relayed members are reached through the relay, not by address
		}
		if pp := int(binary.BigEndian.Uint16(f.Payload[8:10])); pp > 0 {
			peer := &net.UDPAddr{IP: raddr.IP, Port: pp, Zone: raddr.Zone}
			if n.markSeen(peer, now) {
				// The peer echoed a nonce we sent it, so it is reachable and asked for nothing:
				// this is the only point where a new peer receives our cache.
				log.Printf("[ipvp-node %s] admitted peer %s (PONG verified)", n.Addr(), peer)
				n.pushCacheTo(peer)
			}
		}
		return
	}
	n.stats.pongsRejected.Add(1)
}

func (n *Node) handleStore(f Frame, raddr *net.UDPAddr, now time.Time) {
	if len(f.Payload) > 0 && f.Payload[0] == EnvZoneRevocation {
		zr, updated, err := n.Cache.PutZoneRevocation(f.Payload)
		if err != nil {
			n.stats.invalidRecords.Add(1)
			return
		}
		if !updated {
			return
		}
		n.stats.revocationsStored.Add(1)
		log.Printf("[ipvp-node %s] stored zone revocation %s.%s seq=%d from %s",
			n.Addr(), zr.ChildLabel, ZoneID(zr.ParentPubKey), zr.Seq, raddr)
		n.probePeer(raddr)
		n.gossip(f.Payload, raddr)
		return
	}
	rec, updated, err := n.Cache.Put(f.Payload, now)
	if err != nil {
		n.stats.invalidRecords.Add(1)
		return
	}
	if !updated {
		return
	}
	if rec.TTL == 0 {
		n.stats.revocationsStored.Add(1)
	} else if rec.IsExpired(now) {
		// Kept only as a seq high-water mark: not worth spreading.
		return
	} else {
		n.stats.recordsStored.Add(1)
	}
	log.Printf("[ipvp-node %s] stored %s seq=%d ttl=%d endpoints=%d from %s",
		n.Addr(), rec.FullName, rec.Seq, rec.TTL, len(rec.Endpoints), raddr)
	n.probePeer(raddr)
	n.gossip(f.Payload, raddr)
}

// probePeer starts the PING/PONG reachability proof for an unknown sender, or a known one
// not seen for peerRefreshAfter. A valid signed
// envelope says nothing about the UDP source address, which is trivially spoofed, so the
// sender enters the routing table only once it answers with the PING nonce.
func (n *Node) probePeer(raddr *net.UDPAddr) {
	if raddr == nil || n.isRelay(raddr) || !n.rt.Quiet(raddr, time.Now()) {
		return
	}
	_ = n.SendPing(raddr)
}

// gossip re-broadcasts a newly stored envelope to every peer except the one it came from.
func (n *Node) gossip(payload []byte, from *net.UDPAddr) {
	f := Frame{Type: MsgStore, Payload: payload}
	for _, p := range n.Peers() {
		if from == nil || p.String() != from.String() {
			_ = n.SendFrame(p, f)
		}
	}
	if from == nil || !n.isRelay(from) {
		n.sendViaRelay(f)
	}
}

func (n *Node) handleFindRecord(f Frame, raddr *net.UDPAddr, now time.Time) {
	if len(f.Payload) != 32 && len(f.Payload) != 32+tokenSize {
		return
	}
	// Through the relay the address is the relay's, so a token proves nothing there; the
	// sender is a member, and the datagram opened under the net_key the relay requires.
	viaRelay := n.isRelay(raddr)
	if n.RequireToken && !viaRelay && !n.checkChallengeToken(f.Payload, raddr, now) {
		return
	}
	var h [32]byte
	copy(h[:], f.Payload[:32])
	if _, ok := n.Cache.LookupForPeer(h, now); !ok {
		if viaRelay {
			// Only a member that holds the record answers: the relay copies every answer
			// to every member, and referrals to addresses behind it reach no one.
			return
		}
		if raddr.IP.IsLoopback() && n.asksAround() {
			if ch, ok := n.askAround(h); ok {
				go n.answerLater(h, ch, raddr)
				return
			}
		}
	}
	n.replyFindRecord(h, raddr, now)
}

// replyFindRecord answers with the record (or what withholds it), else with referrals.
func (n *Node) replyFindRecord(h [32]byte, raddr *net.UDPAddr, now time.Time) {
	var fields []tlvField
	if envs, ok := n.Cache.LookupForPeer(h, now); ok {
		for _, raw := range envs {
			fields = append(fields, tlvField{Tag: TagRespEnvelope, Val: raw})
		}
	} else {
		fields = n.peerReferrals(h, raddr, 5)
	}
	if payload, err := encodeTLVs(fields); err == nil {
		_ = n.SendFrame(raddr, Frame{Type: MsgRecordResp, Payload: payload})
	}
}

func (n *Node) checkChallengeToken(payload []byte, raddr *net.UDPAddr, now time.Time) bool {
	var tok []byte
	if len(payload) == 32+tokenSize {
		tok = payload[32:]
	}
	if n.verifyToken(raddr.IP, tok, now) {
		return true
	}
	challenge := n.issueToken(raddr.IP, now)
	n.stats.challengesSent.Add(1)
	_ = n.SendFrame(raddr, Frame{Type: MsgChallenge, Payload: challenge[:]})
	return false
}

func (n *Node) handleFindNode(f Frame, raddr *net.UDPAddr) {
	if len(f.Payload) != 32 && len(f.Payload) != 32+tokenSize {
		return
	}
	// Up to 8 referrals answer a 42-byte query: under --strict-token the caller proves its
	// address first, as for FIND_RECORD.
	if n.RequireToken && !n.checkChallengeToken(f.Payload, raddr, time.Now()) {
		return
	}
	var target [32]byte
	copy(target[:], f.Payload[:32])
	if payload, err := encodeTLVs(n.peerReferrals(target, raddr, 8)); err == nil {
		_ = n.SendFrame(raddr, Frame{Type: MsgNodeResp, Payload: payload})
	}
}

func (n *Node) peerReferrals(target [32]byte, exclude *net.UDPAddr, k int) []tlvField {
	var fields []tlvField
	for _, p := range n.ClosestPeers(target, k) {
		if p.String() != exclude.String() {
			fields = append(fields, tlvField{Tag: TagRespPeerAddr, Val: []byte(p.String())})
		}
	}
	return fields
}

func (n *Node) Close() error {
	if n.McastConn != nil {
		_ = n.McastConn.Close()
	}
	if n.Mcast6Conn != nil {
		_ = n.Mcast6Conn.Close()
	}
	return n.Conn.Close()
}

// MakePongFrame builds a PONG echoing the PING nonce and advertising our control port.
func MakePongFrame(ctrlPort uint16, nonce []byte) ([]byte, error) {
	var payload [10]byte
	if len(nonce) >= 8 {
		copy(payload[:8], nonce[:8])
	}
	binary.BigEndian.PutUint16(payload[8:10], ctrlPort)
	return EncodeFrame(Frame{Type: MsgPong, Payload: payload[:]})
}
