package main

import (
	"encoding/binary"
	"errors"
	"log"
	"net"
	"time"
)

func (n *Node) Serve(stop <-chan struct{}) {
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case now := <-t.C:
				n.Cache.Prune(now)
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
			return
		}
		if nr > MaxDatagram {
			n.stats.invalidFrames.Add(1)
			continue
		}
		if raddr != nil && !n.limiter.Allow(raddr.IP.String(), time.Now()) {
			n.stats.rateLimited.Add(1)
			continue
		}
		rawPkt, err := n.openIfNeeded(buf[:nr])
		if err != nil {
			n.stats.netDropped.Add(1)
			continue
		}
		f, err := DecodeFrame(rawPkt)
		if err != nil {
			n.stats.invalidFrames.Add(1)
			continue
		}
		n.stats.packetsIn.Add(1)
		// Do NOT add sender to peer table until frame passes type-specific validation in handleFrame.
		n.handleFrame(f, raddr)
	}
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
	}
}

func (n *Node) handlePing(f Frame, raddr *net.UDPAddr) {
	var nonce []byte
	if len(f.Payload) >= 8 {
		nonce = f.Payload[:8]
	}
	// Reply with PONG without admitting the sender until it proves reachability
	// via a valid PONG nonce or a cryptographically verified ANNOUNCE/STORE.
	if pong, err := MakePongFrame(n.CtrlPort(), nonce); err == nil {
		if wire, err := n.sealIfNeeded(pong); err == nil {
			_, _ = n.Conn.WriteToUDP(wire, raddr)
		}
	}
}

func (n *Node) handlePong(f Frame, raddr *net.UDPAddr, now time.Time) {
	if len(f.Payload) >= 10 && n.consumePingNonce(f.Payload[:8], now) {
		n.stats.pongsAccepted.Add(1)
		if pp := int(binary.BigEndian.Uint16(f.Payload[8:10])); pp > 0 {
			n.AddPeer(&net.UDPAddr{IP: raddr.IP, Port: pp})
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
		n.AddPeer(raddr)
		log.Printf("[ipvp-node %s] stored zone revocation %s.%s seq=%d from %s",
			n.Addr(), zr.ChildLabel, ZoneID(zr.ParentPubKey), zr.Seq, raddr)
		gossip := Frame{Type: MsgStore, Payload: f.Payload}
		for _, p := range n.Peers() {
			if p.String() != raddr.String() {
				_ = n.SendFrame(p, gossip)
			}
		}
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
	} else {
		n.stats.recordsStored.Add(1)
	}
	n.AddPeer(raddr)
	log.Printf("[ipvp-node %s] stored %s seq=%d ttl=%d endpoints=%d from %s",
		n.Addr(), rec.FullName, rec.Seq, rec.TTL, len(rec.Endpoints), raddr)
	gossip := Frame{Type: MsgStore, Payload: f.Payload}
	for _, p := range n.Peers() {
		if p.String() != raddr.String() {
			_ = n.SendFrame(p, gossip)
		}
	}
}

func (n *Node) handleFindRecord(f Frame, raddr *net.UDPAddr, now time.Time) {
	if len(f.Payload) != 32 && len(f.Payload) != 32+tokenSize {
		return
	}
	if n.RequireToken && !n.checkChallengeToken(f.Payload, raddr, now) {
		return
	}
	var h [32]byte
	copy(h[:], f.Payload[:32])
	var fields []tlvField
	if _, raw, ok := n.Cache.GetOrRevokedByHash(h, now); ok {
		fields = append(fields, tlvField{Tag: TagRespEnvelope, Val: raw})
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
	if len(f.Payload) != 32 {
		return
	}
	var target [32]byte
	copy(target[:], f.Payload)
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

// ResolveName queries seed peers and/or LAN multicast until a valid signed record is found.

func MakePongFrame(ctrlPort uint16, nonce []byte) ([]byte, error) {
	var payload [10]byte
	if len(nonce) >= 8 {
		copy(payload[:8], nonce[:8])
	}
	binary.BigEndian.PutUint16(payload[8:10], ctrlPort)
	return EncodeFrame(Frame{Type: MsgPong, Payload: payload[:]})
}
