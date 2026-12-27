package main

import (
	"log"
	"net"
	"time"
)

// markSeen records a verified PONG from addr; it returns true if addr is a new peer.
func (n *Node) markSeen(addr *net.UDPAddr, now time.Time) bool {
	if addr == nil || addr.String() == n.Conn.LocalAddr().String() {
		return false
	}
	return n.rt.Seen(addr, now)
}

// sweepPeers drops the peers that stopped answering and PINGs the ones not seen lately.
func (n *Node) sweepPeers(now time.Time) {
	ping, dropped := n.rt.Sweep(now)
	for _, p := range dropped {
		log.Printf("[ipvp-node %s] dropped peer %s (no PONG for %s)", n.Addr(), p, peerDeadAfter)
	}
	for _, p := range ping {
		_ = n.SendPing(p)
	}
}

// LivePeers counts the peers that answered a PING within peerDeadAfter of now.
func (n *Node) LivePeers(now time.Time) int {
	return n.rt.Live(now)
}

func (n *Node) AddPeer(addr *net.UDPAddr) {
	_ = n.addPeerTracked(addr)
}

func (n *Node) addPeerTracked(addr *net.UDPAddr) bool {
	if addr == nil || addr.String() == n.Conn.LocalAddr().String() {
		return false
	}
	return n.rt.Insert(addr)
}

func (n *Node) Peers() []*net.UDPAddr {
	return n.rt.All()
}

func (n *Node) ClosestPeers(target [32]byte, k int) []*net.UDPAddr {
	return n.rt.Closest(target, k)
}
