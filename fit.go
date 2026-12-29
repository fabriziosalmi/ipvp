package main

import (
	"crypto/ed25519"
	"fmt"
	"log"
	"strings"
)

// A record travels whole in one datagram: in a STORE, in an ANNOUNCE, and in the answer to a
// FIND_RECORD, sealed under the net_key when there is one. A signed record too large for that
// is cached by the node that signed it and reaches no one else, so publishers check it first.

// recordWireSize is the size of the largest datagram that carries raw: the FIND_RECORD answer
// (one TLV around the envelope) or the STORE, sealed as n seals them.
func (n *Node) recordWireSize(raw []byte) (int, error) {
	store, err := EncodeFrame(Frame{Type: MsgStore, Payload: raw})
	if err != nil {
		return 0, err
	}
	resp, err := encodeTLVs([]tlvField{{Tag: TagRespEnvelope, Val: raw}})
	if err != nil {
		return 0, err
	}
	answer, err := EncodeFrame(Frame{Type: MsgRecordResp, Payload: resp})
	if err != nil {
		return 0, err
	}
	if len(answer) > len(store) {
		store = answer
	}
	wire, err := n.sealIfNeeded(store)
	if err != nil {
		return 0, err
	}
	return len(wire), nil
}

// signForWire signs rec as it is and refuses it when it cannot travel: more than MaxEndpoints
// endpoints, or a datagram above MaxDatagram. The error says how many endpoints would fit.
// It is for endpoints the user listed, which are published as listed or not at all.
func signForWire(n *Node, rec ServiceRecord, priv ed25519.PrivateKey) (Envelope, error) {
	env, out, err := signToFit(n, rec, priv)
	if err != nil {
		return Envelope{}, err
	}
	if len(out) > 0 {
		kept := len(rec.Endpoints) - len(out)
		return Envelope{}, fmt.Errorf("%s: %d endpoints cannot be published with %d delegation(s): "+
			"at most %d fit (a record carries %d at most and travels in one %d-byte datagram), list fewer",
			rec.FullName, len(rec.Endpoints), len(rec.Delegations), kept, MaxEndpoints, MaxDatagram)
	}
	return env, nil
}

// signToFit signs rec, leaving out endpoints from the end of the list (the least preferred)
// until the record has at most MaxEndpoints and travels in one datagram. It returns the
// endpoints it left out. It fails when not even one endpoint fits.
func signToFit(n *Node, rec ServiceRecord, priv ed25519.PrivateKey) (Envelope, []Endpoint, error) {
	all := rec.Endpoints
	keep := min(len(all), MaxEndpoints)
	for {
		rec.Endpoints = all[:keep]
		env, err := rec.Sign(priv)
		if err != nil {
			return Envelope{}, nil, err
		}
		size, err := n.recordWireSize(env.Raw)
		if err != nil {
			return Envelope{}, nil, err
		}
		if size <= MaxDatagram {
			return env, all[keep:], nil
		}
		if keep <= 1 {
			return Envelope{}, nil, fmt.Errorf("%s: even with one endpoint the record is a %d-byte datagram, above %d (%d delegation(s))",
				rec.FullName, size, MaxDatagram, len(rec.Delegations))
		}
		keep--
	}
}

// storeFitted signs rec to fit, stores it, and returns it with the endpoints it published. When it
// leaves endpoints out it logs which, once for each new set (note holds the last line).
// It is for endpoints found on this host, which are many on some hosts.
func storeFitted(n *Node, rec ServiceRecord, priv ed25519.PrivateKey, note *string) (Envelope, []Endpoint, error) {
	env, out, err := signToFit(n, rec, priv)
	if err != nil {
		return Envelope{}, nil, err
	}
	line := ""
	if len(out) > 0 {
		line = leftOutNote(rec.FullName, out, len(rec.Endpoints))
	}
	if line != *note {
		*note = line
		if line != "" {
			log.Printf("[ipvp] %s", line)
		}
	}
	n.Store(env.Raw)
	return env, rec.Endpoints[:len(rec.Endpoints)-len(out)], nil
}

// leftOutNote says which endpoints a record leaves out, for the log.
func leftOutNote(name string, out []Endpoint, total int) string {
	addrs := make([]string, len(out))
	for i, ep := range out {
		addrs[i] = ep.AddrPort()
	}
	return fmt.Sprintf("%s publishes %d of %d endpoints, so that it fits in one %d-byte datagram; left out: %s",
		name, total-len(out), total, MaxDatagram, strings.Join(addrs, ", "))
}
