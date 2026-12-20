package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

const WireVersion byte = 0x01

const (
	HeaderSize  = 10
	MaxDatagram = 1200

	DefaultCtrlPort    = 7357
	SigSize            = ed25519.SignatureSize
	PubKeySize         = ed25519.PublicKeySize
	MaxTTLSeconds      = 86400 // 24h hard cap to prevent immortal records
	MaxClockSkewSec    = 300   // 5m future IssuedAt allowance
	MaxEndpoints       = 16
	MaxDelegationDepth = 4
)

var WireMagic = [4]byte{'I', 'P', 'V', 'P'}

// Control-plane message types.
const (
	MsgPing       byte = 0x01
	MsgPong       byte = 0x02
	MsgChallenge  byte = 0x03
	MsgAnnounce   byte = 0x10
	MsgStore      byte = 0x11
	MsgFindRecord byte = 0x12
	MsgRecordResp byte = 0x13
	MsgFindNode   byte = 0x14
	MsgNodeResp   byte = 0x15
)

// Opaque signed envelope kinds (domain-separated).
const (
	EnvServiceRecord byte = 0x01
	EnvDelegation    byte = 0x02
)

// Service transport protocols.
const (
	ProtoTCP    byte = 1
	ProtoUDP    byte = 2
	ProtoQUIC   byte = 3
	ProtoTLSTCP byte = 4
)

func ProtoName(p byte) string {
	switch p {
	case ProtoTCP:
		return "tcp"
	case ProtoUDP:
		return "udp"
	case ProtoQUIC:
		return "quic"
	case ProtoTLSTCP:
		return "tls-tcp"
	default:
		return fmt.Sprintf("unknown(%d)", p)
	}
}

func ParseProto(s string) (byte, error) {
	switch strings.ToLower(s) {
	case "tcp":
		return ProtoTCP, nil
	case "udp":
		return ProtoUDP, nil
	case "quic":
		return ProtoQUIC, nil
	case "tls", "tls-tcp", "tlstcp":
		return ProtoTLSTCP, nil
	default:
		return 0, fmt.Errorf("unknown proto: %q", s)
	}
}

// TLV tag constants for ServiceRecord body.
const (
	TagSvcZonePubKey       byte = 0x01
	TagSvcRootPubKey       byte = 0x02
	TagSvcFullName         byte = 0x03
	TagSvcProto            byte = 0x04
	TagSvcSeq              byte = 0x05
	TagSvcTTL              byte = 0x06
	TagSvcIssuedAt         byte = 0x07
	TagSvcTargetPubKey     byte = 0x08
	TagSvcEndpoint         byte = 0x09
	TagSvcDelegation       byte = 0x0A
	TagSvcNextTargetPubKey byte = 0x0B
)

// TLV tag constants for Delegation body.
const (
	TagDelParentPubKey byte = 0x01
	TagDelChildLabel   byte = 0x02
	TagDelChildPubKey  byte = 0x03
	TagDelSeq          byte = 0x04
	TagDelTTL          byte = 0x05
	TagDelIssuedAt     byte = 0x06
)

// TLV tag constants for RECORD_RESP payload.
const (
	TagRespEnvelope byte = 0x01
	TagRespPeerAddr byte = 0x02
)

var zoneIDEnc = base32.StdEncoding.WithPadding(base32.NoPadding)

// ZoneID derives a 16-char lowercase self-certifying zone identifier from an Ed25519 public key.
func ZoneID(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return strings.ToLower(zoneIDEnc.EncodeToString(h[:10]))
}

// NameHash hashes a normalized IPVP name into a 32-byte DHT/cache key.
func NameHash(name string) [32]byte {
	return sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(name))))
}

// Frame represents a fixed-header UDP control-plane message.
type Frame struct {
	Version byte
	Type    byte
	Flags   uint16
	Payload []byte
}

func EncodeFrame(f Frame) ([]byte, error) {
	if len(f.Payload) > 0xffff {
		return nil, errors.New("frame payload exceeds uint16")
	}
	ver := f.Version
	if ver == 0 {
		ver = WireVersion
	}
	buf := make([]byte, HeaderSize+len(f.Payload))
	copy(buf[0:4], WireMagic[:])
	buf[4] = ver
	buf[5] = f.Type
	binary.BigEndian.PutUint16(buf[6:8], f.Flags)
	binary.BigEndian.PutUint16(buf[8:10], uint16(len(f.Payload)))
	copy(buf[HeaderSize:], f.Payload)
	return buf, nil
}

func DecodeFrame(b []byte) (Frame, error) {
	if len(b) < HeaderSize {
		return Frame{}, errors.New("frame too short")
	}
	if b[0] != WireMagic[0] || b[1] != WireMagic[1] || b[2] != WireMagic[2] || b[3] != WireMagic[3] {
		return Frame{}, errors.New("invalid IPVP magic")
	}
	if b[4] != WireVersion {
		return Frame{}, fmt.Errorf("unsupported IPVP version: %d", b[4])
	}
	plen := int(binary.BigEndian.Uint16(b[8:10]))
	if HeaderSize+plen != len(b) {
		return Frame{}, fmt.Errorf("frame length mismatch: header=%d actual=%d", plen, len(b)-HeaderSize)
	}
	payload := make([]byte, plen)
	copy(payload, b[HeaderSize:])
	return Frame{
		Version: b[4],
		Type:    b[5],
		Flags:   binary.BigEndian.Uint16(b[6:8]),
		Payload: payload,
	}, nil
}

// TLV helpers (tag: 1B, len: 2B BE, value: len bytes).
type tlvField struct {
	Tag byte
	Val []byte
}

func encodeTLVs(fields []tlvField) ([]byte, error) {
	total := 0
	for _, f := range fields {
		if len(f.Val) > 0xffff {
			return nil, fmt.Errorf("tlv tag 0x%02x exceeds uint16 length", f.Tag)
		}
		total += 3 + len(f.Val)
	}
	out := make([]byte, 0, total)
	var hdr [3]byte
	for _, f := range fields {
		hdr[0] = f.Tag
		binary.BigEndian.PutUint16(hdr[1:3], uint16(len(f.Val)))
		out = append(out, hdr[:]...)
		out = append(out, f.Val...)
	}
	return out, nil
}

func decodeTLVs(b []byte) ([]tlvField, error) {
	var fields []tlvField
	i := 0
	for i < len(b) {
		if i+3 > len(b) {
			return nil, errors.New("truncated TLV header")
		}
		tag := b[i]
		l := int(binary.BigEndian.Uint16(b[i+1 : i+3]))
		i += 3
		if i+l > len(b) {
			return nil, fmt.Errorf("truncated TLV value for tag 0x%02x", tag)
		}
		val := make([]byte, l)
		copy(val, b[i:i+l])
		fields = append(fields, tlvField{Tag: tag, Val: val})
		i += l
	}
	return fields, nil
}

// Envelope wraps an opaque serialized body with domain separation and an Ed25519 signature.
// Wire format: [kind 1B][body_len 2B BE][body][sig 64B].
// Signature is ALWAYS computed and verified over [kind][body_len][body] verbatim.
type Envelope struct {
	Kind byte
	Body []byte
	Sig  []byte
	Raw  []byte
}

func SignEnvelope(kind byte, body []byte, priv ed25519.PrivateKey) (Envelope, error) {
	if len(body) > 0xffff {
		return Envelope{}, errors.New("envelope body exceeds uint16")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return Envelope{}, errors.New("invalid Ed25519 private key size")
	}
	signed := make([]byte, 3+len(body))
	signed[0] = kind
	binary.BigEndian.PutUint16(signed[1:3], uint16(len(body)))
	copy(signed[3:], body)
	sig := ed25519.Sign(priv, signed)
	raw := make([]byte, len(signed)+SigSize)
	copy(raw, signed)
	copy(raw[len(signed):], sig)
	return Envelope{Kind: kind, Body: body, Sig: sig, Raw: raw}, nil
}

func DecodeEnvelope(raw []byte) (Envelope, error) {
	if len(raw) < 3+SigSize {
		return Envelope{}, errors.New("envelope too short")
	}
	kind := raw[0]
	bodyLen := int(binary.BigEndian.Uint16(raw[1:3]))
	if 3+bodyLen+SigSize != len(raw) {
		return Envelope{}, fmt.Errorf("envelope length mismatch: bodyLen=%d total=%d", bodyLen, len(raw))
	}
	cp := make([]byte, len(raw))
	copy(cp, raw)
	return Envelope{
		Kind: kind,
		Body: cp[3 : 3+bodyLen],
		Sig:  cp[3+bodyLen:],
		Raw:  cp,
	}, nil
}

func (e Envelope) Verify(pub ed25519.PublicKey) bool {
	if len(pub) != PubKeySize || len(e.Raw) != 3+len(e.Body)+SigSize {
		return false
	}
	signed := e.Raw[:3+len(e.Body)]
	return ed25519.Verify(pub, signed, e.Sig)
}

// Endpoint describes a single IPv4 or IPv6 service address + explicit port.
type Endpoint struct {
	Addr     netip.Addr
	Port     uint16
	Priority uint16
	Weight   uint16
}

func (e Endpoint) Family() byte {
	if e.Addr.Is4() {
		return 4
	}
	return 6
}

func (e Endpoint) AddrPort() string {
	return netip.AddrPortFrom(e.Addr, e.Port).String()
}

func encodeEndpoint(e Endpoint) ([]byte, error) {
	if !e.Addr.IsValid() {
		return nil, errors.New("invalid endpoint IP")
	}
	ipBytes := e.Addr.AsSlice()
	fam := e.Family()
	if fam == 4 && len(ipBytes) != 4 {
		return nil, errors.New("invalid IPv4 bytes")
	}
	if fam == 6 && len(ipBytes) != 16 {
		return nil, errors.New("invalid IPv6 bytes")
	}
	out := make([]byte, 1+len(ipBytes)+6)
	out[0] = fam
	copy(out[1:1+len(ipBytes)], ipBytes)
	off := 1 + len(ipBytes)
	binary.BigEndian.PutUint16(out[off:off+2], e.Port)
	binary.BigEndian.PutUint16(out[off+2:off+4], e.Priority)
	binary.BigEndian.PutUint16(out[off+4:off+6], e.Weight)
	return out, nil
}

func decodeEndpoint(b []byte) (Endpoint, error) {
	if len(b) < 1 {
		return Endpoint{}, errors.New("empty endpoint")
	}
	fam := b[0]
	var addr netip.Addr
	var off int
	switch fam {
	case 4:
		if len(b) != 1+4+6 {
			return Endpoint{}, fmt.Errorf("invalid IPv4 endpoint size: %d", len(b))
		}
		var a4 [4]byte
		copy(a4[:], b[1:5])
		addr = netip.AddrFrom4(a4)
		off = 5
	case 6:
		if len(b) != 1+16+6 {
			return Endpoint{}, fmt.Errorf("invalid IPv6 endpoint size: %d", len(b))
		}
		var a6 [16]byte
		copy(a6[:], b[1:17])
		addr = netip.AddrFrom16(a6)
		off = 17
	default:
		return Endpoint{}, fmt.Errorf("unknown endpoint family: %d", fam)
	}
	return Endpoint{
		Addr:     addr,
		Port:     binary.BigEndian.Uint16(b[off : off+2]),
		Priority: binary.BigEndian.Uint16(b[off+2 : off+4]),
		Weight:   binary.BigEndian.Uint16(b[off+4 : off+6]),
	}, nil
}

// Delegation proves that a parent zone delegated child_label to child_pubkey.
