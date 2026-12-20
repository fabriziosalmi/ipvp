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
	"time"
)

const (
	WireVersion byte = 0x01
	HeaderSize       = 10
	MaxDatagram      = 1200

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
type Delegation struct {
	ParentPubKey ed25519.PublicKey
	ChildLabel   string
	ChildPubKey  ed25519.PublicKey
	Seq          uint64
	TTL          uint32
	IssuedAt     int64
}

func (d Delegation) Sign(parentPriv ed25519.PrivateKey) (Envelope, error) {
	if d.IssuedAt == 0 {
		d.IssuedAt = time.Now().Unix()
	}
	if len(d.ParentPubKey) != PubKeySize {
		d.ParentPubKey = parentPriv.Public().(ed25519.PublicKey)
	}
	if len(d.ChildPubKey) != PubKeySize {
		return Envelope{}, errors.New("invalid child pubkey")
	}
	label := strings.ToLower(strings.TrimSpace(d.ChildLabel))
	if label == "" {
		return Envelope{}, errors.New("empty child label")
	}
	var seqB [8]byte
	var ttlB [4]byte
	var iatB [8]byte
	binary.BigEndian.PutUint64(seqB[:], d.Seq)
	binary.BigEndian.PutUint32(ttlB[:], d.TTL)
	binary.BigEndian.PutUint64(iatB[:], uint64(d.IssuedAt))
	body, err := encodeTLVs([]tlvField{
		{Tag: TagDelParentPubKey, Val: d.ParentPubKey},
		{Tag: TagDelChildLabel, Val: []byte(label)},
		{Tag: TagDelChildPubKey, Val: d.ChildPubKey},
		{Tag: TagDelSeq, Val: seqB[:]},
		{Tag: TagDelTTL, Val: ttlB[:]},
		{Tag: TagDelIssuedAt, Val: iatB[:]},
	})
	if err != nil {
		return Envelope{}, err
	}
	return SignEnvelope(EnvDelegation, body, parentPriv)
}

func isValidLabel(s string) bool {
	if len(s) == 0 || len(s) > 63 {
		return false
	}
	if s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if !isLower && !isDigit && c != '-' {
			return false
		}
	}
	return true
}

func VerifyAndDecodeDelegation(raw []byte) (Delegation, error) {
	env, err := DecodeEnvelope(raw)
	if err != nil {
		return Delegation{}, err
	}
	if env.Kind != EnvDelegation {
		return Delegation{}, fmt.Errorf("expected delegation envelope, got 0x%02x", env.Kind)
	}
	fields, err := decodeTLVs(env.Body)
	if err != nil {
		return Delegation{}, err
	}
	var d Delegation
	seen := make(map[byte]bool, len(fields))
	for _, f := range fields {
		if seen[f.Tag] {
			return Delegation{}, fmt.Errorf("duplicate delegation TLV tag 0x%02x", f.Tag)
		}
		seen[f.Tag] = true
		switch f.Tag {
		case TagDelParentPubKey:
			if len(f.Val) != PubKeySize {
				return Delegation{}, errors.New("invalid parent pubkey length")
			}
			d.ParentPubKey = ed25519.PublicKey(f.Val)
		case TagDelChildLabel:
			d.ChildLabel = string(f.Val)
		case TagDelChildPubKey:
			if len(f.Val) != PubKeySize {
				return Delegation{}, errors.New("invalid child pubkey length")
			}
			d.ChildPubKey = ed25519.PublicKey(f.Val)
		case TagDelSeq:
			if len(f.Val) != 8 {
				return Delegation{}, errors.New("invalid delegation seq")
			}
			d.Seq = binary.BigEndian.Uint64(f.Val)
		case TagDelTTL:
			if len(f.Val) != 4 {
				return Delegation{}, errors.New("invalid delegation ttl")
			}
			d.TTL = binary.BigEndian.Uint32(f.Val)
		case TagDelIssuedAt:
			if len(f.Val) != 8 {
				return Delegation{}, errors.New("invalid delegation issued_at")
			}
			d.IssuedAt = int64(binary.BigEndian.Uint64(f.Val))
		}
	}
	if len(d.ParentPubKey) != PubKeySize || len(d.ChildPubKey) != PubKeySize || d.ChildLabel == "" {
		return Delegation{}, errors.New("incomplete delegation record")
	}
	if !isValidLabel(d.ChildLabel) {
		return Delegation{}, fmt.Errorf("invalid delegation child label: %q", d.ChildLabel)
	}
	if !env.Verify(d.ParentPubKey) {
		return Delegation{}, errors.New("invalid delegation signature")
	}
	if d.TTL > MaxTTLSeconds {
		return Delegation{}, fmt.Errorf("delegation ttl %d exceeds max %d", d.TTL, MaxTTLSeconds)
	}
	if d.IssuedAt > time.Now().Unix()+MaxClockSkewSec {
		return Delegation{}, errors.New("delegation issued_at too far in the future")
	}
	if time.Now().Unix() > d.IssuedAt+int64(d.TTL) {
		return Delegation{}, errors.New("delegation expired")
	}
	return d, nil
}

// ServiceRecord describes an IPVP service with dual-stack endpoints and mandatory TLS pubkey pinning.
type ServiceRecord struct {
	ZonePubKey       ed25519.PublicKey
	RootPubKey       ed25519.PublicKey
	FullName         string
	Proto            byte
	Seq              uint64
	TTL              uint32
	IssuedAt         int64
	TargetPubKey     ed25519.PublicKey
	NextTargetPubKey ed25519.PublicKey // Optional rotation grace key (also accepted by TLS pin verifier)
	Endpoints        []Endpoint
	Delegations      [][]byte // Ordered parent -> child chain (root -> c1 -> c2 -> ... -> zone)
}

func (r ServiceRecord) IsExpired(now time.Time) bool {
	if r.TTL == 0 {
		return true
	}
	return now.Unix() > r.IssuedAt+int64(r.TTL)
}

func (r ServiceRecord) Sign(zonePriv ed25519.PrivateKey) (Envelope, error) {
	if r.IssuedAt == 0 {
		r.IssuedAt = time.Now().Unix()
	}
	zonePub := zonePriv.Public().(ed25519.PublicKey)
	if len(r.ZonePubKey) != PubKeySize {
		r.ZonePubKey = zonePub
	}
	if len(r.RootPubKey) != PubKeySize {
		r.RootPubKey = zonePub
	}
	if len(r.TargetPubKey) != PubKeySize {
		r.TargetPubKey = zonePub
	}
	name := strings.ToLower(strings.TrimSpace(r.FullName))
	if name == "" {
		return Envelope{}, errors.New("empty service full name")
	}
	var seqB [8]byte
	var ttlB [4]byte
	var iatB [8]byte
	binary.BigEndian.PutUint64(seqB[:], r.Seq)
	binary.BigEndian.PutUint32(ttlB[:], r.TTL)
	binary.BigEndian.PutUint64(iatB[:], uint64(r.IssuedAt))
	fields := []tlvField{
		{Tag: TagSvcZonePubKey, Val: r.ZonePubKey},
		{Tag: TagSvcRootPubKey, Val: r.RootPubKey},
		{Tag: TagSvcFullName, Val: []byte(name)},
		{Tag: TagSvcProto, Val: []byte{r.Proto}},
		{Tag: TagSvcSeq, Val: seqB[:]},
		{Tag: TagSvcTTL, Val: ttlB[:]},
		{Tag: TagSvcIssuedAt, Val: iatB[:]},
		{Tag: TagSvcTargetPubKey, Val: r.TargetPubKey},
	}
	if len(r.NextTargetPubKey) == PubKeySize {
		fields = append(fields, tlvField{Tag: TagSvcNextTargetPubKey, Val: r.NextTargetPubKey})
	}
	for _, ep := range r.Endpoints {
		epB, err := encodeEndpoint(ep)
		if err != nil {
			return Envelope{}, err
		}
		fields = append(fields, tlvField{Tag: TagSvcEndpoint, Val: epB})
	}
	for _, d := range r.Delegations {
		if len(d) > 0 {
			fields = append(fields, tlvField{Tag: TagSvcDelegation, Val: d})
		}
	}
	body, err := encodeTLVs(fields)
	if err != nil {
		return Envelope{}, err
	}
	return SignEnvelope(EnvServiceRecord, body, zonePriv)
}

func applyServiceRecordField(r *ServiceRecord, f tlvField) error {
	switch f.Tag {
	case TagSvcZonePubKey:
		if len(f.Val) != PubKeySize {
			return errors.New("invalid zone pubkey length")
		}
		r.ZonePubKey = ed25519.PublicKey(f.Val)
	case TagSvcRootPubKey:
		if len(f.Val) != PubKeySize {
			return errors.New("invalid root pubkey length")
		}
		r.RootPubKey = ed25519.PublicKey(f.Val)
	case TagSvcFullName:
		r.FullName = strings.ToLower(string(f.Val))
	case TagSvcProto:
		if len(f.Val) != 1 {
			return errors.New("invalid proto length")
		}
		r.Proto = f.Val[0]
	case TagSvcSeq:
		if len(f.Val) != 8 {
			return errors.New("invalid seq length")
		}
		r.Seq = binary.BigEndian.Uint64(f.Val)
	case TagSvcTTL:
		if len(f.Val) != 4 {
			return errors.New("invalid ttl length")
		}
		r.TTL = binary.BigEndian.Uint32(f.Val)
	case TagSvcIssuedAt:
		if len(f.Val) != 8 {
			return errors.New("invalid issued_at length")
		}
		r.IssuedAt = int64(binary.BigEndian.Uint64(f.Val))
	case TagSvcTargetPubKey:
		if len(f.Val) != PubKeySize {
			return errors.New("invalid target pubkey length")
		}
		r.TargetPubKey = ed25519.PublicKey(f.Val)
	case TagSvcNextTargetPubKey:
		if len(f.Val) != PubKeySize {
			return errors.New("invalid next target pubkey length")
		}
		r.NextTargetPubKey = ed25519.PublicKey(f.Val)
	case TagSvcEndpoint:
		ep, err := decodeEndpoint(f.Val)
		if err != nil {
			return err
		}
		r.Endpoints = append(r.Endpoints, ep)
	case TagSvcDelegation:
		if len(r.Delegations) >= MaxDelegationDepth {
			return fmt.Errorf("delegation chain exceeds max depth %d", MaxDelegationDepth)
		}
		r.Delegations = append(r.Delegations, f.Val)
	}
	return nil
}

func parseServiceRecordTLVs(body []byte) (ServiceRecord, error) {
	fields, err := decodeTLVs(body)
	if err != nil {
		return ServiceRecord{}, err
	}
	var r ServiceRecord
	seen := make(map[byte]bool, len(fields))
	for _, f := range fields {
		// Reject duplicate singleton TLV tags to prevent parser differentials.
		if f.Tag != TagSvcEndpoint && f.Tag != TagSvcDelegation {
			if seen[f.Tag] {
				return ServiceRecord{}, fmt.Errorf("duplicate service record TLV tag 0x%02x", f.Tag)
			}
			seen[f.Tag] = true
		}
		if err := applyServiceRecordField(&r, f); err != nil {
			return ServiceRecord{}, err
		}
	}
	return r, nil
}

func verifyDelegationChain(r ServiceRecord, rootID string) error {
	if r.ZonePubKey.Equal(r.RootPubKey) {
		return nil
	}
	if len(r.Delegations) == 0 {
		return errors.New("missing parent delegation for child zone")
	}
	currentPub := r.RootPubKey
	suffix := "." + rootID
	for i, rawDel := range r.Delegations {
		del, err := VerifyAndDecodeDelegation(rawDel)
		if err != nil {
			return fmt.Errorf("invalid delegation hop %d: %w", i, err)
		}
		if !del.ParentPubKey.Equal(currentPub) {
			return fmt.Errorf("delegation hop %d parent does not match expected key", i)
		}
		suffix = "." + del.ChildLabel + suffix
		currentPub = del.ChildPubKey
	}
	if !currentPub.Equal(r.ZonePubKey) {
		return errors.New("delegation chain tip does not match zone_pubkey")
	}
	if !strings.HasSuffix(r.FullName, suffix) {
		return fmt.Errorf("record name %q does not match delegated suffix %q", r.FullName, suffix)
	}
	return nil
}

func validateServiceRecordBounds(r ServiceRecord) error {
	if r.TTL > MaxTTLSeconds {
		return fmt.Errorf("record ttl %d exceeds max %d", r.TTL, MaxTTLSeconds)
	}
	if r.IssuedAt > time.Now().Unix()+MaxClockSkewSec {
		return errors.New("record issued_at too far in the future")
	}
	if len(r.Endpoints) > MaxEndpoints {
		return fmt.Errorf("too many endpoints: %d (max %d)", len(r.Endpoints), MaxEndpoints)
	}
	for _, ep := range r.Endpoints {
		if ep.Port == 0 {
			return errors.New("endpoint port must be non-zero")
		}
	}
	return nil
}

// VerifyAndDecodeServiceRecord verifies the opaque envelope signature AND the parent->child trust chain.
func VerifyAndDecodeServiceRecord(raw []byte) (ServiceRecord, error) {
	env, err := DecodeEnvelope(raw)
	if err != nil {
		return ServiceRecord{}, err
	}
	if env.Kind != EnvServiceRecord {
		return ServiceRecord{}, fmt.Errorf("expected service record envelope, got 0x%02x", env.Kind)
	}
	r, err := parseServiceRecordTLVs(env.Body)
	if err != nil {
		return ServiceRecord{}, err
	}
	if len(r.ZonePubKey) != PubKeySize || len(r.RootPubKey) != PubKeySize || len(r.TargetPubKey) != PubKeySize {
		return ServiceRecord{}, errors.New("incomplete service record keys")
	}
	if r.FullName == "" {
		return ServiceRecord{}, errors.New("empty service record name")
	}
	if !env.Verify(r.ZonePubKey) {
		return ServiceRecord{}, errors.New("invalid service record signature")
	}
	rootID := ZoneID(r.RootPubKey)
	if !strings.HasSuffix(r.FullName, "."+rootID) {
		return ServiceRecord{}, fmt.Errorf("record name %q does not match root zone_id %q", r.FullName, rootID)
	}
	if err := verifyDelegationChain(r, rootID); err != nil {
		return ServiceRecord{}, err
	}
	if err := validateServiceRecordBounds(r); err != nil {
		return ServiceRecord{}, err
	}
	return r, nil
}
