package main

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"
)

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
	if !isValidLabel(label) {
		return Envelope{}, fmt.Errorf("invalid child label %q (want [a-z0-9-]{1,63}, no leading/trailing hyphen)", d.ChildLabel)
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

const maxNameLen = 253

// isValidName reports whether name is a dot-separated list of valid labels (DNS-safe).
func isValidName(name string) bool {
	if len(name) == 0 || len(name) > maxNameLen {
		return false
	}
	for _, lbl := range strings.Split(name, ".") {
		if !isValidLabel(lbl) {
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
	if !isValidName(name) {
		return Envelope{}, fmt.Errorf("invalid service full name %q", r.FullName)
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
	if !isValidName(r.FullName) {
		return ServiceRecord{}, fmt.Errorf("invalid service record name %q", r.FullName)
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
