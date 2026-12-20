package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"
)

// EnvZoneRevocation revokes an entire delegated child zone (parent_pubkey, child_label)
// so any ServiceRecord whose delegation chain crosses that hop is rejected.
const EnvZoneRevocation byte = 0x03

const (
	TagZRParentPubKey byte = 0x01
	TagZRChildLabel   byte = 0x02
	TagZRSeq          byte = 0x03
	TagZRIssuedAt     byte = 0x04
)

type ZoneRevocation struct {
	ParentPubKey ed25519.PublicKey
	ChildLabel   string
	Seq          uint64
	IssuedAt     int64
}

func ZoneRevocationKey(parentPub ed25519.PublicKey, childLabel string) [32]byte {
	h := sha256.New()
	h.Write([]byte("ipvp-zrev-v1:"))
	h.Write(parentPub)
	h.Write([]byte(":"))
	h.Write([]byte(strings.ToLower(strings.TrimSpace(childLabel))))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func (zr ZoneRevocation) Sign(parentPriv ed25519.PrivateKey) (Envelope, error) {
	if zr.IssuedAt == 0 {
		zr.IssuedAt = time.Now().Unix()
	}
	if len(zr.ParentPubKey) != PubKeySize {
		zr.ParentPubKey = parentPriv.Public().(ed25519.PublicKey)
	}
	label := strings.ToLower(strings.TrimSpace(zr.ChildLabel))
	if !isValidLabel(label) {
		return Envelope{}, fmt.Errorf("invalid child label %q", zr.ChildLabel)
	}
	var seqB [8]byte
	var iatB [8]byte
	binary.BigEndian.PutUint64(seqB[:], zr.Seq)
	binary.BigEndian.PutUint64(iatB[:], uint64(zr.IssuedAt))
	body, err := encodeTLVs([]tlvField{
		{Tag: TagZRParentPubKey, Val: zr.ParentPubKey},
		{Tag: TagZRChildLabel, Val: []byte(label)},
		{Tag: TagZRSeq, Val: seqB[:]},
		{Tag: TagZRIssuedAt, Val: iatB[:]},
	})
	if err != nil {
		return Envelope{}, err
	}
	return SignEnvelope(EnvZoneRevocation, body, parentPriv)
}

func VerifyAndDecodeZoneRevocation(raw []byte) (ZoneRevocation, error) {
	env, err := DecodeEnvelope(raw)
	if err != nil {
		return ZoneRevocation{}, err
	}
	if env.Kind != EnvZoneRevocation {
		return ZoneRevocation{}, fmt.Errorf("expected zone revocation envelope, got 0x%02x", env.Kind)
	}
	fields, err := decodeTLVs(env.Body)
	if err != nil {
		return ZoneRevocation{}, err
	}
	var zr ZoneRevocation
	seen := make(map[byte]bool, len(fields))
	for _, f := range fields {
		if seen[f.Tag] {
			return ZoneRevocation{}, fmt.Errorf("duplicate zone revocation TLV tag 0x%02x", f.Tag)
		}
		seen[f.Tag] = true
		switch f.Tag {
		case TagZRParentPubKey:
			if len(f.Val) != PubKeySize {
				return ZoneRevocation{}, errors.New("invalid zone revocation parent pubkey length")
			}
			zr.ParentPubKey = ed25519.PublicKey(f.Val)
		case TagZRChildLabel:
			zr.ChildLabel = strings.ToLower(string(f.Val))
		case TagZRSeq:
			if len(f.Val) != 8 {
				return ZoneRevocation{}, errors.New("invalid zone revocation seq length")
			}
			zr.Seq = binary.BigEndian.Uint64(f.Val)
		case TagZRIssuedAt:
			if len(f.Val) != 8 {
				return ZoneRevocation{}, errors.New("invalid zone revocation issued_at length")
			}
			zr.IssuedAt = int64(binary.BigEndian.Uint64(f.Val))
		}
	}
	if len(zr.ParentPubKey) != PubKeySize || !isValidLabel(zr.ChildLabel) {
		return ZoneRevocation{}, errors.New("incomplete zone revocation")
	}
	if !env.Verify(zr.ParentPubKey) {
		return ZoneRevocation{}, errors.New("invalid zone revocation signature")
	}
	if zr.IssuedAt > time.Now().Unix()+MaxClockSkewSec {
		return ZoneRevocation{}, errors.New("zone revocation issued_at too far in the future")
	}
	return zr, nil
}
