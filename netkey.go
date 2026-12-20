package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

const (
	NetKeySize    = 32
	NetNonceSize  = 12
	NetMaxSkewSec = 60
	NetOverhead   = NetNonceSize + 8 + 16 // nonce + unix_ts + GCM tag
)

var netAAD = []byte("IPVP-NET-V1")

// NetCipher provides fail-closed, WireGuard-style authenticated encryption (AES-256-GCM)
// and blinded rendezvous hashing for private IPVP networks sharing public infrastructure.
type NetCipher struct {
	key  [NetKeySize]byte
	aead cipher.AEAD
}

func NewNetCipher(key []byte) (*NetCipher, error) {
	if len(key) != NetKeySize {
		return nil, fmt.Errorf("net_key must be %d bytes, got %d", NetKeySize, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nc := &NetCipher{aead: aead}
	copy(nc.key[:], key)
	return nc, nil
}

func GenerateNetKey() ([]byte, error) {
	k := make([]byte, NetKeySize)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	return k, nil
}

// ParseNetKey parses either a 64-char hex string or an offline pairing URI (ipvp-net://<base64url>).
func ParseNetKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "ipvp-net://") {
		raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, "ipvp-net://"))
		if err != nil {
			return nil, fmt.Errorf("invalid ipvp-net:// URI: %w", err)
		}
		if len(raw) != NetKeySize {
			return nil, fmt.Errorf("net_key must be %d bytes, got %d", NetKeySize, len(raw))
		}
		return raw, nil
	}
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != NetKeySize {
		return nil, fmt.Errorf("invalid net_key hex (expected %d bytes)", NetKeySize)
	}
	return raw, nil
}

func LoadNetCipher(path string) (*NetCipher, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	k, err := ParseNetKey(string(b))
	if err != nil {
		return nil, err
	}
	return NewNetCipher(k)
}

func (nc *NetCipher) PairingURI() string {
	return "ipvp-net://" + base64.RawURLEncoding.EncodeToString(nc.key[:])
}

func (nc *NetCipher) NetID() string {
	mac := hmac.New(sha256.New, nc.key[:])
	mac.Write([]byte("ipvp-net-id-v1"))
	sum := mac.Sum(nil)
	return strings.ToLower(zoneIDEnc.EncodeToString(sum[:10]))
}

// BlindNameHash computes HMAC-SHA256(net_key, lowercase(name)) so distinct private
// networks sharing a public relay cannot correlate service names.
func (nc *NetCipher) BlindNameHash(name string) [32]byte {
	mac := hmac.New(sha256.New, nc.key[:])
	mac.Write([]byte(strings.ToLower(strings.TrimSpace(name))))
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

// Seal encrypts frameBytes with a fresh 12-byte random nonce and embeds unix timestamp for replay defense.
func (nc *NetCipher) Seal(frameBytes []byte, now time.Time) ([]byte, error) {
	nonce := make([]byte, NetNonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	plain := make([]byte, 8+len(frameBytes))
	binary.BigEndian.PutUint64(plain[0:8], uint64(now.Unix()))
	copy(plain[8:], frameBytes)
	out := make([]byte, 0, NetNonceSize+len(plain)+nc.aead.Overhead())
	out = append(out, nonce...)
	out = nc.aead.Seal(out, nonce, plain, netAAD)
	return out, nil
}

// Open decrypts and authenticates a sealed datagram and rejects timestamps outside ±NetMaxSkewSec.
func (nc *NetCipher) Open(datagram []byte, now time.Time) ([]byte, error) {
	if len(datagram) < NetOverhead {
		return nil, errors.New("sealed datagram too short")
	}
	nonce := datagram[:NetNonceSize]
	ct := datagram[NetNonceSize:]
	plain, err := nc.aead.Open(nil, nonce, ct, netAAD)
	if err != nil {
		return nil, errors.New("net_key auth failed")
	}
	if len(plain) < 8 {
		return nil, errors.New("sealed payload truncated")
	}
	ts := int64(binary.BigEndian.Uint64(plain[0:8]))
	diff := now.Unix() - ts
	if diff < -NetMaxSkewSec || diff > NetMaxSkewSec {
		return nil, errors.New("sealed datagram outside timestamp window")
	}
	return plain[8:], nil
}
