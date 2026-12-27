package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"
)

var stateMagic = [4]byte{'I', 'P', 'V', 'S'}

const (
	stateVersion    byte = 0x01
	tagStateEnv     byte = 0x01
	tagStatePeer    byte = 0x02
	tagStateZoneRev byte = 0x03
)

// SaveState writes retained record envelopes, zone revocations and peers atomically to path.
func (n *Node) SaveState(path string) error {
	if path == "" {
		return nil
	}
	envs := n.Cache.AllForPersistence()
	zrevs := n.Cache.AllZoneRevocations()
	peers := n.rt.Persistable(time.Now())
	fields := make([]tlvField, 0, len(envs)+len(zrevs)+len(peers))
	// Zone revocations first, so that on reload records under revoked zones are refused.
	for _, raw := range zrevs {
		fields = append(fields, tlvField{Tag: tagStateZoneRev, Val: raw})
	}
	for _, raw := range envs {
		fields = append(fields, tlvField{Tag: tagStateEnv, Val: raw})
	}
	for _, p := range peers {
		fields = append(fields, tlvField{Tag: tagStatePeer, Val: []byte(p.String())})
	}
	body, err := encodeTLVs(fields)
	if err != nil {
		return err
	}
	buf := make([]byte, 5+len(body))
	copy(buf[0:4], stateMagic[:])
	buf[4] = stateVersion
	copy(buf[5:], body)

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".ipvp-state-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if err := f.Chmod(0600); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if _, err := f.Write(buf); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

// LoadState reads a persisted state file, cryptographically re-verifying every envelope.
// Corrupted or tampered envelopes are skipped; missing file returns (0, 0, nil).
func (n *Node) LoadState(path string) (recordsLoaded int, peersLoaded int, err error) {
	if path == "" {
		return 0, 0, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, 0, nil
		}
		return 0, 0, err
	}
	if len(data) < 5 {
		return 0, 0, errors.New("state file too short")
	}
	if data[0] != stateMagic[0] || data[1] != stateMagic[1] || data[2] != stateMagic[2] || data[3] != stateMagic[3] {
		return 0, 0, errors.New("invalid state file magic")
	}
	if data[4] != stateVersion {
		return 0, 0, fmt.Errorf("unsupported state version: %d", data[4])
	}
	fields, err := decodeTLVs(data[5:])
	if err != nil {
		return 0, 0, err
	}
	now := time.Now()
	for _, f := range fields {
		switch f.Tag {
		case tagStateZoneRev:
			_, _, _ = n.Cache.PutZoneRevocation(f.Val)
		case tagStateEnv:
			if _, updated, err := n.Cache.Put(f.Val, now); err == nil && updated {
				recordsLoaded++
			}
		case tagStatePeer:
			if addr, err := net.ResolveUDPAddr("udp", string(f.Val)); err == nil {
				if n.addPeerTracked(addr) {
					peersLoaded++
				}
			}
		}
	}
	return recordsLoaded, peersLoaded, nil
}
