package main

import (
	"errors"
	"sync"
	"time"
)

var (
	errReplayed        = errors.New("sealed datagram already opened (replay)")
	errReplayCacheFull = errors.New("replay cache full")
)

const (
	// maxReplayNonces bounds the memory of the replay cache. Only datagrams that passed
	// net_key authentication are recorded, so only key holders can fill it.
	maxReplayNonces = 1 << 16
	// replayRotation is how often the cache drops its older generation. A sealed datagram
	// opens while |now - ts| <= NetMaxSkewSec and its ts can be up to NetMaxSkewSec ahead of
	// the arrival time, so a nonce must be kept 2*NetMaxSkewSec after arrival. A nonce stays
	// between one and two rotation periods.
	replayRotation = 2 * NetMaxSkewSec * time.Second
)

// replayCache remembers the nonces of the sealed datagrams a node has opened, so the same
// datagram is refused when it arrives again inside the timestamp window.
type replayCache struct {
	mu        sync.Mutex
	cur, prev map[[NetNonceSize]byte]struct{}
	curStart  time.Time
}

func newReplayCache() *replayCache {
	return &replayCache{
		cur:  make(map[[NetNonceSize]byte]struct{}),
		prev: make(map[[NetNonceSize]byte]struct{}),
	}
}

type replayVerdict int

const (
	replayFresh replayVerdict = iota
	replaySeen
	replayFull
)

// check records nonce and reports whether it is new, already seen, or refused because the
// cache is full. A full cache refuses (fail closed) instead of forgetting a live nonce.
func (c *replayCache) check(nonce []byte, now time.Time) replayVerdict {
	var k [NetNonceSize]byte
	copy(k[:], nonce)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.curStart.IsZero() {
		c.curStart = now
	}
	if age := now.Sub(c.curStart); age >= replayRotation {
		if age >= 2*replayRotation {
			c.prev = make(map[[NetNonceSize]byte]struct{})
		} else {
			c.prev = c.cur
		}
		c.cur = make(map[[NetNonceSize]byte]struct{})
		c.curStart = now
	}
	if _, ok := c.cur[k]; ok {
		return replaySeen
	}
	if _, ok := c.prev[k]; ok {
		return replaySeen
	}
	if len(c.cur)+len(c.prev) >= maxReplayNonces {
		return replayFull
	}
	c.cur[k] = struct{}{}
	return replayFresh
}
