package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sync/atomic"
	"time"
)

type nodeCounters struct {
	packetsIn         atomic.Uint64
	packetsOut        atomic.Uint64
	rateLimited       atomic.Uint64
	challengesSent    atomic.Uint64
	invalidFrames     atomic.Uint64
	invalidRecords    atomic.Uint64
	netDropped        atomic.Uint64
	recordsStored     atomic.Uint64
	revocationsStored atomic.Uint64
	pongsAccepted     atomic.Uint64
	pongsRejected     atomic.Uint64
	startedAt         time.Time
}

// NodeStats is a point-in-time snapshot of a running IPVP node.
type NodeStats struct {
	UptimeSeconds     int64  `json:"uptime_seconds"`
	Peers             int    `json:"peers"`
	CacheActive       int    `json:"cache_active"`
	PacketsIn         uint64 `json:"packets_in"`
	PacketsOut        uint64 `json:"packets_out"`
	RateLimited       uint64 `json:"rate_limited"`
	ChallengesSent    uint64 `json:"challenges_sent"`
	InvalidFrames     uint64 `json:"invalid_frames"`
	InvalidRecords    uint64 `json:"invalid_records"`
	NetDropped        uint64 `json:"net_dropped"`
	RecordsStored     uint64 `json:"records_stored"`
	RevocationsStored uint64 `json:"revocations_stored"`
	PongsAccepted     uint64 `json:"pongs_accepted"`
	PongsRejected     uint64 `json:"pongs_rejected"`
}

func (n *Node) Stats() NodeStats {
	now := time.Now()
	return NodeStats{
		UptimeSeconds:     int64(now.Sub(n.stats.startedAt).Seconds()),
		Peers:             len(n.Peers()),
		CacheActive:       len(n.Cache.AllActive(now)),
		PacketsIn:         n.stats.packetsIn.Load(),
		PacketsOut:        n.stats.packetsOut.Load(),
		RateLimited:       n.stats.rateLimited.Load(),
		ChallengesSent:    n.stats.challengesSent.Load(),
		InvalidFrames:     n.stats.invalidFrames.Load(),
		InvalidRecords:    n.stats.invalidRecords.Load(),
		NetDropped:        n.stats.netDropped.Load(),
		RecordsStored:     n.stats.recordsStored.Load(),
		RevocationsStored: n.stats.revocationsStored.Load(),
		PongsAccepted:     n.stats.pongsAccepted.Load(),
		PongsRejected:     n.stats.pongsRejected.Load(),
	}
}

// ServeMetrics exposes read-only /status (JSON) and /metrics (Prometheus text) endpoints.
func (n *Node) ServeMetrics(listenAddr string, stop <-chan struct{}) error {
	mux := http.NewServeMux()
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(n.Stats())
	})
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		s := n.Stats()
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		fmt.Fprintf(w, "ipvp_uptime_seconds %d\n", s.UptimeSeconds)
		fmt.Fprintf(w, "ipvp_peers %d\n", s.Peers)
		fmt.Fprintf(w, "ipvp_cache_active %d\n", s.CacheActive)
		fmt.Fprintf(w, "ipvp_packets_in_total %d\n", s.PacketsIn)
		fmt.Fprintf(w, "ipvp_packets_out_total %d\n", s.PacketsOut)
		fmt.Fprintf(w, "ipvp_rate_limited_total %d\n", s.RateLimited)
		fmt.Fprintf(w, "ipvp_challenges_sent_total %d\n", s.ChallengesSent)
		fmt.Fprintf(w, "ipvp_invalid_frames_total %d\n", s.InvalidFrames)
		fmt.Fprintf(w, "ipvp_invalid_records_total %d\n", s.InvalidRecords)
		fmt.Fprintf(w, "ipvp_net_dropped_total %d\n", s.NetDropped)
		fmt.Fprintf(w, "ipvp_records_stored_total %d\n", s.RecordsStored)
		fmt.Fprintf(w, "ipvp_revocations_stored_total %d\n", s.RevocationsStored)
		fmt.Fprintf(w, "ipvp_pongs_accepted_total %d\n", s.PongsAccepted)
		fmt.Fprintf(w, "ipvp_pongs_rejected_total %d\n", s.PongsRejected)
	})
	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 3 * time.Second,
		WriteTimeout:      5 * time.Second,
	}
	go func() {
		<-stop
		_ = srv.Close()
	}()
	log.Printf("[ipvp-metrics] serving /status and /metrics on http://%s", listenAddr)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}
