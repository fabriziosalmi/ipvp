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
	bytesOut          atomic.Uint64
	rateLimited       atomic.Uint64
	challengesSent    atomic.Uint64
	invalidFrames     atomic.Uint64
	invalidRecords    atomic.Uint64
	netDropped        atomic.Uint64
	replaysDropped    atomic.Uint64
	replayCacheFull   atomic.Uint64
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
	BytesOut          uint64 `json:"bytes_out"`
	RateLimited       uint64 `json:"rate_limited"`
	ChallengesSent    uint64 `json:"challenges_sent"`
	InvalidFrames     uint64 `json:"invalid_frames"`
	InvalidRecords    uint64 `json:"invalid_records"`
	NetDropped        uint64 `json:"net_dropped"`
	ReplaysDropped    uint64 `json:"replays_dropped"`
	ReplayCacheFull   uint64 `json:"replay_cache_full"`
	RecordsStored     uint64 `json:"records_stored"`
	RevocationsStored uint64 `json:"revocations_stored"`
	PongsAccepted     uint64 `json:"pongs_accepted"`
	PongsRejected     uint64 `json:"pongs_rejected"`
	ZoneRevocations   int    `json:"zone_revocations"`
	RelayJoined       uint64 `json:"relay_joined"`
}

func (n *Node) Stats() NodeStats {
	now := time.Now()
	var relayJoined uint64
	if n.RelayJoined() {
		relayJoined = 1
	}
	return NodeStats{
		UptimeSeconds:     int64(now.Sub(n.stats.startedAt).Seconds()),
		Peers:             n.LivePeers(now),
		CacheActive:       len(n.Cache.AllActive(now)),
		PacketsIn:         n.stats.packetsIn.Load(),
		PacketsOut:        n.stats.packetsOut.Load(),
		BytesOut:          n.stats.bytesOut.Load(),
		RateLimited:       n.stats.rateLimited.Load(),
		ChallengesSent:    n.stats.challengesSent.Load(),
		InvalidFrames:     n.stats.invalidFrames.Load(),
		InvalidRecords:    n.stats.invalidRecords.Load(),
		NetDropped:        n.stats.netDropped.Load(),
		ReplaysDropped:    n.stats.replaysDropped.Load(),
		ReplayCacheFull:   n.stats.replayCacheFull.Load(),
		RecordsStored:     n.stats.recordsStored.Load(),
		RevocationsStored: n.stats.revocationsStored.Load(),
		PongsAccepted:     n.stats.pongsAccepted.Load(),
		PongsRejected:     n.stats.pongsRejected.Load(),
		ZoneRevocations:   len(n.Cache.AllZoneRevocations()),
		RelayJoined:       relayJoined,
	}
}

// ServeMetrics exposes read-only /status (JSON), /metrics (Prometheus text) and /services
// (JSON, to this machine only; see servicesHandler) endpoints.
func (n *Node) ServeMetrics(listenAddr string, stop <-chan struct{}) error {
	mux := http.NewServeMux()
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(n.Stats())
	})
	mux.HandleFunc("/services", n.servicesHandler)
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		s := n.Stats()
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		for _, m := range []struct {
			name, kind, help string
			val              uint64
		}{
			{"ipvp_uptime_seconds", "gauge", "Seconds since the node started.", uint64(max(s.UptimeSeconds, 0))},
			{"ipvp_peers", "gauge", "Peers that answered a PING in the last 2 minutes.", uint64(s.Peers)},
			{"ipvp_cache_active", "gauge", "Active (non-expired, non-revoked) cached records.", uint64(s.CacheActive)},
			{"ipvp_relay_joined", "gauge", "1 when the blind relay confirmed our registration.", s.RelayJoined},
			{"ipvp_packets_in_total", "counter", "Valid control frames received.", s.PacketsIn},
			{"ipvp_packets_out_total", "counter", "Control frames sent.", s.PacketsOut},
			{"ipvp_bytes_out_total", "counter", "UDP bytes the control socket sent, relay headers included.", s.BytesOut},
			{"ipvp_rate_limited_total", "counter", "Datagrams dropped by the per-IP rate limiter.", s.RateLimited},
			{"ipvp_challenges_sent_total", "counter", "Anti-amplification challenges sent.", s.ChallengesSent},
			{"ipvp_invalid_frames_total", "counter", "Datagrams that failed frame decoding.", s.InvalidFrames},
			{"ipvp_invalid_records_total", "counter", "Envelopes that failed verification or cache policy.", s.InvalidRecords},
			{"ipvp_net_dropped_total", "counter", "Datagrams dropped by net_key authentication or the timestamp window.", s.NetDropped},
			{"ipvp_replays_dropped_total", "counter", "Sealed datagrams this node had already opened (replays).", s.ReplaysDropped},
			{"ipvp_replay_cache_full_total", "counter", "Sealed datagrams refused because the replay cache was full.", s.ReplayCacheFull},
			{"ipvp_records_stored_total", "counter", "Service records stored.", s.RecordsStored},
			{"ipvp_revocations_stored_total", "counter", "Record tombstones and zone revocations stored.", s.RevocationsStored},
			{"ipvp_pongs_accepted_total", "counter", "PONGs matching an outstanding PING nonce.", s.PongsAccepted},
			{"ipvp_pongs_rejected_total", "counter", "PONGs with an unknown or expired nonce.", s.PongsRejected},
		} {
			fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n%s %d\n", m.name, m.help, m.name, m.kind, m.name, m.val)
		}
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
