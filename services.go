package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"
)

// serviceView is one active record as GET /services and `ipvp ls` show it.
type serviceView struct {
	Name string `json:"name"`
	// RootZone is the zone_id of the record's root key: one machine's identity, also
	// under delegation, so a client groups services by device with it.
	RootZone string `json:"root_zone"`
	// ZoneID is the zone that signed the record; it differs from RootZone under delegation.
	ZoneID    string   `json:"zone_id"`
	Proto     string   `json:"proto"`
	Endpoints []string `json:"endpoints"`
	ExpiresAt int64    `json:"expires_at"`
}

type servicesReport struct {
	Peers    int           `json:"peers"`
	Services []serviceView `json:"services"`
}

// Services lists the records this node would hand to a new peer: neither revoked,
// nor expired, nor cut by a zone revocation. Sorted by device (root zone), then name.
func (n *Node) Services(now time.Time) servicesReport {
	recs := n.Cache.ActiveRecords(now)
	out := servicesReport{Peers: n.LivePeers(now), Services: make([]serviceView, 0, len(recs))}
	for _, r := range recs {
		eps := make([]string, 0, len(r.Endpoints))
		for _, e := range r.Endpoints {
			eps = append(eps, netip.AddrPortFrom(e.Addr, e.Port).String())
		}
		out.Services = append(out.Services, serviceView{
			Name:      r.FullName,
			RootZone:  ZoneID(r.RootPubKey),
			ZoneID:    ZoneID(r.ZonePubKey),
			Proto:     ProtoName(r.Proto),
			Endpoints: eps,
			ExpiresAt: r.IssuedAt + int64(r.TTL),
		})
	}
	sort.Slice(out.Services, func(i, j int) bool {
		a, b := out.Services[i], out.Services[j]
		if a.RootZone != b.RootZone {
			return a.RootZone < b.RootZone
		}
		return a.Name < b.Name
	})
	return out
}

// servicesHandler serves GET /services to this machine only. The list names every
// service of the network, while reaching one otherwise needs its name, and the
// metrics listener may be bound to a LAN address. The Host check stops a web page
// whose own name resolves to 127.0.0.1 (DNS rebinding) from reading the list.
func (n *Node) servicesHandler(w http.ResponseWriter, r *http.Request) {
	if !isLoopbackRemote(r.RemoteAddr) || !isLoopbackHost(r.Host) {
		http.Error(w, "ipvp: the service list is served to this machine only\n", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "ipvp: GET only\n", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(n.Services(time.Now()))
}

func isLoopbackRemote(remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}

// isLoopbackHost accepts a Host header that names this machine: localhost or a
// loopback address literal, with or without a port.
func isLoopbackHost(hostHeader string) bool {
	host := hostHeader
	if h, _, err := net.SplitHostPort(hostHeader); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}

// cmdLs prints the services the running node knows, grouped by the device (root
// zone) that publishes them, or the JSON of GET /services with --json.
func cmdLs(args []string) {
	cfg, cfgErr := LoadClientConfig(DefaultConfigPath())
	if cfgErr != nil {
		log.Fatalf("read %s: %v", DefaultConfigPath(), cfgErr)
	}
	fs := flag.NewFlagSet("ls", flag.ExitOnError)
	addr := fs.String("addr", cfg.Metrics, "running node metrics addr")
	timeout := fs.Duration("timeout", 2*time.Second, "HTTP request timeout")
	asJSON := fs.Bool("json", false, "print the JSON of GET /services")
	_ = fs.Parse(args)

	url := fmt.Sprintf("http://%s/services", strings.TrimPrefix(*addr, "http://"))
	resp, err := (&http.Client{Timeout: *timeout}).Get(url)
	if err != nil {
		log.Fatalf("✗ cannot reach the ipvp node at %s: %v (is ipvp up running?)", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		log.Fatalf("✗ %s answered %s", url, resp.Status)
	}
	var rep servicesReport
	if err := json.NewDecoder(resp.Body).Decode(&rep); err != nil {
		log.Fatalf("✗ invalid JSON from %s: %v", url, err)
	}
	if *asJSON {
		out, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(out))
		return
	}
	printSection(fmt.Sprintf("%d service(s), %d peer(s) %s", len(rep.Services), rep.Peers, cDim("("+url+")")))
	last := ""
	for _, s := range rep.Services {
		if s.RootZone != last {
			fmt.Printf("  %s %s\n", cBold("device"), s.RootZone)
			last = s.RootZone
		}
		fmt.Printf("    %s %s %s\n", s.Name, cDim(s.Proto), strings.Join(s.Endpoints, " "))
	}
}
