package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

// errControlLoopEnded is what runUp returns when the control socket failed under
// it, as iOS does to the sockets of an app it suspends.
var errControlLoopEnded = errors.New("ipvp up: the control loop ended on a socket error")

func cmdUp(args []string) {
	stop := make(chan struct{})
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		close(stop)
	}()
	if err := runUp(args, stop, nil); err != nil {
		log.Fatal(err)
	}
}

// runUp is ipvp up: the node with its bridges, until stop is closed or the control
// loop ends. Either way it closes every listener and saves the state before it
// returns, so the same ports can be bound again in this process. ready, if not
// nil, is called with the node once everything is started.
func runUp(args []string, stop <-chan struct{}, ready func(*Node)) error {
	cfg, cfgErr := LoadClientConfig(DefaultConfigPath())
	if cfgErr != nil {
		log.Printf("[ipvp-up] config load warning: %v (using defaults)", cfgErr)
	}
	fs := flag.NewFlagSet("up", flag.ExitOnError)
	ctrl := fs.String("ctrl", cfg.Ctrl, "UDP control-plane listen addr")
	dns := fs.String("dns", cfg.DNS, "local DNS bridge addr for *.ipvp (empty to disable)")
	proxy := fs.String("proxy", cfg.Proxy, "local HTTP/CONNECT proxy addr (empty to disable)")
	metrics := fs.String("metrics", cfg.Metrics, "local /status + /metrics addr (empty to disable)")
	peers := fs.String("peers", cfg.Peers, "comma-separated bootstrap peer addrs")
	mcast := fs.Bool("mcast", cfg.Mcast, "enable LAN IPv4 multicast zero-config discovery")
	mcastAddr := fs.String("mcast-addr", DefaultMulticastAddr, "IPv4 multicast group:port")
	mcast6 := fs.Bool("mcast6", cfg.Mcast6, "enable LAN IPv6 multicast discovery")
	mcast6Addr := fs.String("mcast6-addr", DefaultMulticastAddr6, "IPv6 multicast group:port")
	statePath := fs.String("state", cfg.State, "binary state persistence file")
	hosts := fs.String("hosts", cfg.Hosts, "petname hosts file path")
	netKeyPath := fs.String("net-key", cfg.NetKey, "offline-shared 32B network key file")
	strictToken := fs.Bool("strict-token", cfg.StrictToken, "challenge unproven addresses before answering FIND_RECORD and FIND_NODE")
	relay := fs.String("relay", cfg.Relay, "blind relay host:port to join (requires --net-key)")
	timeout := fs.Duration("timeout", 2*time.Second, "lookup/dial timeout")
	_ = fs.Parse(args)

	nc, err := LoadNetCipher(*netKeyPath)
	if err != nil {
		return fmt.Errorf("load net-key %s: %w", *netKeyPath, err)
	}
	node, err := NewNode(*ctrl, splitCSV(*peers))
	if err != nil {
		return upListenError(*ctrl, *metrics, err)
	}
	defer node.Close()
	node.RequireToken = *strictToken
	if nc != nil {
		node.SetNetCipher(nc)
		log.Printf("[ipvp-up] private net enabled (net_id=%s)", nc.NetID())
	}
	if *relay != "" {
		if err := node.EnableRelay(*relay); err != nil {
			return fmt.Errorf("[ipvp-up] relay: %w", err)
		}
	}
	if *statePath != "" {
		recs, ps, err := node.LoadState(*statePath)
		if err != nil {
			return fmt.Errorf("[ipvp-up] state load failed for %s: %w", *statePath, err)
		}
		log.Printf("[ipvp-up] loaded state %s (records=%d peers=%d)", *statePath, recs, ps)
	}

	// quit ends every part of up, whether the caller stops it or the control loop ends.
	quit := make(chan struct{})
	var once sync.Once
	end := func() { once.Do(func() { close(quit) }) }
	go func() {
		select {
		case <-stop:
			end()
		case <-quit:
		}
	}()
	var wg sync.WaitGroup
	serve := func(f func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f()
		}()
	}

	if *statePath != "" {
		serve(func() {
			t := time.NewTicker(30 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-quit:
					return
				case <-t.C:
					if err := node.SaveState(*statePath); err != nil {
						log.Printf("[ipvp-up] periodic state save failed: %v", err)
					}
				}
			}
		})
	}
	mc := ""
	if *mcast {
		if err := node.EnableMulticast(*mcastAddr); err != nil {
			log.Printf("[ipvp-up] ipv4 multicast warning: %v", err)
		} else {
			mc = *mcastAddr
			serve(func() { node.ServeMulticast(quit) })
		}
	}
	if *mcast6 {
		if err := node.EnableMulticast6(*mcast6Addr); err != nil {
			log.Printf("[ipvp-up] ipv6 multicast warning: %v", err)
		} else {
			serve(func() { node.ServeMulticast6(quit) })
		}
	}
	if *metrics != "" {
		serve(func() {
			if err := node.ServeMetrics(*metrics, quit); err != nil {
				log.Printf("[ipvp-up] metrics error: %v", err)
			}
		})
	}
	serve(func() { node.ServeRelay(quit) })
	// The local bridges query this node first; "[::]:7357" is not a valid destination on macOS.
	seedPeers := append([]string{localDialAddr(node.Addr())}, splitCSV(*peers)...)
	if *dns != "" {
		serve(func() {
			if err := ServeDNSBridge(*dns, seedPeers, mc, *hosts, *timeout, quit, nc); err != nil {
				log.Printf("[ipvp-up] dns-bridge error: %v", err)
			}
		})
	}
	if *proxy != "" {
		serve(func() {
			if err := ServePinnedProxy(*proxy, seedPeers, mc, *hosts, *timeout, quit, nc); err != nil {
				log.Printf("[ipvp-up] proxy error: %v", err)
			}
		})
	}

	log.Printf("[ipvp-up] ready (ctrl=udp://%s dns=%s proxy=http://%s metrics=http://%s relay=%s)",
		node.Addr(), *dns, *proxy, *metrics, *relay)
	if ready != nil {
		ready(node)
	}
	node.Serve(quit)
	stopped := false
	select {
	case <-quit:
		stopped = true
	default:
	}
	end()
	wg.Wait()

	if *statePath != "" {
		if err := node.SaveState(*statePath); err != nil {
			log.Printf("[ipvp-up] final state save failed: %v", err)
		} else {
			log.Printf("[ipvp-up] saved state to %s", *statePath)
		}
	}
	if !stopped {
		return errControlLoopEnded
	}
	return nil
}
