package main

import (
	"crypto/ed25519"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// cmdExpose publishes a service that already runs on this machine: a pinned TLS 1.3
// endpoint with the zone key in front of a loopback ip:port, and its signed record.
func cmdExpose(args []string) {
	cfg, cfgErr := LoadClientConfig(DefaultConfigPath())
	if cfgErr != nil {
		log.Fatalf("read %s: %v", DefaultConfigPath(), cfgErr)
	}
	fs := flag.NewFlagSet("expose", flag.ExitOnError)
	service := fs.String("service", "", "service label, e.g. web (required)")
	to := fs.String("to", "", "local service, a loopback ip:port such as 127.0.0.1:3000 (required)")
	keyPath := fs.String("key", filepath.Join(defaultIPVPDir(), "root.key"), "Ed25519 zone key")
	listen := fs.String("listen", ":0", "TLS 1.3 listen addr of the pinned endpoint")
	endpoints := fs.String("endpoints", "", "comma-separated ip:port to publish (default: this host's addresses)")
	netKeyPath := fs.String("net-key", cfg.NetKey, "net_key file: only its holders can connect")
	public := fs.Bool("public", false, "with --net-key \"\": let anyone who resolves the name connect")
	ctrl := fs.String("ctrl", "127.0.0.1:0", "UDP control-plane addr (:0 with --mcast)")
	peers := fs.String("peers", cfg.Peers, "comma-separated resolver peer addrs")
	mcast := fs.Bool("mcast", true, "announce via LAN multicast")
	mcastAddr := fs.String("mcast-addr", DefaultMulticastAddr, "IPv4 multicast group:port")
	ttl := fs.Uint("ttl", 120, "record TTL seconds")
	tailnet := fs.Bool("tailnet", false, "also publish this host's Tailscale addresses (not with --endpoints)")
	_ = fs.Parse(args)

	if *service == "" || *to == "" {
		log.Fatal("usage: ipvp expose --service <label> --to 127.0.0.1:<port> [--net-key <f> | --public]")
	}
	upstream, err := parseExposeUpstream(*to)
	if err != nil {
		log.Fatal(err)
	}
	ttl32, err := exposeTTL(*ttl)
	if err != nil {
		log.Fatal(err)
	}
	nc := mustLoadNetCipher(*netKeyPath)
	if err := checkExposeAccess(nc, *public, upstream.String()); err != nil {
		log.Fatal(err)
	}
	priv := mustLoadKey(*keyPath)
	pub := priv.Public().(ed25519.PublicKey)
	fullName := fmt.Sprintf("%s.%s", strings.ToLower(*service), ZoneID(pub))

	tlsCfg, err := exposeTLSConfig(priv, fullName)
	if err != nil {
		log.Fatal(err)
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	defer ln.Close()
	override := splitCSV(*endpoints)
	if *tailnet && len(override) > 0 {
		log.Fatal("--tailnet adds to the addresses expose finds; with --endpoints, list them there")
	}
	eps, err := exposeEndpoints(ln.Addr(), override, *tailnet)
	if err != nil {
		log.Fatal(err)
	}
	// Endpoints found on this host follow it to another network; listed ones stay.
	var current func() []Endpoint
	if len(override) == 0 {
		current = func() []Endpoint {
			e, err := exposeEndpoints(ln.Addr(), nil, *tailnet)
			if err != nil {
				return nil
			}
			return e
		}
	}

	ctrlSet := false
	fs.Visit(func(f *flag.Flag) { ctrlSet = ctrlSet || f.Name == "ctrl" })
	node, err := NewNode(demoCtrlAddr(*ctrl, ctrlSet, *mcast), splitCSV(*peers))
	if err != nil {
		log.Fatal(err)
	}
	defer node.Close()
	if nc != nil {
		node.SetNetCipher(nc)
	}
	stop := make(chan struct{})
	go node.Serve(stop)
	if *mcast {
		if err := node.EnableMulticast(*mcastAddr); err != nil {
			log.Fatal(err)
		}
		go node.ServeMulticast(stop)
	}

	rec := ServiceRecord{
		ZonePubKey: pub, RootPubKey: pub, FullName: fullName, Proto: ProtoTLSTCP,
		Seq: uint64(time.Now().Unix()), TTL: ttl32, IssuedAt: time.Now().Unix(),
		TargetPubKey: pub, Endpoints: eps,
	}
	// Listed endpoints are published as listed or not at all; found ones are cut to fit.
	if len(override) > 0 {
		env, err := signForWire(node, rec, priv)
		if err != nil {
			log.Fatal(err)
		}
		node.Store(env.Raw)
	} else if _, eps, err = storeFitted(node, rec, priv, new(string)); err != nil {
		log.Fatal(err)
	}
	go keepRecordFresh(node, rec, priv, *ttl, current, stop)

	printExposeBanner(fullName, upstream.String(), eps, nc)
	if c, err := net.DialTimeout("tcp", upstream.String(), time.Second); err != nil {
		fmt.Printf("%s nothing answers on %s yet: connections will fail until it does\n", cYellow("!"), upstream)
	} else {
		_ = c.Close()
	}

	var st exposeStats
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		close(stop)
		_ = ln.Close()
	}()
	_ = ServeExposed(ln, tlsCfg, upstream, nc, &st)
	fmt.Printf("expose stopped: served=%d refused=%d upstream_failed=%d busy=%d\n",
		st.served.Load(), st.refused.Load(), st.upstreamFailed.Load(), st.busy.Load())
}

func printExposeBanner(fullName, upstream string, eps []Endpoint, nc *NetCipher) {
	access := "open: anyone who resolves the name can connect"
	if nc != nil {
		access = "private: only holders of net " + nc.NetID() + " can connect"
	}
	addrs := make([]string, 0, len(eps))
	for _, ep := range eps {
		addrs = append(addrs, ep.AddrPort())
	}
	fmt.Printf("%s exposing ipvp://%s -> %s\n", cGreen("✓"), fullName, upstream)
	fmt.Printf("  endpoints: %s\n", strings.Join(addrs, ", "))
	fmt.Printf("  access:    %s\n", access)
	fmt.Printf("  open it:   curl -x http://127.0.0.1:7380 http://%s.ipvp/   (with ipvp up running)\n", fullName)
}
