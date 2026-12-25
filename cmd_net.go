package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func cmdNode(args []string) {
	fs := flag.NewFlagSet("node", flag.ExitOnError)
	ctrl := fs.String("ctrl", fmt.Sprintf(":%d", DefaultCtrlPort), "UDP control-plane listen addr")
	peers := fs.String("peers", "", "comma-separated bootstrap peer addrs")
	mcast := fs.Bool("mcast", false, "enable LAN IPv4 multicast zero-config discovery")
	mcastAddr := fs.String("mcast-addr", DefaultMulticastAddr, "IPv4 multicast group:port")
	mcast6 := fs.Bool("mcast6", false, "enable LAN IPv6 multicast zero-config discovery")
	mcast6Addr := fs.String("mcast6-addr", DefaultMulticastAddr6, "IPv6 multicast group:port")
	statePath := fs.String("state", "", "optional binary state persistence file")
	strictToken := fs.Bool("strict-token", defaultStrictToken,
		"challenge unproven addresses before answering FIND_RECORD and FIND_NODE (anti-amplification)")
	netKeyPath := fs.String("net-key", "", "offline-shared 32B network key file (enables AES-256-GCM silent-drop mode)")
	metricsAddr := fs.String("metrics-addr", "", "optional local HTTP addr for /status (JSON) and /metrics (Prometheus)")
	relay := fs.String("relay", "", "blind relay host:port to join (requires --net-key)")
	_ = fs.Parse(args)

	node, err := NewNode(*ctrl, splitCSV(*peers))
	if err != nil {
		log.Fatal(err)
	}
	node.RequireToken = *strictToken
	if nc := mustLoadNetCipher(*netKeyPath); nc != nil {
		node.SetNetCipher(nc)
		log.Printf("[ipvp-node] fail-closed private net enabled (net_id=%s)", nc.NetID())
	}
	defer node.Close()
	if *relay != "" {
		if err := node.EnableRelay(*relay); err != nil {
			log.Fatalf("[ipvp-node] relay: %v", err)
		}
	}

	if *statePath != "" {
		recs, ps, err := node.LoadState(*statePath)
		if err != nil {
			// Fail closed so a corrupt state file is never silently overwritten on periodic flush.
			log.Fatalf("[ipvp-node] state load failed for %s: %v", *statePath, err)
		}
		log.Printf("[ipvp-node] loaded state %s (records=%d peers=%d)", *statePath, recs, ps)
	}

	stop := make(chan struct{})
	if *statePath != "" {
		go func() {
			t := time.NewTicker(30 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-stop:
					return
				case <-t.C:
					if err := node.SaveState(*statePath); err != nil {
						log.Printf("[ipvp-node] periodic state save failed: %v", err)
					}
				}
			}
		}()
	}
	if *mcast {
		if err := node.EnableMulticast(*mcastAddr); err != nil {
			log.Fatal(err)
		}
		go node.ServeMulticast(stop)
		log.Printf("[ipvp-node] ipv4 multicast enabled on %s", *mcastAddr)
	}
	if *mcast6 {
		if err := node.EnableMulticast6(*mcast6Addr); err != nil {
			log.Fatal(err)
		}
		go node.ServeMulticast6(stop)
		log.Printf("[ipvp-node] ipv6 multicast enabled on %s", *mcast6Addr)
	}
	if *metricsAddr != "" {
		go func() {
			if err := node.ServeMetrics(*metricsAddr, stop); err != nil {
				log.Printf("[ipvp-metrics] error: %v", err)
			}
		}()
	}
	go node.ServeRelay(stop)
	log.Printf("[ipvp-node] listening on udp %s (peers=%v relay=%q)", node.Addr(), splitCSV(*peers), *relay)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		close(stop)
	}()
	node.Serve(stop)
	if *statePath != "" {
		if err := node.SaveState(*statePath); err != nil {
			log.Printf("[ipvp-node] state save failed: %v", err)
		} else {
			log.Printf("[ipvp-node] saved state to %s", *statePath)
		}
	}
}

func cmdServeDemo(args []string) {
	fs := flag.NewFlagSet("serve-demo", flag.ExitOnError)
	keyPath := fs.String("key", "", "Ed25519 private key file")
	service := fs.String("service", "api", "service label")
	listen := fs.String("listen", "", "TLS 1.3 or QUIC listen addr (defaults to preferred port for --service)")
	protoStr := fs.String("proto", "", "transport protocol (tls-tcp|quic; defaults to preferred proto for --service)")
	ctrl := fs.String("ctrl", "127.0.0.1:0", "UDP control-plane addr (:0 with --mcast)")
	peers := fs.String("peers", "", "comma-separated resolver peer addrs")
	mcast := fs.Bool("mcast", false, "enable LAN multicast zero-config discovery")
	mcastAddr := fs.String("mcast-addr", DefaultMulticastAddr, "IPv4 multicast group:port")
	netKeyPath := fs.String("net-key", "", "offline-shared 32B network key file")
	endpoints := fs.String("endpoints", "", "comma-separated ip:port endpoints (defaults to --listen)")
	delPath := fs.String("delegation", "", "comma-separated parent->child delegation files for child zones")
	rootPubHex := fs.String("root-pub", "", "optional root pubkey hex (required with --delegation)")
	childLabel := fs.String("child-label", "", "comma-separated child labels root->leaf (required with --delegation)")
	ttl := fs.Uint("ttl", 120, "record TTL seconds")
	_ = fs.Parse(args)

	priv := mustLoadKey(*keyPath)
	pub := priv.Public().(ed25519.PublicKey)
	fullName, rootPub, delChain, err := buildNameAndChain(*service, pub, *delPath, *childLabel, *rootPubHex)
	if err != nil {
		log.Fatal(err)
	}

	pref, hasPref := PreferredService(*service)
	if *listen == "" {
		if hasPref && pref.Plane == "service" {
			*listen = fmt.Sprintf("127.0.0.1:%d", pref.Port)
		} else {
			*listen = "127.0.0.1:8443"
		}
	}
	if *protoStr == "" {
		if hasPref && (pref.Proto == ProtoTLSTCP || pref.Proto == ProtoQUIC) {
			*protoStr = ProtoName(pref.Proto)
		} else {
			*protoStr = "tls-tcp"
		}
	}

	epStrs := splitCSV(*endpoints)
	if len(epStrs) == 0 {
		epStrs = []string{*listen}
	}
	eps := make([]Endpoint, 0, len(epStrs))
	for _, s := range epStrs {
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			log.Fatalf("invalid endpoint %q: %v", s, err)
		}
		eps = append(eps, Endpoint{Addr: ap.Addr(), Port: ap.Port(), Priority: 10, Weight: 100})
	}

	proto, err := ParseProto(*protoStr)
	if err != nil || (proto != ProtoTLSTCP && proto != ProtoQUIC) {
		log.Fatalf("serve-demo supports --proto tls-tcp or quic, got %q", *protoStr)
	}

	ctrlSet := false
	fs.Visit(func(f *flag.Flag) { ctrlSet = ctrlSet || f.Name == "ctrl" })
	var stop = make(chan struct{})
	node, err := NewNode(demoCtrlAddr(*ctrl, ctrlSet, *mcast), splitCSV(*peers))
	if err != nil {
		log.Fatal(err)
	}
	if nc := mustLoadNetCipher(*netKeyPath); nc != nil {
		node.SetNetCipher(nc)
	}
	defer node.Close()
	go node.Serve(stop)
	if *mcast {
		if err := node.EnableMulticast(*mcastAddr); err != nil {
			log.Fatal(err)
		}
		go node.ServeMulticast(stop)
		log.Printf("[ipvp-demo] multicast enabled on %s", *mcastAddr)
	}

	rec := ServiceRecord{
		ZonePubKey:   pub,
		RootPubKey:   rootPub,
		FullName:     fullName,
		Proto:        proto,
		Seq:          uint64(time.Now().Unix()),
		TTL:          uint32(*ttl),
		TargetPubKey: pub,
		Endpoints:    eps,
		Delegations:  delChain,
	}
	env, err := rec.Sign(priv)
	if err != nil {
		log.Fatal(err)
	}
	node.Store(env.Raw)

	go func() {
		t := time.NewTicker(time.Duration(max(5, int(*ttl)/2)) * time.Second)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				rec.Seq++
				rec.IssuedAt = time.Now().Unix()
				if e2, err := rec.Sign(priv); err == nil {
					node.Store(e2.Raw)
				}
			}
		}
	}()

	if proto == ProtoQUIC {
		qln, err := ListenQUICPinned(*listen, priv, fullName)
		if err != nil {
			log.Fatal(err)
		}
		defer qln.Close()
		log.Printf("[ipvp-demo] serving ipvp://%s over QUIC on %s (ctrl=%s, pinned_pub=%s)",
			fullName, qln.Addr(), node.Addr(), hex.EncodeToString(pub)[:16]+"...")
		ctx, cancel := context.WithCancel(context.Background())
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
		go func() {
			<-sig
			close(stop)
			cancel()
			_ = qln.Close()
		}()
		for {
			conn, err := qln.Accept(ctx)
			if err != nil {
				return
			}
			go func() {
				stream, err := conn.AcceptStream(ctx)
				if err != nil {
					return
				}
				_, _ = io.ReadAll(io.LimitReader(stream, 4096))
				_, _ = fmt.Fprintf(stream, "hello from verified ipvp://%s (proto=quic, alpn=%s, remote=%s)\n",
					fullName, IPVPQUICALPN, conn.RemoteAddr())
				_ = stream.Close()
			}()
		}
	}

	cert, err := BuildSelfSignedTLSCert(priv, fullName)
	if err != nil {
		log.Fatal(err)
	}
	ln, err := tls.Listen("tcp", *listen, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer ln.Close()
	log.Printf("[ipvp-demo] serving ipvp://%s on %s (ctrl=%s, pinned_pub=%s)",
		fullName, ln.Addr(), node.Addr(), hex.EncodeToString(pub)[:16]+"...")

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "hello from verified ipvp://%s (remote=%s, tls=1.3)\n", fullName, r.RemoteAddr)
	})
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		close(stop)
		_ = srv.Close()
	}()
	_ = srv.Serve(ln)
}

func cmdResolve(args []string) {
	fs := flag.NewFlagSet("resolve", flag.ExitOnError)
	name := fs.String("name", "", "IPVP service name or local petname")
	peers := fs.String("peers", "", "comma-separated resolver peer addrs")
	mcast := fs.Bool("mcast", false, "resolve via LAN multicast (works with zero --peers)")
	mcastAddr := fs.String("mcast-addr", DefaultMulticastAddr, "IPv4 multicast group:port")
	hosts := fs.String("hosts", DefaultHostsPath(), "petname hosts file path")
	netKeyPath := fs.String("net-key", "", "offline-shared 32B network key file")
	timeout := fs.Duration("timeout", 2*time.Second, "lookup timeout")
	_ = fs.Parse(args)

	pm, err := LoadPetnames(*hosts)
	if err != nil {
		log.Fatal(err)
	}
	resolvedName := pm.Expand(*name)
	mc := ""
	if *mcast {
		mc = *mcastAddr
	}
	rec, raw, err := ResolveNameWithCipher(resolvedName, splitCSV(*peers), *timeout, mc, mustLoadNetCipher(*netKeyPath))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("name:          %s (wire=%d bytes)\n", rec.FullName, len(raw))
	fmt.Printf("proto:         %s\n", ProtoName(rec.Proto))
	fmt.Printf("seq:           %d (ttl=%ds)\n", rec.Seq, rec.TTL)
	fmt.Printf("root_zone_id:  %s\n", ZoneID(rec.RootPubKey))
	fmt.Printf("zone_id:       %s\n", ZoneID(rec.ZonePubKey))
	fmt.Printf("target_pubkey: %s\n", hex.EncodeToString(rec.TargetPubKey))
	for _, ep := range SortEndpoints(rec.Endpoints) {
		fmt.Printf("endpoint:      v%d %s (prio=%d weight=%d)\n", ep.Family(), ep.AddrPort(), ep.Priority, ep.Weight)
	}
}

func cmdDial(args []string) {
	fs := flag.NewFlagSet("dial", flag.ExitOnError)
	name := fs.String("name", "", "IPVP service name or local petname")
	peers := fs.String("peers", "", "comma-separated resolver peer addrs")
	mcast := fs.Bool("mcast", false, "resolve via LAN multicast (works with zero --peers)")
	mcastAddr := fs.String("mcast-addr", DefaultMulticastAddr, "IPv4 multicast group:port")
	hosts := fs.String("hosts", DefaultHostsPath(), "petname hosts file path")
	netKeyPath := fs.String("net-key", "", "offline-shared 32B network key file")
	path := fs.String("path", "/", "HTTP request path over pinned TLS 1.3")
	timeout := fs.Duration("timeout", 3*time.Second, "resolve + dial timeout")
	_ = fs.Parse(args)

	pm, err := LoadPetnames(*hosts)
	if err != nil {
		log.Fatal(err)
	}
	resolvedName := pm.Expand(*name)
	mc := ""
	if *mcast {
		mc = *mcastAddr
	}
	rec, _, err := ResolveNameWithCipher(resolvedName, splitCSV(*peers), *timeout, mc, mustLoadNetCipher(*netKeyPath))
	if err != nil {
		log.Fatal(err)
	}
	if rec.Proto == ProtoQUIC {
		ctx, cancel := context.WithTimeout(context.Background(), *timeout)
		defer cancel()
		qconn, ep, err := HappyEyeballsDialQUICPinned(ctx, rec.Endpoints, rec.TargetPubKey, 200*time.Millisecond, rec.NextTargetPubKey)
		if err != nil {
			log.Fatal(err)
		}
		defer qconn.CloseWithError(0, "done")
		stream, err := qconn.OpenStreamSync(ctx)
		if err != nil {
			log.Fatal(err)
		}
		_, _ = fmt.Fprintf(stream, "GET %s\n", *path)
		_ = stream.Close()
		body, err := io.ReadAll(stream)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("[connected & pinned] ipvp://%s via v%d %s (QUIC / TLS 1.3 Ed25519 verified)\n",
			rec.FullName, ep.Family(), ep.AddrPort())
		fmt.Print(string(body))
		return
	}
	conn, ep, err := HappyEyeballsDialPinned(rec.Endpoints, rec.TargetPubKey, *timeout, 200*time.Millisecond, rec.NextTargetPubKey)
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()

	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", *path, rec.FullName)
	if _, err := io.WriteString(conn, req); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("[connected & pinned] ipvp://%s via v%d %s (TLS 1.3 Ed25519 verified)\n",
		rec.FullName, ep.Family(), ep.AddrPort())
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		log.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	fmt.Print(string(body))
}

func cmdDNSBridge(args []string) {
	fs := flag.NewFlagSet("dns-bridge", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:5354", "local UDP DNS listen addr")
	peers := fs.String("peers", "", "comma-separated resolver peer addrs")
	mcast := fs.Bool("mcast", false, "enable LAN multicast resolution")
	mcastAddr := fs.String("mcast-addr", DefaultMulticastAddr, "IPv4 multicast group:port")
	hosts := fs.String("hosts", DefaultHostsPath(), "petname hosts file path")
	netKeyPath := fs.String("net-key", "", "offline-shared 32B network key file")
	timeout := fs.Duration("timeout", 2*time.Second, "lookup timeout")
	_ = fs.Parse(args)

	mc := ""
	if *mcast {
		mc = *mcastAddr
	}
	stop := make(chan struct{})
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		close(stop)
	}()
	if err := ServeDNSBridge(*listen, splitCSV(*peers), mc, *hosts, *timeout, stop, mustLoadNetCipher(*netKeyPath)); err != nil {
		log.Fatal(err)
	}
}

func cmdProxy(args []string) {
	fs := flag.NewFlagSet("proxy", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:7380", "local HTTP proxy listen addr for *.ipvp")
	peers := fs.String("peers", "", "comma-separated resolver peer addrs")
	mcast := fs.Bool("mcast", false, "enable LAN multicast resolution")
	mcastAddr := fs.String("mcast-addr", DefaultMulticastAddr, "IPv4 multicast group:port")
	hosts := fs.String("hosts", DefaultHostsPath(), "petname hosts file path")
	netKeyPath := fs.String("net-key", "", "offline-shared 32B network key file")
	timeout := fs.Duration("timeout", 3*time.Second, "resolve + pinned dial timeout")
	_ = fs.Parse(args)

	mc := ""
	if *mcast {
		mc = *mcastAddr
	}
	stop := make(chan struct{})
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		close(stop)
	}()
	if err := ServePinnedProxy(*listen, splitCSV(*peers), mc, *hosts, *timeout, stop, mustLoadNetCipher(*netKeyPath)); err != nil {
		log.Fatal(err)
	}
}

func cmdInstallResolver(args []string) {
	fs := flag.NewFlagSet("install-resolver", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:5354", "local ipvp dns-bridge listen addr")
	apply := fs.Bool("apply", false, "write the OS resolver file (requires privileges for /etc)")
	revert := fs.Bool("revert", false, "remove the managed OS resolver file")
	targetOS := fs.String("os", currentResolverOS(), "target OS (darwin|linux)")
	_ = fs.Parse(args)

	if *apply && *revert {
		log.Fatal("cannot combine --apply and --revert")
	}
	cfg, err := BuildResolverConfig(*targetOS, *listen)
	if err != nil {
		log.Fatal(err)
	}
	if *apply {
		if err := ApplyResolverConfig(cfg, ""); err != nil {
			log.Fatalf("apply failed (try sudo): %v", err)
		}
		fmt.Printf("installed %s for %s\n", cfg.Path, cfg.OS)
		if cfg.OS == "linux" {
			fmt.Println("run: sudo systemctl restart systemd-resolved")
		}
		return
	}
	if *revert {
		if err := RevertResolverConfig(cfg, ""); err != nil {
			log.Fatalf("revert failed (try sudo): %v", err)
		}
		fmt.Printf("removed %s (if present)\n", cfg.Path)
		return
	}
	fmt.Printf("[dry-run] OS=%s target=%s\n---\n%s---\n", cfg.OS, cfg.Path, cfg.Content)
	fmt.Println("Pass --apply to write this file, or --revert to remove it.")
}
