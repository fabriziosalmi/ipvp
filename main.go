package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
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
	"strings"
	"syscall"
	"time"
)

// Version and Commit can be overridden at build time via -ldflags.
var (
	Version = "0.5.0"
	Commit  = "dev"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		return
	}
	switch os.Args[1] {
	case "help", "-h", "--help":
		usage()
	case "version", "-v", "--version":
		fmt.Printf("ipvp %s (%s)\n", Version, Commit)
	case "keygen":
		cmdKeygen(os.Args[2:])
	case "delegate":
		cmdDelegate(os.Args[2:])
	case "inspect":
		cmdInspect(os.Args[2:])
	case "node":
		cmdNode(os.Args[2:])
	case "serve-demo":
		cmdServeDemo(os.Args[2:])
	case "resolve":
		cmdResolve(os.Args[2:])
	case "dial":
		cmdDial(os.Args[2:])
	case "dns-bridge":
		cmdDNSBridge(os.Args[2:])
	case "proxy":
		cmdProxy(os.Args[2:])
	case "revoke":
		cmdRevoke(os.Args[2:])
	case "rotate":
		cmdRotate(os.Args[2:])
	case "install-resolver":
		cmdInstallResolver(os.Args[2:])
	case "netkey":
		cmdNetKey(os.Args[2:])
	case "up":
		cmdUp(os.Args[2:])
	case "pair":
		cmdPair(os.Args[2:])
	case "alias":
		cmdAlias(os.Args[2:])
	case "doctor":
		cmdDoctor(os.Args[2:])
	case "ports":
		cmdPorts()
	case "init":
		cmdInit(os.Args[2:])
	case "status":
		cmdStatus(os.Args[2:])
	case "qr":
		cmdQR(os.Args[2:])
	case "relay":
		cmdRelay(os.Args[2:])
	case "revoke-zone":
		cmdRevokeZone(os.Args[2:])
	case "announce-host":
		cmdAnnounceHost(os.Args[2:])
	case "export-caddy":
		cmdExportCaddy(os.Args[2:])
	case "mcp-bridge":
		cmdMCPBridge(os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "%s unknown command %q — run %s for available commands\n",
			cRed("✗"), os.Args[1], cBold("ipvp help"))
		os.Exit(1)
	}
}

func usage() {
	fmt.Printf("%s %s %s\n", cBold("ipvp"), cCyan("v"+Version),
		cDim("— decentralized dual-stack naming & pinned TLS 1.3 / QUIC"))
	fmt.Println()
	printSection("Getting started")
	fmt.Printf("  %s %s\n", cBold(fmt.Sprintf("%-18s", "init")), "create ~/.ipvp/{root.key,mesh.netkey,config} [--private] [--force]")
	fmt.Printf("  %s %s\n", cBold(fmt.Sprintf("%-18s", "doctor")), "check IPv6, ports (7357/5354/7380), multicast, keys, and state")
	fmt.Printf("  %s %s\n", cBold(fmt.Sprintf("%-18s", "up")), "run unified daemon (node + dns-bridge + proxy + metrics)")
	fmt.Printf("  %s %s\n", cBold(fmt.Sprintf("%-18s", "status")), "show live node dashboard from /status [--addr 127.0.0.1:7358]")
	fmt.Println()
	printSection("Services & network")
	fmt.Printf("  %s %s\n", cBold(fmt.Sprintf("%-18s", "serve-demo")), "serve a pinned TLS 1.3 or QUIC demo service [--proto tls-tcp|quic]")
	fmt.Printf("  %s %s\n", cBold(fmt.Sprintf("%-18s", "resolve")), "resolve a name or petname and verify its signature chain")
	fmt.Printf("  %s %s\n", cBold(fmt.Sprintf("%-18s", "dial")), "auto-dial (TCP/TLS 1.3 or QUIC) with mandatory Ed25519 pinning")
	fmt.Printf("  %s %s\n", cBold(fmt.Sprintf("%-18s", "node")), "run standalone control-plane node [--mcast] [--mcast6] [--strict-token]")
	fmt.Printf("  %s %s\n", cBold(fmt.Sprintf("%-18s", "relay")), "run blind DERP-lite UDP relay [--listen :7359]")
	fmt.Printf("  %s %s\n", cBold(fmt.Sprintf("%-18s", "announce-host")), "auto-announce host IPs into the mesh [--service api] [--once]")
	fmt.Printf("  %s %s\n", cBold(fmt.Sprintf("%-18s", "ports")), "list optional preferred ports (7353-7380, RFC 6335-inspired)")
	fmt.Println()
	printSection("Keys, pairing & delegation")
	fmt.Printf("  %s %s\n", cBold(fmt.Sprintf("%-18s", "keygen")), "generate an Ed25519 zone keypair [--out ipvp.key]")
	fmt.Printf("  %s %s\n", cBold(fmt.Sprintf("%-18s", "netkey")), "generate an offline 32B AES-256-GCM network key [--print-uri]")
	fmt.Printf("  %s %s\n", cBold(fmt.Sprintf("%-18s", "pair")), "import an ipvp-net://... pairing URI [--out ~/.ipvp/mesh.netkey]")
	fmt.Printf("  %s %s\n", cBold(fmt.Sprintf("%-18s", "qr")), "print scannable terminal QR for pairing URI [--net-key file]")
	fmt.Printf("  %s %s\n", cBold(fmt.Sprintf("%-18s", "alias")), "manage local petnames [<name> <svc.zone> | --list]")
	fmt.Printf("  %s %s\n", cBold(fmt.Sprintf("%-18s", "delegate")), "sign a parent->child zone delegation [--label <name> --out file.del]")
	fmt.Printf("  %s %s\n", cBold(fmt.Sprintf("%-18s", "rotate")), "publish a dual-key rotation record [--next-pub <hex>]")
	fmt.Printf("  %s %s\n", cBold(fmt.Sprintf("%-18s", "revoke")), "publish a signed ttl=0 revocation tombstone")
	fmt.Printf("  %s %s\n", cBold(fmt.Sprintf("%-18s", "revoke-zone")), "revoke an entire delegated child zone [--parent-key --label]")
	fmt.Printf("  %s %s\n", cBold(fmt.Sprintf("%-18s", "inspect")), "verify and print a binary ServiceRecord or Delegation file")
	fmt.Println()
	printSection("Local OS bridges")
	fmt.Printf("  %s %s\n", cBold(fmt.Sprintf("%-18s", "dns-bridge")), "local *.ipvp DNS server (A/AAAA/SRV/TXT) [--listen 127.0.0.1:5354]")
	fmt.Printf("  %s %s\n", cBold(fmt.Sprintf("%-18s", "proxy")), "local *.ipvp HTTP/CONNECT pinned proxy [--listen 127.0.0.1:7380]")
	fmt.Printf("  %s %s\n", cBold(fmt.Sprintf("%-18s", "install-resolver")), "generate/apply OS *.ipvp resolver config (dry-run default)")
	fmt.Printf("  %s %s\n", cBold(fmt.Sprintf("%-18s", "export-caddy")), "generate Caddyfile snippet for *.ipvp [--domain --proxy]")
	fmt.Printf("  %s %s\n", cBold(fmt.Sprintf("%-18s", "mcp-bridge")), "bridge stdio <-> pinned remote MCP service over IPVP")
	fmt.Println()
	printSection("Quick start")
	fmt.Printf("  %s\n", cDim("ipvp init --private && ipvp doctor && ipvp up"))
	fmt.Println()
	fmt.Printf("Run %s for flags of a specific subcommand.\n", cBold("ipvp <command> -h"))
}

func mustLoadKey(path string) ed25519.PrivateKey {
	b, err := os.ReadFile(path)
	if err != nil {
		log.Fatalf("read key %s: %v", path, err)
	}
	raw, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(raw) != ed25519.PrivateKeySize {
		log.Fatalf("invalid Ed25519 key in %s", path)
	}
	return ed25519.PrivateKey(raw)
}

func mustDecodePub(hexStr string) ed25519.PublicKey {
	raw, err := hex.DecodeString(strings.TrimSpace(hexStr))
	if err != nil || len(raw) != ed25519.PublicKeySize {
		log.Fatalf("invalid Ed25519 pubkey hex")
	}
	return ed25519.PublicKey(raw)
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func cmdKeygen(args []string) {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := fs.String("out", "ipvp.key", "output private key path (hex)")
	_ = fs.Parse(args)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(*out, []byte(hex.EncodeToString(priv)+"\n"), 0600); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("key_file: %s\n", *out)
	fmt.Printf("zone_id:  %s\n", ZoneID(pub))
	fmt.Printf("pubkey:   %s\n", hex.EncodeToString(pub))
}

func cmdDelegate(args []string) {
	fs := flag.NewFlagSet("delegate", flag.ExitOnError)
	parentKey := fs.String("parent-key", "", "parent Ed25519 private key file")
	childPub := fs.String("child-pub", "", "child Ed25519 public key (hex)")
	label := fs.String("label", "", "child zone label")
	seq := fs.Uint64("seq", 1, "monotonic sequence number")
	ttl := fs.Uint("ttl", 3600, "TTL seconds")
	out := fs.String("out", "delegation.del", "output binary delegation file")
	_ = fs.Parse(args)

	priv := mustLoadKey(*parentKey)
	d := Delegation{
		ParentPubKey: priv.Public().(ed25519.PublicKey),
		ChildLabel:   *label,
		ChildPubKey:  mustDecodePub(*childPub),
		Seq:          *seq,
		TTL:          uint32(*ttl),
	}
	env, err := d.Sign(priv)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(*out, env.Raw, 0644); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("delegation written: %s (%d bytes) %s.%s -> %s\n",
		*out, len(env.Raw), d.ChildLabel, ZoneID(d.ParentPubKey), ZoneID(d.ChildPubKey))
}

func cmdInspect(args []string) {
	if len(args) < 1 {
		log.Fatal("usage: ipvp inspect <file>")
	}
	raw, err := os.ReadFile(args[0]) // #nosec G703 -- CLI inspect command intentionally reads user-specified file path
	if err != nil {
		log.Fatal(err)
	}
	env, err := DecodeEnvelope(raw)
	if err != nil {
		log.Fatalf("decode envelope: %v", err)
	}
	switch env.Kind {
	case EnvServiceRecord:
		rec, err := VerifyAndDecodeServiceRecord(raw)
		if err != nil {
			log.Fatalf("INVALID ServiceRecord: %v", err)
		}
		fmt.Printf("kind:          ServiceRecord (VALID)\n")
		fmt.Printf("name:          %s\n", rec.FullName)
		fmt.Printf("proto:         %s\n", ProtoName(rec.Proto))
		fmt.Printf("seq:           %d\n", rec.Seq)
		fmt.Printf("ttl:           %ds\n", rec.TTL)
		fmt.Printf("root_zone_id:  %s\n", ZoneID(rec.RootPubKey))
		fmt.Printf("zone_id:       %s\n", ZoneID(rec.ZonePubKey))
		fmt.Printf("target_pubkey: %s\n", hex.EncodeToString(rec.TargetPubKey))
		fmt.Printf("delegated:     %v (hops=%d)\n", len(rec.Delegations) > 0, len(rec.Delegations))
		for _, ep := range rec.Endpoints {
			fmt.Printf("endpoint:      v%d %s (prio=%d weight=%d)\n", ep.Family(), ep.AddrPort(), ep.Priority, ep.Weight)
		}
	case EnvDelegation:
		d, err := VerifyAndDecodeDelegation(raw)
		if err != nil {
			log.Fatalf("INVALID Delegation: %v", err)
		}
		fmt.Printf("kind:          Delegation (VALID)\n")
		fmt.Printf("label:         %s.%s\n", d.ChildLabel, ZoneID(d.ParentPubKey))
		fmt.Printf("child_zone_id: %s\n", ZoneID(d.ChildPubKey))
		fmt.Printf("seq:           %d\n", d.Seq)
		fmt.Printf("ttl:           %ds\n", d.TTL)
	default:
		log.Fatalf("unknown envelope kind: 0x%02x", env.Kind)
	}
}

func buildNameAndChain(
	service string,
	zonePub ed25519.PublicKey,
	delPathsCSV, childLabelsCSV, rootPubHex string,
) (string, ed25519.PublicKey, [][]byte, error) {
	service = strings.ToLower(strings.TrimSpace(service))
	if service == "" {
		return "", nil, nil, fmt.Errorf("service label must not be empty")
	}
	delPaths := splitCSV(delPathsCSV)
	if len(delPaths) == 0 {
		return fmt.Sprintf("%s.%s", service, ZoneID(zonePub)), zonePub, nil, nil
	}
	labels := splitCSV(childLabelsCSV)
	if len(labels) != len(delPaths) {
		return "", nil, nil, fmt.Errorf("delegation count (%d) must match child-label count (%d)", len(delPaths), len(labels))
	}
	if strings.TrimSpace(rootPubHex) == "" {
		return "", nil, nil, fmt.Errorf("--root-pub is required when --delegation is set")
	}
	rootPub := mustDecodePub(rootPubHex)
	chain := make([][]byte, 0, len(delPaths))
	for _, p := range delPaths {
		b, err := os.ReadFile(p)
		if err != nil {
			return "", nil, nil, fmt.Errorf("read delegation %s: %w", p, err)
		}
		chain = append(chain, b)
	}
	// Labels are given root->leaf (e.g. "dept,app") and prepended right-to-left: api.app.dept.<root_id>.
	suffix := ZoneID(rootPub)
	for _, lbl := range labels {
		suffix = strings.ToLower(lbl) + "." + suffix
	}
	return fmt.Sprintf("%s.%s", service, suffix), rootPub, chain, nil
}

func mustLoadNetCipher(path string) *NetCipher {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	nc, err := LoadNetCipher(path)
	if err != nil {
		log.Fatalf("load net-key %s: %v", path, err)
	}
	return nc
}

func cmdNetKey(args []string) {
	fs := flag.NewFlagSet("netkey", flag.ExitOnError)
	out := fs.String("out", "mesh.netkey", "output network pre-shared key path (0600)")
	printURI := fs.Bool("print-uri", false, "also print offline pairing URI (ipvp-net://...)")
	_ = fs.Parse(args)

	k, err := GenerateNetKey()
	if err != nil {
		log.Fatal(err)
	}
	nc, err := NewNetCipher(k)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(*out, []byte(hex.EncodeToString(k)+"\n"), 0600); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("netkey_file: %s\n", *out)
	fmt.Printf("net_id:      %s\n", nc.NetID())
	if *printURI {
		fmt.Printf("pairing_uri: %s\n", nc.PairingURI())
	}
}

func cmdNode(args []string) {
	fs := flag.NewFlagSet("node", flag.ExitOnError)
	ctrl := fs.String("ctrl", fmt.Sprintf(":%d", DefaultCtrlPort), "UDP control-plane listen addr")
	peers := fs.String("peers", "", "comma-separated bootstrap peer addrs")
	mcast := fs.Bool("mcast", false, "enable LAN IPv4 multicast zero-config discovery")
	mcastAddr := fs.String("mcast-addr", DefaultMulticastAddr, "IPv4 multicast group:port")
	mcast6 := fs.Bool("mcast6", false, "enable LAN IPv6 multicast zero-config discovery")
	mcast6Addr := fs.String("mcast6-addr", DefaultMulticastAddr6, "IPv6 multicast group:port")
	statePath := fs.String("state", "", "optional binary state persistence file")
	strictToken := fs.Bool("strict-token", false, "require stateless MsgChallenge token on FIND_RECORD (anti-amplification)")
	netKeyPath := fs.String("net-key", "", "offline-shared 32B network key file (enables AES-256-GCM silent-drop mode)")
	metricsAddr := fs.String("metrics-addr", "", "optional local HTTP addr for /status (JSON) and /metrics (Prometheus)")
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
	log.Printf("[ipvp-node] listening on udp %s (peers=%v)", node.Addr(), splitCSV(*peers))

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
	ctrl := fs.String("ctrl", "127.0.0.1:0", "UDP control-plane addr")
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

	var stop = make(chan struct{})
	node, err := NewNode(*ctrl, splitCSV(*peers))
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

func cmdRevoke(args []string) {
	fs := flag.NewFlagSet("revoke", flag.ExitOnError)
	keyPath := fs.String("key", "", "Ed25519 private key file")
	service := fs.String("service", "", "service label to revoke")
	seq := fs.Uint64("seq", uint64(time.Now().Unix())+1, "monotonic sequence number (must exceed cached seq)")
	delPath := fs.String("delegation", "", "comma-separated parent->child delegation files for child zones")
	rootPubHex := fs.String("root-pub", "", "optional root pubkey hex (required with --delegation)")
	childLabel := fs.String("child-label", "", "comma-separated child labels root->leaf (required with --delegation)")
	peers := fs.String("peers", "", "comma-separated resolver peer addrs")
	mcast := fs.Bool("mcast", false, "also broadcast revocation via LAN multicast")
	mcastAddr := fs.String("mcast-addr", DefaultMulticastAddr, "IPv4 multicast group:port")
	netKeyPath := fs.String("net-key", "", "offline-shared 32B network key file")
	_ = fs.Parse(args)

	if *keyPath == "" || *service == "" {
		log.Fatal("usage: ipvp revoke --key <key> --service <label> [--seq <n>] [--peers <csv>] [--mcast] [--net-key <file>]")
	}
	priv := mustLoadKey(*keyPath)
	pub := priv.Public().(ed25519.PublicKey)
	fullName, rootPub, delChain, err := buildNameAndChain(*service, pub, *delPath, *childLabel, *rootPubHex)
	if err != nil {
		log.Fatal(err)
	}
	rec := ServiceRecord{
		ZonePubKey:   pub,
		RootPubKey:   rootPub,
		FullName:     fullName,
		Proto:        ProtoTLSTCP,
		Seq:          *seq,
		TTL:          0, // Tombstone revocation
		IssuedAt:     time.Now().Unix(),
		TargetPubKey: pub,
		Delegations:  delChain,
	}
	env, err := rec.Sign(priv)
	if err != nil {
		log.Fatal(err)
	}
	node, err := NewNode("0.0.0.0:0", splitCSV(*peers))
	if err != nil {
		log.Fatal(err)
	}
	if nc := mustLoadNetCipher(*netKeyPath); nc != nil {
		node.SetNetCipher(nc)
	}
	defer node.Close()
	if *mcast {
		if err := node.EnableMulticast(*mcastAddr); err != nil {
			log.Fatal(err)
		}
		if err := node.SendFrame(node.McastAddr, Frame{Type: MsgAnnounce, Payload: env.Raw}); err != nil {
			log.Printf("multicast revoke send failed: %v", err)
		}
	}
	node.Store(env.Raw)
	fmt.Printf("revocation sent: %s seq=%d ttl=0 (wire=%d bytes)\n", fullName, *seq, len(env.Raw))
}

func cmdRotate(args []string) {
	fs := flag.NewFlagSet("rotate", flag.ExitOnError)
	keyPath := fs.String("key", "", "current Ed25519 private key file")
	nextPubHex := fs.String("next-pub", "", "new Ed25519 public key (hex) to pin alongside current key")
	service := fs.String("service", "", "service label")
	protoStr := fs.String("proto", "tls-tcp", "transport protocol (tls-tcp|quic)")
	endpoints := fs.String("endpoints", "", "comma-separated ip:port endpoints")
	seq := fs.Uint64("seq", uint64(time.Now().Unix())+1, "monotonic sequence number")
	ttl := fs.Uint("ttl", 300, "record TTL seconds")
	delPath := fs.String("delegation", "", "comma-separated parent->child delegation files")
	rootPubHex := fs.String("root-pub", "", "optional root pubkey hex")
	childLabel := fs.String("child-label", "", "comma-separated child labels root->leaf")
	peers := fs.String("peers", "", "comma-separated resolver peer addrs")
	mcast := fs.Bool("mcast", false, "also broadcast via LAN multicast")
	mcastAddr := fs.String("mcast-addr", DefaultMulticastAddr, "IPv4 multicast group:port")
	netKeyPath := fs.String("net-key", "", "offline-shared 32B network key file")
	_ = fs.Parse(args)

	if *keyPath == "" || *nextPubHex == "" || *service == "" || *endpoints == "" {
		log.Fatal("usage: ipvp rotate --key <key> --next-pub <hex> --service <label> --endpoints <csv> [--net-key <file>]")
	}
	priv := mustLoadKey(*keyPath)
	pub := priv.Public().(ed25519.PublicKey)
	nextPub := mustDecodePub(*nextPubHex)

	fullName, rootPub, delChain, err := buildNameAndChain(*service, pub, *delPath, *childLabel, *rootPubHex)
	if err != nil {
		log.Fatal(err)
	}
	epStrs := splitCSV(*endpoints)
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
		log.Fatalf("rotate supports --proto tls-tcp or quic, got %q", *protoStr)
	}
	rec := ServiceRecord{
		ZonePubKey:       pub,
		RootPubKey:       rootPub,
		FullName:         fullName,
		Proto:            proto,
		Seq:              *seq,
		TTL:              uint32(*ttl),
		IssuedAt:         time.Now().Unix(),
		TargetPubKey:     pub,
		NextTargetPubKey: nextPub,
		Endpoints:        eps,
		Delegations:      delChain,
	}
	env, err := rec.Sign(priv)
	if err != nil {
		log.Fatal(err)
	}
	node, err := NewNode("0.0.0.0:0", splitCSV(*peers))
	if err != nil {
		log.Fatal(err)
	}
	if nc := mustLoadNetCipher(*netKeyPath); nc != nil {
		node.SetNetCipher(nc)
	}
	defer node.Close()
	if *mcast {
		if err := node.EnableMulticast(*mcastAddr); err != nil {
			log.Fatal(err)
		}
		if err := node.SendFrame(node.McastAddr, Frame{Type: MsgAnnounce, Payload: env.Raw}); err != nil {
			log.Printf("multicast rotate send failed: %v", err)
		}
	}
	node.Store(env.Raw)
	fmt.Printf("rotation record sent: %s seq=%d ttl=%d (wire=%d bytes)\n", fullName, *seq, *ttl, len(env.Raw))
	fmt.Printf("pinned primary=%s next=%s\n", hex.EncodeToString(pub)[:16]+"...", hex.EncodeToString(nextPub)[:16]+"...")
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
