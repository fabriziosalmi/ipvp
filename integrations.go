package main

import (
	"context"
	"crypto/ed25519"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"rsc.io/qr"
)

// RenderTerminalQR renders text as a compact scannable Unicode half-block QR code.
func RenderTerminalQR(text string) (string, error) {
	code, err := qr.Encode(text, qr.M)
	if err != nil {
		return "", err
	}
	const border = 1
	size := code.Size + 2*border
	var b strings.Builder
	isBlack := func(x, y int) bool {
		cx, cy := x-border, y-border
		if cx < 0 || cy < 0 || cx >= code.Size || cy >= code.Size {
			return false
		}
		return code.Black(cx, cy)
	}
	for y := 0; y < size; y += 2 {
		for x := 0; x < size; x++ {
			top := isBlack(x, y)
			bot := y+1 < size && isBlack(x, y+1)
			switch {
			case top && bot:
				b.WriteRune('█')
			case top && !bot:
				b.WriteRune('▀')
			case !top && bot:
				b.WriteRune('▄')
			default:
				b.WriteRune(' ')
			}
		}
		b.WriteByte('\n')
	}
	return b.String(), nil
}

func cmdQR(args []string) {
	fs := flag.NewFlagSet("qr", flag.ExitOnError)
	netKeyPath := fs.String("net-key", "", "render pairing URI from this mesh.netkey file")
	_ = fs.Parse(args)

	var text string
	switch {
	case *netKeyPath != "":
		nc := mustLoadNetCipher(*netKeyPath)
		text = nc.PairingURI()
	case fs.NArg() >= 1:
		text = fs.Arg(0)
	default:
		log.Fatal("usage: ipvp qr <text|ipvp-net://...> OR ipvp qr --net-key <mesh.netkey>")
	}
	out, err := RenderTerminalQR(text)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Print(out)
	fmt.Println(cDim(text))
}

func cmdRelay(args []string) {
	fs := flag.NewFlagSet("relay", flag.ExitOnError)
	listen := fs.String("listen", ":7359", "blind UDP relay listen addr")
	_ = fs.Parse(args)

	r, err := NewBlindRelay(*listen)
	if err != nil {
		log.Fatal(err)
	}
	defer r.Close()
	stop := make(chan struct{})
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		close(stop)
	}()
	r.Serve(stop)
}

func cmdRevokeZone(args []string) {
	fs := flag.NewFlagSet("revoke-zone", flag.ExitOnError)
	parentKey := fs.String("parent-key", "", "parent Ed25519 private key file")
	label := fs.String("label", "", "delegated child label to revoke")
	seq := fs.Uint64("seq", uint64(time.Now().Unix())+1, "monotonic revocation sequence number")
	out := fs.String("out", "", "optional file path to save the signed ZoneRevocation envelope")
	peers := fs.String("peers", "", "comma-separated resolver peer addrs")
	mcast := fs.Bool("mcast", false, "also broadcast via LAN multicast")
	mcastAddr := fs.String("mcast-addr", DefaultMulticastAddr, "IPv4 multicast group:port")
	netKeyPath := fs.String("net-key", "", "offline-shared 32B network key file")
	_ = fs.Parse(args)

	if *parentKey == "" || *label == "" {
		log.Fatal("usage: ipvp revoke-zone --parent-key <key> --label <child_label> [--out file] [--peers <csv>] [--mcast]")
	}
	priv := mustLoadKey(*parentKey)
	pub := priv.Public().(ed25519.PublicKey)
	env, err := (ZoneRevocation{ParentPubKey: pub, ChildLabel: *label, Seq: *seq}).Sign(priv)
	if err != nil {
		log.Fatal(err)
	}
	if *out != "" {
		if err := os.WriteFile(*out, env.Raw, 0644); err != nil { // #nosec G306 -- public signed revocation.
			log.Fatal(err)
		}
	}
	if *peers != "" || *mcast {
		node, err := NewNode("0.0.0.0:0", splitCSV(*peers))
		if err != nil {
			log.Fatal(err)
		}
		if nc := mustLoadNetCipher(*netKeyPath); nc != nil {
			node.SetNetCipher(nc)
		}
		defer node.Close()
		_, _, _ = node.Cache.PutZoneRevocation(env.Raw)
		if *mcast {
			if err := node.EnableMulticast(*mcastAddr); err == nil {
				_ = node.SendFrame(node.McastAddr, Frame{Type: MsgAnnounce, Payload: env.Raw})
			}
		}
		node.Announce(env.Raw)
	}
	fmt.Printf("%s zone revocation signed: %s.%s seq=%d (%d bytes)\n",
		cGreen("✓"), strings.ToLower(*label), ZoneID(pub), *seq, len(env.Raw))
}

// LocalInterfaceAddrs discovers non-loopback unicast IPv4/IPv6 addresses on the host.
func LocalInterfaceAddrs() []netip.Addr {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok || ipnet.IP == nil || ipnet.IP.IsLoopback() || ipnet.IP.IsLinkLocalUnicast() {
				continue
			}
			if addr, ok := netip.AddrFromSlice(ipnet.IP); ok {
				out = append(out, addr.Unmap())
			}
		}
	}
	return out
}

func cmdAnnounceHost(args []string) {
	fs := flag.NewFlagSet("announce-host", flag.ExitOnError)
	keyPath := fs.String("key", "", "Ed25519 private key file")
	service := fs.String("service", "api", "service label (uses preferred port if --port=0)")
	port := fs.Uint("port", 0, "service port (0 = preferred port from ipvp ports)")
	protoStr := fs.String("proto", "", "transport protocol (tls-tcp|quic)")
	peers := fs.String("peers", "", "comma-separated resolver peer addrs")
	mcast := fs.Bool("mcast", true, "announce via LAN multicast")
	mcastAddr := fs.String("mcast-addr", DefaultMulticastAddr, "IPv4 multicast group:port")
	netKeyPath := fs.String("net-key", "", "offline-shared 32B network key file")
	ttl := fs.Uint("ttl", 120, "record TTL seconds")
	once := fs.Bool("once", false, "announce once and exit")
	_ = fs.Parse(args)

	if *keyPath == "" {
		log.Fatal("usage: ipvp announce-host --key <key> --service <label> [--port <n>] [--mcast] [--once]")
	}
	priv := mustLoadKey(*keyPath)
	pub := priv.Public().(ed25519.PublicKey)
	pref, hasPref := PreferredService(*service)
	svcPort := uint16(*port)
	if svcPort == 0 && hasPref {
		svcPort = pref.Port
	}
	if svcPort == 0 {
		svcPort = 8443
	}
	if *protoStr == "" {
		if hasPref && (pref.Proto == ProtoTLSTCP || pref.Proto == ProtoQUIC) {
			*protoStr = ProtoName(pref.Proto)
		} else {
			*protoStr = "tls-tcp"
		}
	}
	proto, err := ParseProto(*protoStr)
	if err != nil {
		log.Fatal(err)
	}
	addrs := LocalInterfaceAddrs()
	if len(addrs) == 0 {
		addrs = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	}
	eps := make([]Endpoint, 0, len(addrs))
	for _, a := range addrs {
		eps = append(eps, Endpoint{Addr: a, Port: svcPort, Priority: 10, Weight: 100})
	}
	fullName := fmt.Sprintf("%s.%s", strings.ToLower(*service), ZoneID(pub))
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
			log.Printf("multicast warning: %v", err)
		}
	}
	var note string
	publish := func(seq uint64) {
		rec := ServiceRecord{
			ZonePubKey:   pub,
			RootPubKey:   pub,
			FullName:     fullName,
			Proto:        proto,
			Seq:          seq,
			TTL:          uint32(*ttl),
			IssuedAt:     time.Now().Unix(),
			TargetPubKey: pub,
			Endpoints:    eps,
		}
		env, kept, err := storeFitted(node, rec, priv, &note)
		if err != nil {
			log.Fatal(err)
		}
		if *mcast && node.McastAddr != nil {
			_ = node.SendFrame(node.McastAddr, Frame{Type: MsgAnnounce, Payload: env.Raw})
		}
		fmt.Printf("%s announced ipvp://%s (%s, %d endpoint(s), seq=%d)\n",
			cGreen("✓"), fullName, ProtoName(proto), len(kept), seq)
	}
	seq := uint64(time.Now().Unix())
	publish(seq)
	if *once {
		return
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	t := time.NewTicker(time.Duration(max(10, int(*ttl)/2)) * time.Second)
	defer t.Stop()
	for {
		select {
		case <-sig:
			return
		case <-t.C:
			seq++
			publish(seq)
		}
	}
}

// RenderCaddySnippet generates a Caddyfile block forwarding *.ipvp to the local pinned IPVP proxy.
func RenderCaddySnippet(domain, proxyAddr string) string {
	domain = strings.TrimSpace(domain)
	if domain == "" {
		domain = "*.ipvp"
	}
	proxyAddr = strings.TrimSpace(proxyAddr)
	if proxyAddr == "" {
		proxyAddr = "127.0.0.1:7380"
	}
	return fmt.Sprintf(`# Generated by ipvp export-caddy
# Requires a running local pinned proxy: ipvp up (or ipvp proxy --listen %s)
http://%s {
	reverse_proxy %s {
		header_up Host {host}
	}
}
`, proxyAddr, domain, proxyAddr)
}

func cmdExportCaddy(args []string) {
	fs := flag.NewFlagSet("export-caddy", flag.ExitOnError)
	domain := fs.String("domain", "*.ipvp", "domain or wildcard to expose via Caddy")
	proxy := fs.String("proxy", "127.0.0.1:7380", "local pinned ipvp proxy addr")
	_ = fs.Parse(args)
	fmt.Print(RenderCaddySnippet(*domain, *proxy))
}

func cmdMCPBridge(args []string) {
	fs := flag.NewFlagSet("mcp-bridge", flag.ExitOnError)
	name := fs.String("name", "", "remote MCP IPVP service name or petname")
	peers := fs.String("peers", "", "comma-separated resolver peer addrs")
	mcast := fs.Bool("mcast", true, "resolve via LAN multicast")
	mcastAddr := fs.String("mcast-addr", DefaultMulticastAddr, "IPv4 multicast group:port")
	hosts := fs.String("hosts", DefaultHostsPath(), "petname hosts file path")
	netKeyPath := fs.String("net-key", "", "offline-shared 32B network key file")
	timeout := fs.Duration("timeout", 5*time.Second, "resolve + dial timeout")
	_ = fs.Parse(args)

	if *name == "" {
		log.Fatal("usage: ipvp mcp-bridge --name <mcp.zone|petname> [--mcast] [--peers <csv>] [--net-key <file>]")
	}
	pm, err := LoadPetnames(*hosts)
	if err != nil {
		log.Fatal(err)
	}
	mc := ""
	if *mcast {
		mc = *mcastAddr
	}
	nc := mustLoadNetCipher(*netKeyPath)
	rec, _, err := ResolveNameWithCipher(pm.Expand(*name), splitCSV(*peers), *timeout, mc, nc)
	if err != nil {
		log.Fatal(err)
	}
	if rec.Proto == ProtoQUIC {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		qconn, _, err := HappyEyeballsDialQUICPinned(ctx, rec.Endpoints, rec.TargetPubKey, 200*time.Millisecond, rec.NextTargetPubKey)
		if err != nil {
			log.Fatal(err)
		}
		defer qconn.CloseWithError(0, "done")
		stream, err := qconn.OpenStreamSync(ctx)
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			_, _ = io.Copy(stream, os.Stdin)
			_ = stream.Close()
		}()
		_, _ = io.Copy(os.Stdout, stream)
		return
	}
	conn, _, err := HappyEyeballsDialPinned(rec.Endpoints, rec.TargetPubKey, *timeout, 200*time.Millisecond, rec.NextTargetPubKey)
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
	if err := GreetExposed(conn, nc, *timeout); err != nil {
		log.Fatal(err)
	}
	go func() {
		_, _ = io.Copy(conn, os.Stdin)
		_ = conn.CloseWrite()
	}()
	_, _ = io.Copy(os.Stdout, conn)
}
