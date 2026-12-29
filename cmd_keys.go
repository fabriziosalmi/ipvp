package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net/netip"
	"os"
	"strings"
	"time"
)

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
	node, err := NewNode("0.0.0.0:0", splitCSV(*peers))
	if err != nil {
		log.Fatal(err)
	}
	if nc := mustLoadNetCipher(*netKeyPath); nc != nil {
		node.SetNetCipher(nc)
	}
	defer node.Close()
	env, err := signForWire(node, rec, priv)
	if err != nil {
		log.Fatal(err)
	}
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
