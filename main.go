package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"strings"
)

// Version and Commit can be overridden at build time via -ldflags.
var (
	Version = "0.7.1"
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
		fmt.Fprintf(os.Stderr, "%s unknown command %q: run %s for available commands\n",
			cRed("✗"), os.Args[1], cBold("ipvp help"))
		os.Exit(1)
	}
}

func usage() {
	fmt.Printf("%s %s %s\n", cBold("ipvp"), cCyan("v"+Version),
		cDim("decentralized dual-stack naming & pinned TLS 1.3 / QUIC"))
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
	fmt.Printf("  %s %s\n", cBold(fmt.Sprintf("%-18s", "relay")), "run a blind UDP relay for nodes behind NAT [--listen :7359]")
	fmt.Printf("  %s %s\n", cBold(fmt.Sprintf("%-18s", "announce-host")), "auto-announce host IPs into the mesh [--service api] [--once]")
	fmt.Printf("  %s %s\n", cBold(fmt.Sprintf("%-18s", "ports")), "list optional preferred port defaults (5354, 7356-7380)")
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
