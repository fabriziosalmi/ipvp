package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
)

// idReport is what `ipvp id` tells about this machine. It carries no secret: not
// the zone's private key, not the net_key, not the pairing URI that holds it.
type idReport struct {
	Version    string  `json:"version"`
	ZoneID     string  `json:"zone_id"`
	PublicKey  string  `json:"public_key"`
	KeyFile    string  `json:"key_file"`
	NetID      *string `json:"net_id"`
	NetKeyFile *string `json:"net_key_file"`
	Ctrl       string  `json:"ctrl"`
	DNS        string  `json:"dns"`
	Proxy      string  `json:"proxy"`
	Metrics    string  `json:"metrics"`
}

var errNoIdentity = errors.New("no identity")

func buildIDReport(keyPath, netKeyPath string, cfg ClientConfig) (idReport, error) {
	b, err := os.ReadFile(keyPath) // #nosec G304 -- the user's own key path.
	if err != nil {
		if os.IsNotExist(err) {
			return idReport{}, fmt.Errorf("%w at %s: run ipvp init", errNoIdentity, keyPath)
		}
		return idReport{}, err
	}
	raw, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(raw) != ed25519.PrivateKeySize {
		return idReport{}, fmt.Errorf("invalid Ed25519 key in %s", keyPath)
	}
	pub := ed25519.PrivateKey(raw).Public().(ed25519.PublicKey)
	r := idReport{
		Version:   Version,
		ZoneID:    ZoneID(pub),
		PublicKey: hex.EncodeToString(pub),
		KeyFile:   keyPath,
		Ctrl:      cfg.Ctrl,
		DNS:       cfg.DNS,
		Proxy:     cfg.Proxy,
		Metrics:   cfg.Metrics,
	}
	if strings.TrimSpace(netKeyPath) != "" {
		nc, err := LoadNetCipher(netKeyPath)
		if err != nil {
			return idReport{}, fmt.Errorf("load net-key %s: %w", netKeyPath, err)
		}
		id := nc.NetID()
		r.NetID, r.NetKeyFile = &id, &netKeyPath
	}
	return r, nil
}

// cmdID prints this machine's identity for people and, with --json, for
// programs such as a desktop client.
func cmdID(args []string) {
	cfg, cfgErr := LoadClientConfig(DefaultConfigPath())
	if cfgErr != nil {
		log.Fatalf("read %s: %v", DefaultConfigPath(), cfgErr)
	}
	fs := flag.NewFlagSet("id", flag.ExitOnError)
	keyPath := fs.String("key", filepath.Join(defaultIPVPDir(), "root.key"), "Ed25519 zone key")
	netKeyPath := fs.String("net-key", cfg.NetKey, "net_key file (empty: open network)")
	asJSON := fs.Bool("json", false, "print one JSON object")
	_ = fs.Parse(args)

	r, err := buildIDReport(*keyPath, *netKeyPath, cfg)
	if err != nil {
		log.Fatal(err)
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		if err := enc.Encode(r); err != nil {
			log.Fatal(err)
		}
		return
	}
	fmt.Printf("zone_id:    %s\n", r.ZoneID)
	fmt.Printf("public_key: %s\n", r.PublicKey)
	if r.NetID != nil {
		fmt.Printf("net_id:     %s (private network)\n", *r.NetID)
	} else {
		fmt.Printf("net_id:     none (open network)\n")
	}
	fmt.Printf("ports:      ctrl=%s dns=%s proxy=%s metrics=%s\n", r.Ctrl, r.DNS, r.Proxy, r.Metrics)
}
