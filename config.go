package main

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ClientConfig holds simple key=value defaults loaded from ~/.ipvp/config (stdlib only).
type ClientConfig struct {
	Ctrl        string
	DNS         string
	Proxy       string
	Metrics     string
	Mcast       bool
	Mcast6      bool
	StrictToken bool
	NetKey      string
	State       string
	Hosts       string
	Peers       string
	Relay       string
}

func DefaultClientConfig() ClientConfig {
	dir := defaultIPVPDir()
	return ClientConfig{
		Ctrl:        fmt.Sprintf(":%d", DefaultCtrlPort),
		DNS:         "127.0.0.1:5354",
		Proxy:       "127.0.0.1:7380",
		Metrics:     "127.0.0.1:7358",
		Mcast:       true,
		StrictToken: defaultStrictToken,
		State:       filepath.Join(dir, "state.bin"),
		Hosts:       filepath.Join(dir, "hosts"),
	}
}

func DefaultConfigPath() string {
	return filepath.Join(defaultIPVPDir(), "config")
}

// LoadClientConfig reads key=value pairs from path over DefaultClientConfig.
// Missing file returns defaults without error.
func LoadClientConfig(path string) (ClientConfig, error) {
	cfg := DefaultClientConfig()
	if strings.TrimSpace(path) == "" {
		return cfg, nil
	}
	f, err := os.Open(path) // #nosec G304 -- user config path.
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		return cfg, err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		switch k {
		case "ctrl":
			cfg.Ctrl = v
		case "dns":
			cfg.DNS = v
		case "proxy":
			cfg.Proxy = v
		case "metrics":
			cfg.Metrics = v
		case "mcast":
			cfg.Mcast = parseBoolSimple(v)
		case "mcast6":
			cfg.Mcast6 = parseBoolSimple(v)
		case "strict_token":
			cfg.StrictToken = parseBoolSimple(v)
		case "net_key":
			cfg.NetKey = v
		case "state":
			cfg.State = v
		case "hosts":
			cfg.Hosts = v
		case "peers":
			cfg.Peers = v
		case "relay":
			cfg.Relay = v
		}
	}
	return cfg, sc.Err()
}

func parseBoolSimple(v string) bool {
	switch strings.ToLower(v) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func FormatClientConfig(cfg ClientConfig) string {
	return fmt.Sprintf(`# IPVP local node configuration (managed by ipvp init; edit freely)
ctrl = %s
dns = %s
proxy = %s
metrics = %s
mcast = %v
mcast6 = %v
strict_token = %v
net_key = %s
state = %s
hosts = %s
peers = %s
relay = %s
`, cfg.Ctrl, cfg.DNS, cfg.Proxy, cfg.Metrics, cfg.Mcast, cfg.Mcast6,
		cfg.StrictToken, cfg.NetKey, cfg.State, cfg.Hosts, cfg.Peers, cfg.Relay)
}

func cmdInit(args []string) {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	dir := fs.String("dir", defaultIPVPDir(), "IPVP config directory")
	private := fs.Bool("private", false, "also generate an offline-shared mesh.netkey (AES-256-GCM silent drop)")
	force := fs.Bool("force", false, "overwrite existing config file")
	_ = fs.Parse(args)

	if err := os.MkdirAll(*dir, 0700); err != nil {
		log.Fatal(err)
	}
	keyPath := filepath.Join(*dir, "root.key")
	var zoneID string
	if _, err := os.Stat(keyPath); os.IsNotExist(err) {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			log.Fatal(err)
		}
		if err := os.WriteFile(keyPath, []byte(hex.EncodeToString(priv)+"\n"), 0600); err != nil {
			log.Fatal(err)
		}
		zoneID = ZoneID(pub)
		fmt.Printf("%s created root key:  %s (zone_id=%s)\n", cGreen("✓"), keyPath, cCyan(zoneID))
	} else {
		priv := mustLoadKey(keyPath)
		zoneID = ZoneID(priv.Public().(ed25519.PublicKey))
		fmt.Printf("%s kept root key:     %s (zone_id=%s)\n", cGreen("✓"), keyPath, cCyan(zoneID))
	}

	cfg := DefaultClientConfig()
	cfg.State = filepath.Join(*dir, "state.bin")
	cfg.Hosts = filepath.Join(*dir, "hosts")

	if *private {
		nkPath := filepath.Join(*dir, "mesh.netkey")
		var nc *NetCipher
		if _, err := os.Stat(nkPath); os.IsNotExist(err) {
			k, err := GenerateNetKey()
			if err != nil {
				log.Fatal(err)
			}
			nc, err = NewNetCipher(k)
			if err != nil {
				log.Fatal(err)
			}
			if err := os.WriteFile(nkPath, []byte(hex.EncodeToString(k)+"\n"), 0600); err != nil {
				log.Fatal(err)
			}
			fmt.Printf("%s created net_key:   %s (net_id=%s)\n", cGreen("✓"), nkPath, cCyan(nc.NetID()))
		} else {
			nc = mustLoadNetCipher(nkPath)
			fmt.Printf("%s kept net_key:      %s (net_id=%s)\n", cGreen("✓"), nkPath, cCyan(nc.NetID()))
		}
		cfg.NetKey = nkPath
		fmt.Printf("  pairing URI:       %s\n", cDim(nc.PairingURI()))
	}

	cfgPath := filepath.Join(*dir, "config")
	if _, err := os.Stat(cfgPath); os.IsNotExist(err) || *force {
		if err := os.WriteFile(cfgPath, []byte(FormatClientConfig(cfg)), 0600); err != nil {
			log.Fatal(err)
		}
		fmt.Printf("%s wrote config:      %s\n", cGreen("✓"), cfgPath)
	} else {
		fmt.Printf("%s kept config:       %s %s\n", cYellow("!"), cfgPath, cDim("(pass --force to overwrite)"))
	}

	fmt.Println()
	printSection("Next:")
	fmt.Println("  ipvp doctor")
	fmt.Println("  ipvp up")
}

func cmdStatus(args []string) {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:7358", "running node metrics addr")
	timeout := fs.Duration("timeout", 2*time.Second, "HTTP request timeout")
	_ = fs.Parse(args)

	client := &http.Client{Timeout: *timeout}
	url := fmt.Sprintf("http://%s/status", strings.TrimPrefix(*addr, "http://"))
	resp, err := client.Get(url)
	if err != nil {
		log.Fatalf("✗ cannot reach ipvp node status at %s: %v", url, err)
	}
	defer resp.Body.Close()

	var s NodeStats
	if err := json.NewDecoder(resp.Body).Decode(&s); err != nil {
		log.Fatalf("✗ invalid status JSON from %s: %v", url, err)
	}
	printSection(fmt.Sprintf("IPVP node status %s", cDim("("+url+")")))
	fmt.Printf("  %s %ds\n", cBold("uptime:    "), s.UptimeSeconds)
	fmt.Printf("  %s %d\n", cBold("peers:     "), s.Peers)
	fmt.Printf("  %s %d active records, %d zone revocations\n", cBold("cache:     "), s.CacheActive, s.ZoneRevocations)
	if s.RelayJoined == 1 {
		fmt.Printf("  %s joined\n", cBold("relay:     "))
	}
	fmt.Printf("  %s in=%d out=%d\n", cBold("packets:   "), s.PacketsIn, s.PacketsOut)
	fmt.Printf("  %s records=%d revocations=%d\n", cBold("stored:    "), s.RecordsStored, s.RevocationsStored)
	fmt.Printf("  %s rate_limited=%d net_dropped=%d challenges=%d\n",
		cBold("security:  "), s.RateLimited, s.NetDropped, s.ChallengesSent)
	fmt.Printf("  %s replays_dropped=%d replay_cache_full=%d\n",
		cBold("replay:    "), s.ReplaysDropped, s.ReplayCacheFull)
	fmt.Printf("  %s invalid_frames=%d invalid_records=%d pongs_ok=%d pongs_rej=%d\n",
		cBold("validation:"), s.InvalidFrames, s.InvalidRecords, s.PongsAccepted, s.PongsRejected)
}

// demoCtrlAddr picks the serve-demo control-plane address. With --mcast and no
// explicit --ctrl it binds every interface: a loopback socket cannot send the
// multicast beacon, and LAN peers would learn an unreachable 127.0.0.1 address.
func demoCtrlAddr(ctrl string, explicit, mcast bool) string {
	if mcast && !explicit {
		return ":0"
	}
	return ctrl
}
