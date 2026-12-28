package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

func defaultIPVPDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ".ipvp"
	}
	return filepath.Join(home, ".ipvp")
}

// UpsertPetname writes or updates a petname alias in hostsPath atomically.
func UpsertPetname(hostsPath, alias, target string) error {
	alias = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(alias), "ipvp://"))
	target = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(target), "ipvp://"))
	if alias == "" || target == "" {
		return fmt.Errorf("alias and target must be non-empty")
	}
	if strings.ContainsAny(alias, " \t\r\n") || strings.ContainsAny(target, " \t\r\n") {
		return fmt.Errorf("alias and target must not contain whitespace")
	}

	var lines []string
	if data, err := os.ReadFile(hostsPath); err == nil { // #nosec G304 -- user-specified hosts file path.
		for _, line := range strings.Split(string(data), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				lines = append(lines, line)
				continue
			}
			fields := strings.Fields(trimmed)
			if len(fields) >= 2 && strings.ToLower(strings.TrimPrefix(fields[0], "ipvp://")) == alias {
				continue // Replaced below.
			}
			lines = append(lines, line)
		}
	} else if !os.IsNotExist(err) {
		return err
	}

	// Trim trailing empty lines before appending.
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	lines = append(lines, fmt.Sprintf("%s %s", alias, target))
	content := strings.Join(lines, "\n") + "\n"

	dir := filepath.Dir(hostsPath)
	if err := os.MkdirAll(dir, 0755); err != nil { // #nosec G301 -- ~/.ipvp directory.
		return err
	}
	f, err := os.CreateTemp(dir, ".ipvp-hosts-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.WriteString(content); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Chmod(0644); err != nil { // #nosec G302 -- petname hosts file is non-secret.
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, hostsPath)
}

func cmdPair(args []string) {
	fs := flag.NewFlagSet("pair", flag.ExitOnError)
	out := fs.String("out", filepath.Join(defaultIPVPDir(), "mesh.netkey"), "output net_key file path (0600)")
	_ = fs.Parse(args)

	if fs.NArg() < 1 {
		log.Fatal("usage: ipvp pair <ipvp-net://...> [--out ~/.ipvp/mesh.netkey]")
	}
	raw, err := ParseNetKey(fs.Arg(0))
	if err != nil {
		log.Fatal(err)
	}
	nc, err := NewNetCipher(raw)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(*out), 0700); err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(*out, []byte(hex.EncodeToString(raw)+"\n"), 0600); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("paired net_id: %s\n", nc.NetID())
	fmt.Printf("saved net_key: %s (0600)\n", *out)
	fmt.Printf("next:          ipvp up --mcast --net-key %s\n", *out)
}

func cmdAlias(args []string) {
	fs := flag.NewFlagSet("alias", flag.ExitOnError)
	hosts := fs.String("hosts", DefaultHostsPath(), "petname hosts file path")
	list := fs.Bool("list", false, "list configured petnames")
	_ = fs.Parse(args)

	if *list || fs.NArg() == 0 {
		pm, err := LoadPetnames(*hosts)
		if err != nil {
			log.Fatal(err)
		}
		if len(pm) == 0 {
			fmt.Printf("no petnames in %s\n", *hosts)
			return
		}
		for alias, target := range pm {
			fmt.Printf("%-24s -> %s\n", alias, target)
		}
		return
	}
	if fs.NArg() < 2 {
		log.Fatal("usage: ipvp alias <petname> <service.zone_id> [--hosts ~/.ipvp/hosts]")
	}
	alias, target := fs.Arg(0), fs.Arg(1)
	if err := UpsertPetname(*hosts, alias, target); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("saved alias: %s -> %s (%s)\n", alias, target, *hosts)
}

func checkUDPBind(addr string) error {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return err
	}
	c, err := net.ListenUDP("udp", ua)
	if err != nil {
		return err
	}
	return c.Close()
}

func checkTCPBind(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	return ln.Close()
}

func cmdDoctor(args []string) {
	if !runDoctor(args) {
		os.Exit(1)
	}
}

// runDoctor checks the addresses and files `ipvp up` will use: defaults come from
// ~/.ipvp/config (written by `ipvp init`), flags override them. It reports false
// when a configured file is invalid.
func runDoctor(args []string) bool {
	cfg, cfgErr := LoadClientConfig(DefaultConfigPath())
	fs := flag.NewFlagSet("doctor", flag.ExitOnError)
	ctrl := fs.String("ctrl", cfg.Ctrl, "UDP control-plane addr to check")
	dns := fs.String("dns", cfg.DNS, "DNS bridge UDP addr to check")
	proxy := fs.String("proxy", cfg.Proxy, "proxy TCP addr to check")
	metrics := fs.String("metrics", cfg.Metrics, "metrics TCP addr to check")
	netKey := fs.String("net-key", cfg.NetKey, "net_key file to validate")
	state := fs.String("state", cfg.State, "state file to validate")
	hosts := fs.String("hosts", cfg.Hosts, "petname hosts file path")
	_ = fs.Parse(args)

	printSection(fmt.Sprintf("ipvp doctor (%s/%s, %s)", runtime.GOOS, runtime.GOARCH, runtime.Version()))
	ok := true
	if cfgErr != nil {
		fmt.Printf("%s config:        %v\n", badgeFail(), cfgErr)
		ok = false
	}

	// 1. IPv6 loopback check
	if ln6, err := net.Listen("tcp6", "[::1]:0"); err != nil {
		fmt.Printf("%s ipv6 loopback: unavailable (%v)\n", badgeWarn(), err)
	} else {
		_ = ln6.Close()
		fmt.Printf("%s ipv6 loopback: available\n", badgeOK())
	}

	// 2. Port availability
	for _, tc := range []struct {
		label string
		addr  string
		tcp   bool
	}{
		{"ctrl udp", *ctrl, false},
		{"dns udp", *dns, false},
		{"proxy tcp", *proxy, true},
		{"metrics tcp", *metrics, true},
	} {
		if tc.addr == "" {
			continue
		}
		var err error
		if tc.tcp {
			err = checkTCPBind(tc.addr)
		} else {
			err = checkUDPBind(tc.addr)
		}
		if err != nil {
			fmt.Printf("%s %-14s %s busy/error (%v)\n", badgeWarn(), tc.label+":", tc.addr, err)
		} else {
			fmt.Printf("%s %-14s %s available\n", badgeOK(), tc.label+":", tc.addr)
		}
	}
	// Busy ports may be held by an ipvp daemon already running here.
	if d, running := runningDaemon(*metrics); running {
		fmt.Printf("%s %-14s running, /status on %s (up %ds, %d peers): the IPVP app or `ipvp up`; "+
			"ls, status and expose use it, a second `ipvp up` stops at once\n",
			badgeOK(), "ipvp daemon:", *metrics, *d.UptimeSeconds, d.Peers)
	}

	// 3. IPv4 multicast bind check
	if gaddr, err := net.ResolveUDPAddr("udp4", DefaultMulticastAddr); err == nil {
		if mc, err := net.ListenMulticastUDP("udp4", nil, gaddr); err != nil {
			fmt.Printf("%s mcast v4:      %v\n", badgeWarn(), err)
		} else {
			_ = mc.Close()
			fmt.Printf("%s mcast v4:      %s bindable\n", badgeOK(), DefaultMulticastAddr)
		}
	}

	// 4. net_key validation
	if *netKey != "" {
		if nc, err := LoadNetCipher(*netKey); err != nil {
			fmt.Printf("%s net_key:       %v\n", badgeFail(), err)
			ok = false
		} else {
			fmt.Printf("%s net_key:       valid (net_id=%s)\n", badgeOK(), cCyan(nc.NetID()))
		}
	}

	// 5. State file validation (a missing file is valid: nothing saved yet)
	if *state != "" {
		tmpNode, err := NewNode("127.0.0.1:0", nil)
		if err == nil {
			recs, peers, lerr := tmpNode.LoadState(*state)
			_ = tmpNode.Close()
			if lerr != nil {
				fmt.Printf("%s state file:    %v\n", badgeFail(), lerr)
				ok = false
			} else {
				fmt.Printf("%s state file:    valid (records=%d peers=%d)\n", badgeOK(), recs, peers)
			}
		}
	}

	// 6. Petnames
	if pm, err := LoadPetnames(*hosts); err != nil {
		fmt.Printf("%s petnames:      %v\n", badgeFail(), err)
		ok = false
	} else {
		fmt.Printf("%s petnames:      %d entries %s\n", badgeOK(), len(pm), cDim("("+*hosts+")"))
	}

	// 7. Anti-amplification token. A config written by an `ipvp init` older than this default says
	// strict_token = false, and an explicit value wins over the new default.
	if cfg.StrictToken {
		fmt.Printf("%s strict_token:  on\n", badgeOK())
	} else {
		fmt.Printf("%s strict_token:  off: FIND_RECORD and FIND_NODE answer any source address (set strict_token = true in %s)\n",
			badgeWarn(), DefaultConfigPath())
	}
	return ok
}

func cmdUp(args []string) {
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

	node, err := NewNode(*ctrl, splitCSV(*peers))
	if err != nil {
		log.Fatal(upListenError(*ctrl, *metrics, err))
	}
	defer node.Close()
	node.RequireToken = *strictToken

	nc := mustLoadNetCipher(*netKeyPath)
	if nc != nil {
		node.SetNetCipher(nc)
		log.Printf("[ipvp-up] private net enabled (net_id=%s)", nc.NetID())
	}
	if *relay != "" {
		if err := node.EnableRelay(*relay); err != nil {
			log.Fatalf("[ipvp-up] relay: %v", err)
		}
	}
	if *statePath != "" {
		recs, ps, err := node.LoadState(*statePath)
		if err != nil {
			log.Fatalf("[ipvp-up] state load failed for %s: %v", *statePath, err)
		}
		log.Printf("[ipvp-up] loaded state %s (records=%d peers=%d)", *statePath, recs, ps)
	}

	stop := make(chan struct{})
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		close(stop)
	}()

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
						log.Printf("[ipvp-up] periodic state save failed: %v", err)
					}
				}
			}
		}()
	}

	mc := ""
	if *mcast {
		if err := node.EnableMulticast(*mcastAddr); err != nil {
			log.Printf("[ipvp-up] ipv4 multicast warning: %v", err)
		} else {
			mc = *mcastAddr
			go node.ServeMulticast(stop)
		}
	}
	if *mcast6 {
		if err := node.EnableMulticast6(*mcast6Addr); err != nil {
			log.Printf("[ipvp-up] ipv6 multicast warning: %v", err)
		} else {
			go node.ServeMulticast6(stop)
		}
	}
	if *metrics != "" {
		go func() {
			if err := node.ServeMetrics(*metrics, stop); err != nil {
				log.Printf("[ipvp-up] metrics error: %v", err)
			}
		}()
	}
	go node.ServeRelay(stop)
	// The local bridges query this node first; "[::]:7357" is not a valid destination on macOS.
	seedPeers := append([]string{localDialAddr(node.Addr())}, splitCSV(*peers)...)
	if *dns != "" {
		go func() {
			if err := ServeDNSBridge(*dns, seedPeers, mc, *hosts, *timeout, stop, nc); err != nil {
				log.Printf("[ipvp-up] dns-bridge error: %v", err)
			}
		}()
	}
	if *proxy != "" {
		go func() {
			if err := ServePinnedProxy(*proxy, seedPeers, mc, *hosts, *timeout, stop, nc); err != nil {
				log.Printf("[ipvp-up] proxy error: %v", err)
			}
		}()
	}

	log.Printf("[ipvp-up] ready (ctrl=udp://%s dns=%s proxy=http://%s metrics=http://%s relay=%s)",
		node.Addr(), *dns, *proxy, *metrics, *relay)
	node.Serve(stop)

	if *statePath != "" {
		if err := node.SaveState(*statePath); err != nil {
			log.Printf("[ipvp-up] final state save failed: %v", err)
		} else {
			log.Printf("[ipvp-up] saved state to %s", *statePath)
		}
	}
}
