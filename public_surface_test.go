package main

import (
	"os"
	"path/filepath"
	"testing"
)

// writeDoctorHome creates $HOME/.ipvp/config pointing doctor at ephemeral ports
// and at the given net_key file, and returns the .ipvp directory.
func writeDoctorHome(t *testing.T, netKeyPath string) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir := filepath.Join(home, ".ipvp")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := "ctrl = 127.0.0.1:0\ndns = 127.0.0.1:0\nproxy = 127.0.0.1:0\nmetrics = 127.0.0.1:0\n" +
		"net_key = " + netKeyPath + "\nstate = " + filepath.Join(dir, "state.bin") + "\n"
	if err := os.WriteFile(filepath.Join(dir, "config"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// doctor with no flags must check the net_key and state that `ipvp init` wrote
// into ~/.ipvp/config, the same files `ipvp up` will load.
func TestDoctorReadsConfigWrittenByInit(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "corrupt.netkey")
	if err := os.WriteFile(bad, []byte("not-a-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeDoctorHome(t, bad)
	if runDoctor(nil) {
		t.Fatal("doctor passed although the configured net_key is corrupt")
	}

	nk := filepath.Join(dir, "good.netkey")
	cmdNetKey([]string{"--out", nk})
	ipvpDir := writeDoctorHome(t, nk)
	if !runDoctor(nil) {
		t.Fatal("doctor failed with a valid configured net_key and no state file")
	}

	if err := os.WriteFile(filepath.Join(ipvpDir, "state.bin"), []byte("xx"), 0o600); err != nil {
		t.Fatal(err)
	}
	if runDoctor(nil) {
		t.Fatal("doctor passed although the configured state file is corrupt")
	}

	// An explicit flag still wins over the config.
	if !runDoctor([]string{"--state", filepath.Join(dir, "absent.bin")}) {
		t.Fatal("explicit --state did not override the configured state path")
	}
}

// serve-demo --mcast must not bind its control plane to loopback by default:
// a loopback socket cannot send the multicast beacon and LAN peers would learn 127.0.0.1.
func TestServeDemoCtrlAddrWithMulticast(t *testing.T) {
	cases := []struct {
		ctrl     string
		explicit bool
		mcast    bool
		want     string
	}{
		{"127.0.0.1:0", false, false, "127.0.0.1:0"},
		{"127.0.0.1:0", false, true, ":0"},
		{"127.0.0.1:0", true, true, "127.0.0.1:0"},
		{"[::1]:9000", true, true, "[::1]:9000"},
	}
	for _, c := range cases {
		if got := demoCtrlAddr(c.ctrl, c.explicit, c.mcast); got != c.want {
			t.Fatalf("demoCtrlAddr(%q, explicit=%v, mcast=%v) = %q, want %q", c.ctrl, c.explicit, c.mcast, got, c.want)
		}
	}
}
