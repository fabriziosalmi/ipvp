package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeIDFixture(t *testing.T) (dir string, pub ed25519.PublicKey, priv ed25519.PrivateKey, nc *NetCipher) {
	t.Helper()
	dir = t.TempDir()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "root.key"), []byte(hex.EncodeToString(priv)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, NetKeySize)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "mesh.netkey"), []byte(hex.EncodeToString(raw)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if nc, err = NewNetCipher(raw); err != nil {
		t.Fatal(err)
	}
	return dir, pub, priv, nc
}

// `ipvp id --json` gives a program the identity of this machine and none of its
// secrets: not the zone key, not the net_key, not the pairing URI.
func TestIDJSONTellsTheIdentityAndNoSecret(t *testing.T) {
	dir, pub, priv, nc := writeIDFixture(t)
	r, w, _ := os.Pipe()
	orig := os.Stdout
	os.Stdout = w
	cmdID([]string{"--json", "--key", filepath.Join(dir, "root.key"), "--net-key", filepath.Join(dir, "mesh.netkey")})
	os.Stdout = orig
	_ = w.Close()
	out, _ := io.ReadAll(r)

	var got idReport
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("not one JSON object: %v\n%s", err, out)
	}
	if got.ZoneID != ZoneID(pub) || got.PublicKey != hex.EncodeToString(pub) {
		t.Fatalf("zone_id %q public_key %q, want %q %q", got.ZoneID, got.PublicKey, ZoneID(pub), hex.EncodeToString(pub))
	}
	if got.NetID == nil || *got.NetID != nc.NetID() {
		t.Fatalf("net_id %v, want %q", got.NetID, nc.NetID())
	}
	if got.Version != Version || got.Proxy == "" || got.Metrics == "" {
		t.Fatalf("version or ports missing: %+v", got)
	}
	netRaw, _ := os.ReadFile(filepath.Join(dir, "mesh.netkey"))
	for what, secret := range map[string]string{
		"zone seed":   hex.EncodeToString(priv.Seed()),
		"net_key":     strings.TrimSpace(string(netRaw)),
		"pairing URI": strings.TrimPrefix(nc.PairingURI(), "ipvp-net://"),
	} {
		if strings.Contains(string(out), secret) {
			t.Errorf("ipvp id --json prints the %s", what)
		}
	}
}

func TestIDReportRefusesAMissingOrBrokenIdentity(t *testing.T) {
	dir, _, _, _ := writeIDFixture(t)
	cfg := DefaultClientConfig()
	if _, err := buildIDReport(filepath.Join(dir, "absent.key"), "", cfg); !errors.Is(err, errNoIdentity) {
		t.Fatalf("missing key: %v, want errNoIdentity", err)
	}
	bad := filepath.Join(dir, "bad.key")
	_ = os.WriteFile(bad, []byte("abcd\n"), 0600)
	if _, err := buildIDReport(bad, "", cfg); err == nil {
		t.Fatal("a short key was accepted")
	}
	badNet := filepath.Join(dir, "bad.netkey")
	_ = os.WriteFile(badNet, []byte("00\n"), 0600)
	if _, err := buildIDReport(filepath.Join(dir, "root.key"), badNet, cfg); err == nil {
		t.Fatal("a broken net_key was accepted")
	}
	open, err := buildIDReport(filepath.Join(dir, "root.key"), "", cfg)
	if err != nil || open.NetID != nil || open.NetKeyFile != nil {
		t.Fatalf("open network: %+v %v, want no net_id", open, err)
	}
}
