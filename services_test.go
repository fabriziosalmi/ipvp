package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// A node lists the records it would hand to a new peer, grouped by the device (root
// zone) that publishes them: never a revoked, an expired or a zone-revoked one.
func TestServicesListOnlyActiveRecordsByDevice(t *testing.T) {
	n, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	now := time.Now()
	put := func(raw []byte) {
		t.Helper()
		if _, _, err := n.Cache.Put(raw, now); err != nil {
			t.Fatal(err)
		}
	}
	web, webName := signedLeaf(t, "web", 1, 300, now.Unix())
	put(web)
	gone, _ := signedLeaf(t, "gone", 1, 0, now.Unix())
	put(gone)
	old, _ := signedLeaf(t, "old", 1, 60, now.Add(-time.Hour).Unix())
	put(old)
	cut, zr, _ := delegatedRecord(t)
	put(cut)
	if _, _, err := n.Cache.PutZoneRevocation(zr); err != nil {
		t.Fatal(err)
	}
	api, _, apiName := delegatedRecord(t)
	put(api)

	rep := n.Services(now)
	if len(rep.Services) != 2 {
		t.Fatalf("want web and the delegated api only, got %+v", rep.Services)
	}
	byName := map[string]serviceView{}
	for _, s := range rep.Services {
		byName[s.Name] = s
	}
	w, a := byName[webName], byName[apiName]
	if w.Name == "" || a.Name == "" {
		t.Fatalf("missing %s or %s in %+v", webName, apiName, rep.Services)
	}
	if !strings.HasSuffix(webName, "."+w.RootZone) || w.ZoneID != w.RootZone {
		t.Fatalf("web: root_zone %s zone_id %s for %s", w.RootZone, w.ZoneID, webName)
	}
	if !strings.HasSuffix(apiName, "."+a.RootZone) || a.ZoneID == a.RootZone {
		t.Fatalf("delegated api: root_zone %s zone_id %s for %s", a.RootZone, a.ZoneID, apiName)
	}
	if w.Proto != "tls-tcp" || len(w.Endpoints) != 1 || w.Endpoints[0] != "127.0.0.1:7361" || w.ExpiresAt != now.Unix()+300 {
		t.Fatalf("web view: %+v", w)
	}
	if rep.Services[0].RootZone > rep.Services[1].RootZone {
		t.Fatalf("not sorted by device: %+v", rep.Services)
	}
}

// The list is served to this machine only: a LAN client, a foreign Host header
// (DNS rebinding) and a write are refused.
func TestServicesAreServedToThisMachineOnly(t *testing.T) {
	n, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	for _, c := range []struct {
		method, remote, host string
		want                 int
	}{
		{http.MethodGet, "127.0.0.1:50000", "127.0.0.1:7358", http.StatusOK},
		{http.MethodGet, "[::1]:50000", "[::1]:7358", http.StatusOK},
		{http.MethodGet, "[::ffff:127.0.0.1]:50000", "localhost:7358", http.StatusOK},
		{http.MethodGet, "192.168.1.9:50000", "192.168.1.2:7358", http.StatusForbidden},
		{http.MethodGet, "[fe80::1%en0]:50000", "127.0.0.1:7358", http.StatusForbidden},
		{http.MethodGet, "127.0.0.1:50000", "rebind.example:7358", http.StatusForbidden},
		{http.MethodGet, "127.0.0.1:50000", "127.0.0.1.example", http.StatusForbidden},
		{http.MethodPost, "127.0.0.1:50000", "127.0.0.1:7358", http.StatusMethodNotAllowed},
	} {
		req := httptest.NewRequest(c.method, "/services", nil)
		req.RemoteAddr, req.Host = c.remote, c.host
		rec := httptest.NewRecorder()
		n.servicesHandler(rec, req)
		if rec.Code != c.want {
			t.Errorf("%s from %s Host %s: got %d, want %d", c.method, c.remote, c.host, rec.Code, c.want)
		}
	}
}

// `ipvp ls --json` prints what the running node's GET /services answers.
func TestLsJSONPrintsTheRunningNodesServices(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	n, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	web, webName := signedLeaf(t, "web", 1, 300, time.Now().Unix())
	if _, _, err := n.Cache.Put(web, time.Now()); err != nil {
		t.Fatal(err)
	}
	addr := freeTCPPort(t)
	stop := make(chan struct{})
	defer close(stop)
	go func() { _ = n.ServeMetrics(addr, stop) }()
	waitFor(t, "metrics listener", func() bool {
		resp, err := http.Get("http://" + addr + "/status")
		if err == nil {
			_ = resp.Body.Close()
		}
		return err == nil
	})

	r, w, _ := os.Pipe()
	orig := os.Stdout
	os.Stdout = w
	cmdLs([]string{"--json", "--addr", addr})
	os.Stdout = orig
	_ = w.Close()
	out, _ := io.ReadAll(r)
	var rep servicesReport
	if err := json.Unmarshal(out, &rep); err != nil {
		t.Fatalf("ls --json printed %q: %v", out, err)
	}
	if len(rep.Services) != 1 || rep.Services[0].Name != webName {
		t.Fatalf("ls --json: %+v", rep)
	}
}
