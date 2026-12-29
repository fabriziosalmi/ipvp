package main

import (
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type upPorts struct{ ctrl, metrics, proxy string }

func upArgs(t *testing.T, dir string) ([]string, upPorts) {
	t.Helper()
	p := upPorts{freeUDPPort(t), freeTCPPort(t), freeTCPPort(t)}
	return []string{
		"--ctrl", p.ctrl, "--metrics", p.metrics, "--proxy", p.proxy, "--dns=",
		"--mcast=false", "--mcast6=false", "--net-key=",
		"--state", filepath.Join(dir, "state.bin"), "--hosts", filepath.Join(dir, "hosts"),
	}, p
}

func statusAnswers(addr string) bool {
	c := http.Client{Timeout: time.Second}
	resp, err := c.Get("http://" + addr + "/status")
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// portsAreFree binds the three ports of up and lets them go again.
func portsAreFree(t *testing.T, p upPorts) {
	t.Helper()
	for _, a := range []string{p.metrics, p.proxy} {
		ln, err := net.Listen("tcp", a)
		if err != nil {
			t.Fatalf("tcp %s is still taken: %v", a, err)
		}
		_ = ln.Close()
	}
	pc, err := net.ListenPacket("udp", p.ctrl)
	if err != nil {
		t.Fatalf("udp %s is still taken: %v", p.ctrl, err)
	}
	_ = pc.Close()
}

// An app stops ipvp up when it goes to the background and starts it again on the
// same ports when it comes back.
func TestUpStopsAndStartsAgainOnTheSamePorts(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	args, p := upArgs(t, dir)

	for round := 1; round <= 2; round++ {
		if err := embedStartUp(args); err != nil {
			t.Fatalf("round %d: start: %v", round, err)
		}
		if !embedUpRuns() || !statusAnswers(p.metrics) {
			t.Fatalf("round %d: up does not serve after a start", round)
		}
		if err := embedStartUp(args); !errors.Is(err, errUpRuns) {
			t.Fatalf("round %d: a second start got %v, want %v", round, err, errUpRuns)
		}
		embedStopUp()
		if embedUpRuns() {
			t.Fatalf("round %d: up still runs after a stop", round)
		}
		portsAreFree(t, p)
		if _, err := os.Stat(filepath.Join(dir, "state.bin")); err != nil {
			t.Fatalf("round %d: no state saved at the stop: %v", round, err)
		}
	}
	embedStopUp() // a stop when up does not run does nothing
}

// When the control socket fails under it, as iOS does to a suspended app, up ends
// all of itself and says so, instead of leaving its bridges on their ports.
func TestUpEndsWhenItsControlSocketFails(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	args, p := upArgs(t, dir)
	nodes := make(chan *Node, 1)
	done := make(chan error, 1)
	stop := make(chan struct{})
	defer close(stop)
	go func() { done <- runUp(args, stop, func(n *Node) { nodes <- n }) }()

	n := <-nodes
	if !statusAnswers(p.metrics) {
		t.Fatal("up does not serve")
	}
	_ = n.Conn.Close()
	select {
	case err := <-done:
		if !errors.Is(err, errControlLoopEnded) {
			t.Fatalf("up returned %v, want %v", err, errControlLoopEnded)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("up did not end when its control socket failed")
	}
	portsAreFree(t, p)
}

// A start that cannot succeed returns its reason; it does not end the process.
func TestUpReturnsWhyItCannotStart(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	args, _ := upArgs(t, dir)
	args = append(args, "--net-key", filepath.Join(dir, "missing.netkey"))
	if err := embedStartUp(args); err == nil {
		embedStopUp()
		t.Fatal("up started without its net key")
	}
	if embedUpRuns() {
		t.Fatal("up runs after a failed start")
	}
}
