package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// runningNode starts a node with its /status on a free port, as `ipvp up` (or
// the IPVP app's daemon) serves it, and returns its control and metrics addresses.
func runningNode(t *testing.T) (ctrl, metrics string) {
	t.Helper()
	n, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	metrics = freeTCPPort(t)
	stop := make(chan struct{})
	go func() { _ = n.ServeMetrics(metrics, stop) }()
	t.Cleanup(func() { close(stop); n.Close() })
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, ok := runningDaemon(metrics); ok {
			return n.Conn.LocalAddr().String(), metrics
		}
		if time.Now().After(deadline) {
			t.Fatal("the node's /status never answered")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A second `ipvp up` on the ports of a running one names it and what still works.
func TestUpNamesTheDaemonThatHoldsItsPort(t *testing.T) {
	ctrl, metrics := runningNode(t)
	_, err := NewNode(ctrl, nil)
	if err == nil {
		t.Fatal("a second node bound the same control port")
	}
	msg := upListenError(ctrl, metrics, err).Error()
	for _, want := range []string{"ipvp is already running here", ctrl, metrics, "the IPVP app or another `ipvp up`", "`ipvp ls`"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("message lacks %q:\n%s", want, msg)
		}
	}
}

// A port held by another program is named as such, with the command that finds it.
func TestUpNamesAnotherProgramOnItsPort(t *testing.T) {
	holder, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Close() }()
	ctrl := holder.LocalAddr().String()
	_, port, _ := net.SplitHostPort(ctrl)
	_, err = NewNode(ctrl, nil)
	if err == nil {
		t.Fatal("a node bound a taken port")
	}
	metrics := freeTCPPort(t)
	msg := upListenError(ctrl, metrics, err).Error()
	for _, want := range []string{"taken by another program", "no ipvp /status answers on " + metrics, "lsof -nP -iUDP:" + port} {
		if !strings.Contains(msg, want) {
			t.Fatalf("message lacks %q:\n%s", want, msg)
		}
	}
	if msg := upListenError(ctrl, "", err).Error(); !strings.Contains(msg, "no --metrics address to ask") {
		t.Fatalf("without --metrics: %s", msg)
	}
}

// Only a reply that carries uptime_seconds counts as an ipvp daemon.
func TestAnyJSONServerIsNotTakenForADaemon(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"peers": 3}`)
	}))
	defer srv.Close()
	if _, ok := runningDaemon(strings.TrimPrefix(srv.URL, "http://")); ok {
		t.Fatal("a JSON reply without uptime_seconds was taken for an ipvp daemon")
	}
	if statusURL(":7358") != "http://127.0.0.1:7358/status" || statusURL("[::]:7358") != "http://127.0.0.1:7358/status" {
		t.Fatalf("a bare or unspecified metrics address is asked on loopback: %q %q", statusURL(":7358"), statusURL("[::]:7358"))
	}
}

// Other listen errors pass through unchanged.
func TestUpPassesOtherListenErrorsThrough(t *testing.T) {
	orig := errors.New("listen udp: some other failure")
	if got := upListenError("127.0.0.1:1", "127.0.0.1:2", orig); got != orig {
		t.Fatalf("got %v", got)
	}
}

// `ipvp doctor` says a daemon already runs on its metrics address, and says nothing without one.
func TestDoctorNamesARunningDaemon(t *testing.T) {
	_, metrics := runningNode(t)
	for _, tc := range []struct {
		metrics string
		want    bool
	}{{metrics, true}, {freeTCPPort(t), false}} {
		writeDoctorHome(t, "")
		r, w, _ := os.Pipe()
		orig := os.Stdout
		os.Stdout = w
		runDoctor([]string{"--metrics", tc.metrics})
		os.Stdout = orig
		_ = w.Close()
		out, _ := io.ReadAll(r)
		if got := strings.Contains(string(out), "ipvp daemon:"); got != tc.want {
			t.Fatalf("metrics %s: daemon line shown %v, want %v:\n%s", tc.metrics, got, tc.want, out)
		}
	}
}

// The ipvp up of this binary, started on the ports of a running one, stops at once
// with an error exit and the message above.
func TestUpStopsAtOnceWhenIpvpRunsAlready(t *testing.T) {
	if args := os.Getenv("IPVP_TEST_UP_ARGS"); args != "" {
		cmdUp(strings.Split(args, " "))
		return
	}
	ctrl, metrics := runningNode(t)
	home := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestUpStopsAtOnceWhenIpvpRunsAlready$") // #nosec G204 -- the test binary itself
	cmd.Env = append(os.Environ(), "HOME="+home, "IPVP_TEST_UP_ARGS="+strings.Join([]string{
		"--ctrl", ctrl, "--metrics", metrics, "--dns=", "--proxy=", "--mcast=false",
		"--state", filepath.Join(home, "state.bin"), "--net-key=",
	}, " "))
	start := time.Now()
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 {
		t.Fatalf("ipvp up on taken ports: %v, want exit code 1:\n%s", err, out)
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Fatalf("ipvp up took %v to stop", took)
	}
	if !strings.Contains(string(out), "ipvp is already running here") {
		t.Fatalf("ipvp up did not name the running daemon:\n%s", out)
	}
}

// A program that holds the control port in IPv4 only stops a node that listens on
// every address: on macOS the dual-stack bind would succeed and IPv4 datagrams to
// the port would reach that program, not the node.
func TestANodeOnEveryAddressRefusesAPortHeldInIPv4(t *testing.T) {
	holder, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Close() }()
	port := holder.LocalAddr().(*net.UDPAddr).Port
	for _, ctrl := range []string{fmt.Sprintf(":%d", port), fmt.Sprintf("[::]:%d", port)} {
		n, err := NewNode(ctrl, nil)
		if err == nil {
			n.Close()
			t.Fatalf("NewNode(%q) started while 0.0.0.0:%d is held by another socket", ctrl, port)
		}
		if !errors.Is(err, syscall.EADDRINUSE) {
			t.Fatalf("NewNode(%q): %v, want EADDRINUSE", ctrl, err)
		}
		if msg := upListenError(ctrl, "", err).Error(); !strings.Contains(msg, "taken by another program") {
			t.Fatalf("message: %s", msg)
		}
	}
}
