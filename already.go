package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"syscall"
	"time"
)

// daemonStatus is the part of /status that tells an ipvp daemon from any other
// server: a reply without uptime_seconds is not one.
type daemonStatus struct {
	UptimeSeconds *int64 `json:"uptime_seconds"`
	Peers         int    `json:"peers"`
}

// statusURL is the /status URL of a --metrics address; a bare ":port" or an
// unspecified host is asked on the loopback address, where it also answers.
func statusURL(metrics string) string {
	host, port, err := net.SplitHostPort(metrics)
	if err != nil || port == "" {
		return ""
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port) + "/status"
}

// runningDaemon asks /status on metrics and reports the daemon that answers.
func runningDaemon(metrics string) (daemonStatus, bool) {
	url := statusURL(metrics)
	if url == "" {
		return daemonStatus{}, false
	}
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return daemonStatus{}, false
	}
	resp, err := (&http.Client{Timeout: time.Second}).Do(req)
	if err != nil {
		return daemonStatus{}, false
	}
	defer func() { _ = resp.Body.Close() }()
	var s daemonStatus
	if resp.StatusCode != http.StatusOK ||
		json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&s) != nil || s.UptimeSeconds == nil {
		return daemonStatus{}, false
	}
	return s, true
}

// upListenError is what `ipvp up` says when it cannot open its control port.
// A taken port is named with what holds it: an ipvp daemon whose /status answers
// on the same metrics address (the IPVP app or another `ipvp up`), or another
// program. Any other error is returned as it is.
func upListenError(ctrl, metrics string, err error) error {
	if !errors.Is(err, syscall.EADDRINUSE) {
		return err
	}
	if s, ok := runningDaemon(metrics); ok {
		return fmt.Errorf("ipvp is already running here: %s is taken and its /status answers on %s "+
			"(up %ds, %d peers), from the IPVP app or another `ipvp up`. `ipvp ls`, `ipvp status` and "+
			"`ipvp expose` work with it; to start this one, stop that one first or pass other ports "+
			"(--ctrl, --dns, --proxy, --metrics)", ctrl, metrics, *s.UptimeSeconds, s.Peers)
	}
	_, port, _ := net.SplitHostPort(ctrl)
	asked := "no --metrics address to ask"
	if metrics != "" {
		asked = "no ipvp /status answers on " + metrics
	}
	return fmt.Errorf("%s is taken by another program (%s): find it with `lsof -nP -iUDP:%s`, "+
		"or pass another --ctrl", ctrl, asked, port)
}

// listenControl opens the control port. On every address Go binds one dual-stack
// IPv6 socket, and macOS lets that bind succeed while another program holds the
// same port in IPv4 only: IPv4 datagrams would then reach that program. A bind of
// the IPv4 wildcard first finds such a holder; it is closed before the real bind.
func listenControl(uaddr *net.UDPAddr) (*net.UDPConn, error) {
	if uaddr.Port != 0 && (uaddr.IP == nil || uaddr.IP.IsUnspecified()) {
		probe, err := net.ListenUDP("udp4", &net.UDPAddr{Port: uaddr.Port})
		if errors.Is(err, syscall.EADDRINUSE) {
			return nil, fmt.Errorf("listen udp4 :%d: %w", uaddr.Port, err)
		}
		if err == nil {
			_ = probe.Close()
		}
	}
	return net.ListenUDP("udp", uaddr)
}
