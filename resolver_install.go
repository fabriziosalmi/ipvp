package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
)

// ResolverConfig describes the OS-specific local DNS resolver drop-in for *.ipvp.
type ResolverConfig struct {
	OS      string
	Path    string
	Content string
}

// BuildResolverConfig returns the exact OS drop-in file path and content for directing *.ipvp to listenAddr.
func BuildResolverConfig(goos, listenAddr string) (ResolverConfig, error) {
	host, portStr, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return ResolverConfig{}, fmt.Errorf("invalid listen addr %q: %w", listenAddr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return ResolverConfig{}, fmt.Errorf("invalid port %q", portStr)
	}
	if host == "" || host == "0.0.0.0" {
		host = "127.0.0.1"
	} else if host == "::" {
		host = "::1"
	}
	switch goos {
	case "darwin":
		return ResolverConfig{
			OS:      goos,
			Path:    "/etc/resolver/ipvp",
			Content: fmt.Sprintf("# Managed by ipvp install-resolver\nnameserver %s\nport %d\n", host, port),
		}, nil
	case "linux":
		return ResolverConfig{
			OS:   goos,
			Path: "/etc/systemd/resolved.conf.d/ipvp.conf",
			Content: fmt.Sprintf("# Managed by ipvp install-resolver\n[Resolve]\nDNS=%s:%d\nDomains=~ipvp\n",
				host, port),
		}, nil
	default:
		return ResolverConfig{}, fmt.Errorf("unsupported OS for automatic resolver config: %s", goos)
	}
}

// ApplyResolverConfig writes cfg to its target path (or overridePath when testing).
func ApplyResolverConfig(cfg ResolverConfig, overridePath string) error {
	target := cfg.Path
	if overridePath != "" {
		target = overridePath
	}
	if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil { // #nosec G301 -- /etc/resolver must be traversable by system DNS daemon.
		return err
	}
	return os.WriteFile(target, []byte(cfg.Content), 0644) // #nosec G306 -- OS resolver drop-in must be world-readable.
}

// RevertResolverConfig removes the managed resolver drop-in file (idempotent if already absent).
func RevertResolverConfig(cfg ResolverConfig, overridePath string) error {
	target := cfg.Path
	if overridePath != "" {
		target = overridePath
	}
	if err := os.Remove(target); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func currentResolverOS() string {
	return runtime.GOOS
}
