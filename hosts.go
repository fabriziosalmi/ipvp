package main

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// PetnameStore caches parsed petnames in memory and hot-reloads only when file mtime/size changes.
type PetnameStore struct {
	path string

	mu      sync.RWMutex
	pm      Petnames
	modTime time.Time
	size    int64
	loaded  bool
}

func NewPetnameStore(path string) *PetnameStore {
	return &PetnameStore{
		path: path,
		pm:   make(Petnames),
	}
}

// Expand resolves alias against the cached petname map, reloading from disk only on change.
func (s *PetnameStore) Expand(name string) string {
	s.maybeReload()
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.pm.Expand(name)
}

func (s *PetnameStore) maybeReload() {
	if s == nil || s.path == "" {
		return
	}
	fi, err := os.Stat(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			s.mu.Lock()
			s.pm = make(Petnames)
			s.loaded = true
			s.modTime = time.Time{}
			s.size = 0
			s.mu.Unlock()
		}
		return
	}
	s.mu.RLock()
	unchanged := s.loaded && fi.ModTime().Equal(s.modTime) && fi.Size() == s.size
	s.mu.RUnlock()
	if unchanged {
		return
	}
	pm, err := LoadPetnames(s.path)
	if err != nil {
		return
	}
	s.mu.Lock()
	s.pm = pm
	s.modTime = fi.ModTime()
	s.size = fi.Size()
	s.loaded = true
	s.mu.Unlock()
}

// Petnames maps human-friendly local aliases (e.g. "api.casa") to full IPVP names.
type Petnames map[string]string

func DefaultHostsPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ".ipvp-hosts"
	}
	return filepath.Join(home, ".ipvp", "hosts")
}

// LoadPetnames reads a simple whitespace-separated file: "<alias> <service.zone_id>".
// Missing file returns an empty map without error.
func LoadPetnames(path string) (Petnames, error) {
	pm := make(Petnames)
	if path == "" {
		return pm, nil
	}
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return pm, nil
		}
		return nil, err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		parts := strings.Fields(line)
		if len(parts) >= 2 {
			alias := strings.ToLower(strings.TrimPrefix(parts[0], "ipvp://"))
			target := strings.ToLower(strings.TrimPrefix(parts[1], "ipvp://"))
			pm[alias] = target
		}
	}
	return pm, sc.Err()
}

func (p Petnames) Expand(name string) string {
	clean := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(name), "ipvp://"))
	if target, ok := p[clean]; ok {
		return target
	}
	return clean
}
