package main

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestTheAppsCommandLineIsReadAsJSON(t *testing.T) {
	run, args, err := embedCommand(`["init","--dir","/x/.ipvp","--private"]`)
	if err != nil {
		t.Fatal(err)
	}
	if reflect.ValueOf(run).Pointer() != reflect.ValueOf(cmdInit).Pointer() {
		t.Fatal("init does not run cmdInit")
	}
	if want := []string{"--dir", "/x/.ipvp", "--private"}; !reflect.DeepEqual(args, want) {
		t.Fatalf("args = %q, want %q", args, want)
	}
	if !embedIsUp(`["up","--mcast=false"]`) {
		t.Error("up is not read as up")
	}
	for _, other := range []string{`["init","up"]`, `[]`, `"up"`, `["up"`, ``} {
		if embedIsUp(other) {
			t.Errorf("%q is read as up", other)
		}
	}
	for _, bad := range []string{``, `"up"`, `[]`, `["no-such-command"]`, `[1]`, `["up"`} {
		if run, _, err := embedCommand(bad); err == nil || run != nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestTheAppsHomeAndLogAreSetUp(t *testing.T) {
	stdout, stderr, logw := os.Stdout, os.Stderr, log.Writer()
	t.Cleanup(func() { os.Stdout, os.Stderr = stdout, stderr; log.SetOutput(logw) })
	t.Setenv("HOME", "/nonexistent")
	dir := t.TempDir()
	logPath := filepath.Join(dir, "ipvp.log")

	if err := embedSetup("", logPath); err == nil {
		t.Fatal("an empty home was accepted")
	}
	if err := embedSetup(dir, filepath.Join(dir, "missing", "ipvp.log")); err == nil {
		t.Fatal("a log in a missing directory was accepted")
	}
	if os.Stdout != stdout || os.Getenv("HOME") != "/nonexistent" {
		t.Fatal("a failed setup changed the process")
	}

	if err := embedSetup(dir, logPath); err != nil {
		t.Fatal(err)
	}
	fmt.Println("printed")
	fmt.Fprintln(os.Stderr, "warned")
	log.Print("logged")
	if got := os.Getenv("HOME"); got != dir {
		t.Fatalf("HOME = %q, want %q", got, dir)
	}
	if d := defaultIPVPDir(); d != filepath.Join(dir, ".ipvp") {
		t.Fatalf("the commands keep their files in %q", d)
	}
	os.Stdout, os.Stderr = stdout, stderr
	log.SetOutput(logw)

	b, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"printed", "warned", "logged"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("the log has no %q:\n%s", want, b)
		}
	}
	if fi, _ := os.Stat(logPath); fi.Mode().Perm() != 0o600 {
		t.Errorf("the log is %v, want 0600", fi.Mode().Perm())
	}
}
