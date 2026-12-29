package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
)

// An app that links ipvp as a library (ios_export.go) has no command line and no
// home directory of its own: it passes both, and these two functions turn them
// into what the commands expect.

// embedSetup points HOME at a directory the app can write to, where the commands
// keep ~/.ipvp, and sends everything the commands print to a log file the app
// can show.
func embedSetup(home, logPath string) error {
	if home == "" {
		return errors.New("no home directory")
	}
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	if err := os.Setenv("HOME", home); err != nil {
		_ = f.Close()
		return err
	}
	os.Stdout, os.Stderr = f, f
	log.SetOutput(f)
	return nil
}

// embedCommand reads a command line the app sends as a JSON array of strings,
// for example ["up", "--mcast=false"], and returns its handler and arguments.
func embedCommand(argsJSON string) (func([]string), []string, error) {
	var args []string
	if err := json.Unmarshal([]byte(argsJSON), &args); err != nil {
		return nil, nil, err
	}
	if len(args) == 0 {
		return nil, nil, errors.New("no command")
	}
	run, ok := commands[args[0]]
	if !ok {
		return nil, nil, fmt.Errorf("unknown command %q", args[0])
	}
	return run, args[1:], nil
}
