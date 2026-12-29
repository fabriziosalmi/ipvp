package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"sync"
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

// embedIsUp tells whether a command line the app sends is ipvp up.
func embedIsUp(argsJSON string) bool {
	var args []string
	return json.Unmarshal([]byte(argsJSON), &args) == nil && len(args) > 0 && args[0] == "up"
}

// embeddedUp is the one ipvp up an app runs in its process.
var embeddedUp struct {
	sync.Mutex
	stop chan struct{} // nil when up does not run
	done chan struct{} // closed when runUp has returned
}

var errUpRuns = errors.New("ipvp up runs already")

// embedStartUp starts ipvp up and returns once it serves, or with the error that
// kept it from starting.
func embedStartUp(args []string) error {
	embeddedUp.Lock()
	defer embeddedUp.Unlock()
	if embeddedUp.stop != nil {
		select {
		case <-embeddedUp.done:
		default:
			return errUpRuns
		}
	}
	stop, done := make(chan struct{}), make(chan struct{})
	ready, failed := make(chan struct{}), make(chan error, 1)
	go func() {
		defer close(done)
		if err := runUp(args, stop, func(*Node) { close(ready) }); err != nil {
			log.Printf("[ipvp-up] %v", err)
			failed <- err
		}
	}()
	select {
	case <-ready:
		embeddedUp.stop, embeddedUp.done = stop, done
		return nil
	case err := <-failed:
		return err
	case <-done:
		select {
		case err := <-failed:
			return err
		default:
			return errors.New("ipvp up returned before it served")
		}
	}
}

// embedStopUp stops ipvp up and returns when its ports are free and its state is
// saved. It does nothing when up does not run.
func embedStopUp() {
	embeddedUp.Lock()
	defer embeddedUp.Unlock()
	if embeddedUp.stop == nil {
		return
	}
	close(embeddedUp.stop)
	<-embeddedUp.done
	embeddedUp.stop, embeddedUp.done = nil, nil
}

// embedUpRuns tells whether ipvp up serves: false after a stop, and false once the
// control loop has ended on its own, as when iOS took the app's sockets.
func embedUpRuns() bool {
	embeddedUp.Lock()
	defer embeddedUp.Unlock()
	if embeddedUp.stop == nil {
		return false
	}
	select {
	case <-embeddedUp.done:
		return false
	default:
		return true
	}
}
