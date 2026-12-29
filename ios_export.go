//go:build ios

package main

// The entry points of the iOS app, which links this package as a static library
// (go build -buildmode=c-archive) and calls these instead of main. A command
// that fails with log.Fatal ends the app as it ends the CLI, so the app checks
// what it passes first.

import "C"

import "errors"

// IpvpRun runs one command, for example ["init", "--private"], to its end.
// It returns 0 when the command ran, 1 when home or the log cannot be set up,
// 2 when the command line cannot be read.
//
//export IpvpRun
func IpvpRun(home, logPath, argsJSON *C.char) C.int {
	if embedSetup(C.GoString(home), C.GoString(logPath)) != nil {
		return 1
	}
	run, args, err := embedCommand(C.GoString(argsJSON))
	if err != nil {
		return 2
	}
	run(args)
	return 0
}

// IpvpStart starts ipvp up (["up", ...]) and returns once it serves; any other
// command it starts and returns at once. Codes as IpvpRun, and 3 when up runs
// already, 4 when up could not start (the reason is in the log).
//
//export IpvpStart
func IpvpStart(home, logPath, argsJSON *C.char) C.int {
	if embedSetup(C.GoString(home), C.GoString(logPath)) != nil {
		return 1
	}
	run, args, err := embedCommand(C.GoString(argsJSON))
	if err != nil {
		return 2
	}
	if !embedIsUp(C.GoString(argsJSON)) {
		go run(args)
		return 0
	}
	switch err := embedStartUp(args); {
	case err == nil:
		return 0
	case errors.Is(err, errUpRuns):
		return 3
	default:
		return 4
	}
}

// IpvpStop stops ipvp up and returns when its ports are free, so that IpvpStart
// can bind them again: the app calls it when it goes to the background.
//
//export IpvpStop
func IpvpStop() {
	embedStopUp()
}

// IpvpRunning returns 1 while ipvp up serves and 0 otherwise, also after its
// control loop ended on its own.
//
//export IpvpRunning
func IpvpRunning() C.int {
	if embedUpRuns() {
		return 1
	}
	return 0
}
