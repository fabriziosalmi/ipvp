//go:build ios

package main

// The entry points of the iOS app, which links this package as a static library
// (go build -buildmode=c-archive) and calls these instead of main. A command
// that fails with log.Fatal ends the app as it ends the CLI, so the app checks
// what it passes first.

import "C"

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

// IpvpStart starts a command that runs until the app ends, such as ["up", ...],
// and returns at once, with the same codes as IpvpRun.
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
	go run(args)
	return 0
}
