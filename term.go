package main

import (
	"fmt"
	"os"
)

const (
	ansiReset  = "\033[0m"
	ansiBold   = "\033[1m"
	ansiDim    = "\033[2m"
	ansiRed    = "\033[31m"
	ansiGreen  = "\033[32m"
	ansiYellow = "\033[33m"
	ansiCyan   = "\033[36m"
)

// colorEnabled returns true only for interactive terminals when NO_COLOR is unset and TERM != dumb.
func colorEnabled() bool {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

func wrapANSI(code, s string) string {
	if !colorEnabled() {
		return s
	}
	return code + s + ansiReset
}

func cBold(s string) string   { return wrapANSI(ansiBold, s) }
func cDim(s string) string    { return wrapANSI(ansiDim, s) }
func cGreen(s string) string  { return wrapANSI(ansiGreen, s) }
func cYellow(s string) string { return wrapANSI(ansiYellow, s) }
func cRed(s string) string    { return wrapANSI(ansiRed, s) }
func cCyan(s string) string   { return wrapANSI(ansiCyan, s) }

func badgeOK() string   { return cGreen("[OK]  ") }
func badgeWarn() string { return cYellow("[WARN]") }
func badgeFail() string { return cRed("[FAIL]") }

func printSection(title string) {
	fmt.Println(cBold(title))
}
