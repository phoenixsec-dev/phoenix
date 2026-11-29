//go:build !linux

// Command phoenix-local is Phoenix's per-machine service. It runs on Linux only.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "phoenix-local runs on Linux only; use a token on this system")
	os.Exit(1)
}
