//go:build !(darwin || dragonfly || freebsd || linux || netbsd || openbsd)

package main

import "errors"

// makeFIFO is unsupported here; the tests that need a pipe skip.
func makeFIFO(string) error { return errors.ErrUnsupported }
