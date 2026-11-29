//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package main

import "syscall"

// makeFIFO makes a named pipe, where the system has them (Solaris's syscall
// package has no Mkfifo).
func makeFIFO(path string) error { return syscall.Mkfifo(path, 0600) }
