//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package fsutil

import "syscall"

// RemoveEmptyDir removes path only if it is an empty folder. Unlike os.Remove it
// never unlinks a file that was put in the folder's place.
func RemoveEmptyDir(path string) error { return syscall.Rmdir(path) }
