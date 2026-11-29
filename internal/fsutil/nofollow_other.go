//go:build !(darwin || dragonfly || freebsd || linux || netbsd || openbsd)

package fsutil

import "os"

// OpenNoFollow cannot refuse a link here; it opens path as it is.
func OpenNoFollow(path string) (*os.File, error) { return os.Open(path) }
