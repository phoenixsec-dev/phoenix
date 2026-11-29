//go:build !(darwin || dragonfly || freebsd || linux || netbsd || openbsd)

package fsutil

import (
	"errors"
	"os"
)

// OpenNoFollow cannot refuse a link here; it opens path as it is.
func OpenNoFollow(path string) (*os.File, error) { return os.Open(path) }

// unlinkFile cannot promise here to leave a directory alone (os.Remove falls
// back to rmdir), so it removes nothing. Locking does not work here either, so
// the server never sweeps.
func unlinkFile(string) error { return errors.ErrUnsupported }
