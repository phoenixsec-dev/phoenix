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

// OpenRegular opens path for reading if it is a regular file, and returns
// what the open file is. This system can't refuse a link or a pipe up front.
func OpenRegular(path string) (*os.File, os.FileInfo, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err == nil && !fi.Mode().IsRegular() {
		err = errNotRegular
	}
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	return f, fi, nil
}
