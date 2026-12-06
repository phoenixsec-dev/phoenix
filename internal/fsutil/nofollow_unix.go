//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package fsutil

import (
	"os"
	"syscall"
)

// OpenNoFollow opens path for reading, refusing a link in its last part: what is
// checked once it is open is what is read. A link fails with ELOOP.
func OpenNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
}

// unlinkFile removes the name path, never a directory: unlink fails on one,
// where os.Remove would fall back to rmdir.
func unlinkFile(path string) error { return syscall.Unlink(path) }

// OpenRegular opens path for reading if it is a regular file, never through a
// link in its last part and never waiting on a pipe, and returns what the open
// file itself is: checks made on that are checks on what is read.
func OpenRegular(path string) (*os.File, os.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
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
