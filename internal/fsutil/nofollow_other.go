//go:build !(darwin || dragonfly || freebsd || linux || netbsd || openbsd)

package fsutil

import "os"

// OpenNoFollow cannot refuse a link here; it opens path as it is.
func OpenNoFollow(path string) (*os.File, error) { return os.Open(path) }

// unlinkFile removes the name path. Here it is os.Remove, which also removes
// an empty directory; callers check the type first.
func unlinkFile(path string) error { return os.Remove(path) }
