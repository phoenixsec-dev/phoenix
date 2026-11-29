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
