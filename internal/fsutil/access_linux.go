package fsutil

import (
	"errors"
	"syscall"
)

// CannotCreateIn reports whether the system says this account may not make
// anything in dir, whatever its mode bits and access lists look like.
func CannotCreateIn(dir string) bool {
	err := syscall.Access(dir, 2) // W_OK
	return errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EROFS)
}
