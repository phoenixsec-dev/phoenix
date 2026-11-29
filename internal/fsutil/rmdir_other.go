//go:build !(darwin || dragonfly || freebsd || linux || netbsd || openbsd)

package fsutil

import (
	"errors"
	"os"
)

// RemoveEmptyDir removes path only if it is an empty folder. Here that is
// checked first, so a file put in its place just then could still go.
func RemoveEmptyDir(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return errors.New("not a folder")
	}
	return os.Remove(path)
}
