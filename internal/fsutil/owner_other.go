//go:build !(darwin || dragonfly || freebsd || linux || netbsd || openbsd)

package fsutil

import "os"

// owner is not available on this system.
func owner(string) (uid, gid int, ok bool) { return 0, 0, false }

// TrustedOwner cannot tell on this system; permissions are all there is.
func TrustedOwner(os.FileInfo) bool { return true }

// Owned cannot tell on this system.
func Owned(os.FileInfo) bool { return true }

// OwnerOf is not available on this system.
func OwnerOf(string) (uid, gid int, ok bool) { return 0, 0, false }
