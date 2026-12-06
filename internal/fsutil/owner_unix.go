//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package fsutil

import (
	"os"
	"syscall"
)

// owner returns the user and group a file belongs to, if it exists. Not through
// a symlink: what it points at may be anyone's.
func owner(path string) (uid, gid int, ok bool) {
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 {
		return 0, 0, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return int(st.Uid), int(st.Gid), true
}

var geteuid = os.Geteuid // test seam

// TrustedOwner reports whether a file is this account's or root's, so that no
// other account chose what is in it.
func TrustedOwner(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && (st.Uid == 0 || Owned(fi))
}

// Owned reports whether a file is this account's.
func Owned(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == geteuid()
}

// OwnerOf returns the user and group a file or folder belongs to. Not through
// a symlink.
func OwnerOf(path string) (uid, gid int, ok bool) { return owner(path) }
