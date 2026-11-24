//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package fsutil

import (
	"os"
	"syscall"
	"testing"
)

func TestTrustedOwner(t *testing.T) {
	defer func() { geteuid = os.Geteuid }()
	fi, err := os.Stat(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	uid := int(fi.Sys().(*syscall.Stat_t).Uid)
	if !TrustedOwner(fi) {
		t.Error("our own file")
	}
	geteuid = func() int { return uid + 1 }
	if TrustedOwner(fi) != (uid == 0) {
		t.Error("another account's file")
	}
	if fi, err = os.Stat("/"); err == nil && fi.Sys().(*syscall.Stat_t).Uid == 0 && !TrustedOwner(fi) {
		t.Error("root's file")
	}
}
