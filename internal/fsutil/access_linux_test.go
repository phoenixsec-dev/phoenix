package fsutil

import (
	"os"
	"testing"
)

func TestCannotCreateIn(t *testing.T) {
	dir := t.TempDir()
	if CannotCreateIn(dir) {
		t.Error("a folder this account can write to")
	}
	if os.Geteuid() == 0 {
		t.Skip("root can create anywhere")
	}
	os.Chmod(dir, 0o500)
	defer os.Chmod(dir, 0o700)
	if !CannotCreateIn(dir) {
		t.Error("a folder it cannot write to")
	}
}
