package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Root and the server's own account may make a code; any other account (an
// agent's login) may not, and neither may anyone where others can write.
func TestWhoMayMakeAPasskeyCode(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	me := os.Geteuid()
	if _, err := mayMakeCode(dir, me); err != nil {
		t.Fatalf("the folder's owner: %v", err)
	}
	if _, err := mayMakeCode(dir, 0); err != nil {
		t.Fatalf("root: %v", err)
	}
	if _, err := mayMakeCode(dir, me+4242); err == nil || !strings.Contains(err.Error(), "only root or the account Phoenix runs as") {
		t.Fatalf("another account: %v", err)
	}
	open := filepath.Join(dir, "open")
	if err := os.Mkdir(open, 0777); err != nil {
		t.Fatal(err)
	}
	os.Chmod(open, 0777) // past the umask
	if _, err := mayMakeCode(open, me); err == nil {
		t.Fatal("a folder others can write")
	}
}
