package main

import (
	"github.com/phoenixsec/phoenix/internal/config"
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

// A config the server would refuse never gets a code written over one of its
// files: here the store is named like the code file.
func TestPasskeyCodeRefusesACollidingConfig(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	store := filepath.Join(dir, "dashboard-passkey-code.json")
	if err := os.WriteFile(store, []byte("synthetic store bytes"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Store.Path, cfg.Store.MasterKey = store, filepath.Join(dir, "master.key")
	cfg.ACL.Path, cfg.Audit.Path = filepath.Join(dir, "acl.json"), filepath.Join(dir, "audit.log")
	if err := runPasskeyCode(cfg); err == nil {
		t.Fatal("a code was made over the store")
	}
	if b, _ := os.ReadFile(store); string(b) != "synthetic store bytes" {
		t.Fatal("the store was overwritten")
	}
}
