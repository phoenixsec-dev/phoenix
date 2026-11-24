package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/phoenixsec/phoenix/internal/config"
)

// A --reissue-cert that stops after the certificate (here: the key file cannot
// be written) must not stop HTTPS, and running it again repairs the files.
func TestReissueCutOffKeepsHTTPS(t *testing.T) {
	dir := t.TempDir()
	if err := quietInit(t, dir); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.HTTPSListener.Enabled = true
	if err := os.Chmod(cfg.HTTPSListener.Key, 0400); err != nil {
		t.Fatal(err)
	}
	if err := runReissueCert(cfg, sanList{"192.0.2.1"}); err == nil {
		t.Skip("the key file could be written anyway (running as root)")
	}
	if _, err := loadHTTPSListener(cfg.HTTPSListener); err != nil {
		t.Errorf("after the cut-off: %v", err)
	}
	if err := os.Chmod(cfg.HTTPSListener.Key, 0600); err != nil {
		t.Fatal(err)
	}
	if err := runReissueCert(cfg, sanList{"192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := loadHTTPSListener(cfg.HTTPSListener); err != nil {
		t.Error(err)
	}
}
