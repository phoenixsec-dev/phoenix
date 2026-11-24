package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/phoenixsec/phoenix/internal/config"
)

// A --reissue-cert that fails, or was cut off after the certificate, does not
// stop HTTPS, and running it again repairs the files.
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
	hl := cfg.HTTPSListener
	loads := func(when string) {
		t.Helper()
		if _, err := loadHTTPSListener(hl); err != nil {
			t.Errorf("%s: %v", when, err)
		}
	}
	oldKey, err := os.ReadFile(hl.Key)
	if err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() != 0 {
		if err := os.Chmod(hl.Key, 0400); err != nil {
			t.Fatal(err)
		}
		if err := runReissueCert(cfg, sanList{"192.0.2.1"}); err == nil {
			t.Error("the key file cannot be written, but no error")
		}
		loads("failed")
		if err := os.Chmod(hl.Key, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := runReissueCert(cfg, sanList{"192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	// Back to the moment between the certificate and the key.
	newKey, err1 := os.ReadFile(hl.Key)
	newCert, err2 := os.ReadFile(hl.Cert)
	if err1 != nil || err2 != nil {
		t.Fatal(err1, err2)
	}
	if err := os.WriteFile(hl.Key, append(append(oldKey, newKey...), newCert...), 0600); err != nil {
		t.Fatal(err)
	}
	loads("cut off")
	if err := runReissueCert(cfg, sanList{"192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	loads("run again")
}
