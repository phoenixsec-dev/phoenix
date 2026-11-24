package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A config file that was named must exist: without it the server would run on
// defaults and look like a fresh install.
func TestNamedConfigMustExist(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "typo.json")
	there := filepath.Join(dir, "config.json")
	if err := os.WriteFile(there, []byte(`{"server":{"listen":"127.0.0.1:1234"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	dangling := filepath.Join(dir, "link.json")
	if err := os.Symlink(missing, dangling); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct{ flag, env, wantErr string }{
		{missing, "", "--config"},
		{dangling, "", "--config"},
		{"", missing, "PHOENIX_CONFIG"},
		{missing, there, "--config"}, // the flag wins, so it is the one that counts
		{there, "", ""},
		{"", there, ""},
		{there, missing, ""},
	} {
		t.Setenv("PHOENIX_CONFIG", tc.env)
		cfg, err := loadConfig(tc.flag)
		if tc.wantErr == "" {
			if err != nil || cfg.Server.Listen != "127.0.0.1:1234" {
				t.Errorf("%+v: err = %v, want the file loaded", tc, err)
			}
		} else if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%+v: err = %v, want one naming %s", tc, err, tc.wantErr)
		}
	}

	// Nothing named: defaults, as always, when the usual file is not there.
	t.Setenv("PHOENIX_CONFIG", "")
	if _, err := os.Stat("/data/config.json"); err != nil {
		if _, err := loadConfig(""); err != nil {
			t.Errorf("no config named: %v", err)
		}
	}
}
