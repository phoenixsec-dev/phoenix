package main

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/phoenixsec/phoenix/internal/acl"
	"github.com/phoenixsec/phoenix/internal/api"
	"github.com/phoenixsec/phoenix/internal/config"
	"github.com/phoenixsec/phoenix/internal/settings"
)

// eff is what the server has in force: the config with the switches.
func eff(cfg *config.Config, sw *settings.Store) config.AccessRequestsSettings {
	srv := api.NewServer(nil, nil, nil, "")
	srv.SetAccessRequests(cfg.AccessRequestsSettings())
	srv.SetSettings(sw, nil)
	return srv.AccessRequestSettings()
}

// The startup log says what is in force, not just what the config says, and
// warns once when anything could send the notify token over plain http.
func TestStartupLogFollowsSwitches(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)
	for _, on := range []bool{true, false} {
		cfg := config.DefaultConfig()
		cfg.Dashboard = config.DashboardConfig{Enabled: true, Reveal: on}
		cfg.AccessRequests = config.NewInstallAccessRequests()
		cfg.AccessRequests.Enabled = on
		cfg.AccessRequests.NotifyURL, cfg.AccessRequests.NotifyTokenRef = "http://ntfy.example.net/fake-topic", "phoenix://a/fake"
		a := acl.NewFromConfig(&acl.ACLConfig{Agents: map[string]acl.Agent{}})
		sw := settings.Open(filepath.Join(t.TempDir(), "s.json"))
		print := func() string {
			buf.Reset()
			logSwitches(sw)
			logAccessRequests(cfg, a, sw, eff(cfg, sw))
			logNotifyToken(cfg)
			logReveal(cfg, sw, false)
			return buf.String()
		}
		if out := print(); strings.Count(out, "notify token crosses") != 1 || strings.Contains(out, "Settings page") || strings.Contains(out, "fake-topic") {
			t.Errorf("on %v:\n%s", on, out)
		}
		for _, s := range []settings.Switch{settings.Requests, settings.RequestAlerts, settings.Reveal, settings.CLIApprovers, settings.SealedOnly} {
			if err := sw.Set(s, false); err != nil {
				t.Fatal(err)
			}
		}
		if out := print(); on && (strings.Contains(out, "requests: enabled") || strings.Contains(out, "notifications: on") || strings.Contains(out, "secrets is ON") || !strings.Contains(out, "approvers=0, sealed=true") ||
			strings.Count(out, "Settings page") < 3) {
			t.Errorf("switched off:\n%s", out)
		}
	}
}
