package settings

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/phoenixsec/phoenix/internal/config"
)

// loadConfig is a config file with this content, loaded.
func loadConfig(t *testing.T, content string) *config.Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("%v\n%s", err, content)
	}
	return cfg
}

// feature finds a feature by name.
func feature(t *testing.T, l List, name string) Feature {
	t.Helper()
	for _, g := range l.Groups {
		for _, f := range g.Features {
			if f.Name == name {
				return f
			}
		}
	}
	t.Fatalf("no feature %q", name)
	return Feature{}
}

// noSwitches is a store with nothing switched off.
func noSwitches(t *testing.T) *Store {
	return Open(filepath.Join(t.TempDir(), "dashboard-settings.json"))
}

// Doing what the page says, to the letter, gives a config the server accepts,
// and for a setting that is on or off the list then says the opposite.
func TestConfigLinesDoWhatTheySay(t *testing.T) {
	// Values, and settings that also need something their Why names.
	alsoNeed := map[string]bool{"Always as an answer": true, "How long a request waits": true, "Usual length of access": true,
		"Plain HTTP": true}
	const hash = "$2a$10$fakefakefakefakefakefakefakefakefakefakefakefakefakefakefa"
	for name, content := range map[string]string{
		"empty":               `{}`,
		"empty blocks":        `{"dashboard": {}, "access_requests": {}, "store": {"path": "/s", "master_key": "/k"}, "session": {}, "https_listener": {}, "ssh_ca": {}}`,
		"null blocks":         `{"dashboard": null, "access_requests": null, "session": null, "ssh_ca": null, "https_listener": null, "policy": null}`,
		"null file":           `null`,
		"a dotted name":       `{"session.enabled": true}`,
		"unusable companions": `{"session": {"roles": {}}, "ssh_ca": {"enabled": false, "hosts": {}}, "https_listener": {"enabled": false, "listen": "", "cert": ""}, "dashboard": {"password_hash": ""}, "access_requests": {"enabled": true}}`,
		"null companions":     `{"session": {"enabled": false, "roles": null}, "ssh_ca": {"hosts": null}, "access_requests": {"enabled": true}}`,
		"an empty name":       `{"": {"session": {"enabled": false}}}`,
		"broken companions":   `{"session": {"enabled": false, "roles": {"dev": {}}}, "ssh_ca": {"enabled": false, "hosts": {"dev": {}}}, "dashboard": {"password_hash": "not-a-hash"}, "access_requests": {"enabled": true}}`,
		"as --init writes it": func() string {
			cfg := config.DefaultConfig()
			cfg.Dashboard, cfg.AccessRequests = config.DashboardConfig{Enabled: true, PasswordHash: hash}, config.NewInstallAccessRequests()
			b, _ := json.MarshalIndent(cfg, "", "  ")
			return string(b)
		}(),
		"example": func() string {
			cfg := config.ExampleConfig()
			cfg.Dashboard.Enabled, cfg.Dashboard.PasswordHash = true, hash
			b, _ := json.MarshalIndent(cfg, "", "  ")
			return string(b)
		}(),
		"everything": `{"dashboard": {"enabled": true, "password_hash": "` + hash + `", "reveal": true, "notify_on_reveal": false, "trusted_proxies": ["127.0.0.1"]},
			"access_requests": {"enabled": true, "deny_paths": ["a/**"], "approvers": ["x"], "notify_url": "https://ntfy.example.net/t",
			"notify_dashboard_url": "https://p.example.net", "notify_token_ref": "phoenix://a/b", "require_sealed": false},
			"session": {"enabled": true, "roles": {"dev": {"namespaces": ["dev/**"], "bootstrap_trust": ["bearer"]}}},
			"policy": {"path": "/p.json"}, "audit": {"path": "/a.log", "rotate_mb": -1}, "https_listener": {"enabled": true, "listen": "127.0.0.1:1", "cert": "/c", "key": "/k"}}`,
		"1password": `{"store": {"backend": "1password"}, "onepassword": {"vault": "V", "cache_ttl": "0s"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			if err := loadConfig(t, content).Validate(); err != nil {
				t.Fatal(err)
			}
			before := Features(loadConfig(t, content), noSwitches(t), "config.json")
			for _, g := range before.Groups {
				for _, f := range g.Features {
					if f.From == "" || f.What == "" || (!f.On && f.Why == "" && f.How == "" && f.Switch == "") {
						t.Errorf("%s: says too little: %+v", f.Name, f)
					}
					if f.Switch != "" && f.Line != "" {
						t.Errorf("%s: both a switch and a line", f.Name)
					}
					if f.Switch == "" && f.How == "" && f.On && !strings.Contains(f.Why, "No switch: ") && !f.PerBrowser {
						t.Errorf("%s: no switch, and no word why", f.Name)
					}
					if f.Line == "" {
						continue
					}
					// Every line shown is one the server accepts, done to the letter.
					edited, ok := applyEdit(loadConfig(t, content).Raw(), f)
					if !ok {
						t.Errorf("%s: can't do %q", f.Name, f.How)
						continue
					}
					cfg := loadConfig(t, strings.Replace(string(edited), "<from phoenix-server --hash-password>", hash, 1))
					// (A fixture whose certificate is made up is not checked: see checkEdits.)
					if err := cfg.Validate(); err != nil && refused([]byte(content), "config.json", nil) == "" {
						t.Errorf("%s: after %s %s: %v", f.Name, f.How, f.Line, err)
					}
					// A line for the row's own setting turns it the other way.
					_, own, _ := strings.Cut(f.Key, ".")
					if !strings.HasPrefix(f.Line, `"`+own+`"`) && !strings.Contains(f.Line, `{"`+own+`"`) {
						continue
					}
					after := feature(t, Features(cfg, noSwitches(t), "config.json"), f.Name)
					blocked := strings.Contains(f.Why, "Access requests are off") || strings.Contains(f.Why, "The dashboard is off") || strings.Contains(f.Why, "notify_url")
					if after.On == f.On && !blocked && !alsoNeed[f.Name] {
						t.Errorf("%s stays %v after %s", f.Name, f.On, f.Line)
					}
					if after.From != FromConfig && !blocked {
						t.Errorf("%s: from %q after the change", f.Name, after.From)
					}
				}
			}
		})
	}

	// The same in a block spelled otherwise, and for a certificate that doesn't
	// load: no line, the setting named, never what was typed there.
	odd := `{"SESSION": {"enabled": false, "roles": {}, "ttl": "fake-typed-value"}, "https_listener": {"enabled": false, "listen": "127.0.0.1:1", "cert": "/nonexistent/c", "key": "/nonexistent/k"}, "store": {"path": "/s", "master_key": "/k"}}`
	ol := Features(loadConfig(t, odd), noSwitches(t), "")
	for name, want := range map[string]string{"Agent sessions and roles": "session.ttl", "HTTPS": "https_listener.cert"} {
		if f := feature(t, ol, name); f.Line != "" || !strings.Contains(f.How, want) {
			t.Errorf("%s: %q %q", name, f.How, f.Line)
		}
	}
	if b, _ := json.Marshal(ol); strings.Contains(string(b), "fake-typed-value") {
		t.Error("the list repeats a value typed in the file")
	}

	// Where something else in the block would stop the server, the row says so
	// instead of giving a line.
	broken := `{"session": {"enabled": false, "ttl": "soon"}, "dashboard": {"session_ttl": "soon"}, "access_requests": {"enabled": true}, "ssh_ca": {"key_path": "/a.log"}, "audit": {"path": "/a.log"}, "store": {"path": "/s", "master_key": "/k"}}`
	l := Features(loadConfig(t, broken), noSwitches(t), "")
	for _, name := range []string{"Agent sessions and roles", "Dashboard", "SSH logins"} {
		if f := feature(t, l, name); f.Line != "" || !strings.HasPrefix(f.How, "First fix") {
			t.Errorf("%s: %q %q", name, f.How, f.Line)
		}
	}
}

// Every switch moves its feature to the safe side and back, and only where the
// config allows it; nothing saved shows without the config.
func TestConfigAllowsPageSwitchesWithin(t *testing.T) {
	const all = `{"dashboard": {"enabled": true, "reveal": true, "trusted_proxies": ["127.0.0.1"]},
		"access_requests": {"enabled": true, "require_sealed": false, "bind_source_ip": false, "approvers": ["x"], "notify_url": "https://ntfy.example.net/t",
		"notify_include_paths": true, "notify_dashboard_url": "https://p.example.net"},
		"session": {"enabled": true, "roles": {"dev": {"namespaces": ["dev/**"], "bootstrap_trust": ["bearer"]}}},
		"ssh_ca": {"enabled": true, "hosts": {"a": {"address": "192.0.2.1"}}},
		"permission_changes": {"self_widen": "live"}}`
	names := map[Switch]string{LiveChanges: "Changes by agents apply at once", SelfWidenLive: "Agents give themselves more at once", PermissionAlerts: "Permission change alerts",
		Reveal: "Show and copy secrets", FindSecrets: "Find secrets", ChangeSecrets: "Add and change secrets",
		Requests: "Access requests", Always: "Always as an answer", CLIApprovers: "Answering from the command line",
		UseWithoutSeeing: "Agents use secrets without seeing them",
		SealedOnly:       "Sealed delivery only", SameMachine: "Same machine only",
		RequestAlerts: "Request alerts", RevealAlerts: "Look alerts", ChangeAlerts: "Settings alerts", AlertNames: "Secret names in request alerts", AlertLink: "Link in alerts",
		Sessions: "Agent sessions and roles", SSHLogins: "SSH logins", LocalService: "Local service", TrustProxies: "Reverse proxies",
		PasskeyFallback: "Password instead of a passkey"}
	// PasskeysRequired is never on the page: only adding a passkey sets it.
	if len(names) != len(known)-1 {
		t.Fatal("a switch is missing here")
	}
	if _, ok := Features(loadConfig(t, all), noSwitches(t), "").Find(PasskeysRequired); ok {
		t.Error("the page can switch passkeys_required")
	}
	for sw, name := range names {
		st := noSwitches(t)
		start := feature(t, Features(loadConfig(t, all), st, ""), name)
		if start.On == SafeOn(sw) || start.Switch != sw || start.SwitchOn != start.On {
			t.Errorf("%s, allowed: %+v", name, start)
		}
		if err := st.Set(sw, SafeOn(sw)); err != nil {
			t.Fatal(err)
		}
		moved := feature(t, Features(loadConfig(t, all), st, ""), name)
		if moved.On != SafeOn(sw) || moved.SwitchOn != moved.On || moved.From != FromPage {
			t.Errorf("%s, switched: %+v", name, moved)
		}
		// Without the config there is nothing to switch, whatever is saved.
		if _, ok := Features(loadConfig(t, `{}`), st, "").Find(sw); ok && sw != LocalService && sw != LiveChanges && sw != SealedOnly && sw != SameMachine && sw != UseWithoutSeeing {
			t.Errorf("%s can be switched without the config", sw)
		}
	}
	// A protection the config asks for has no switch: the page can't loosen it.
	st := noSwitches(t)
	if f := feature(t, Features(loadConfig(t, `{"access_requests": {"enabled": true}}`), st, ""), "Sealed delivery only"); !f.On || f.Switch != "" {
		t.Errorf("sealed from the config: %+v", f)
	}
	// Approvers can still say no while requests are off, so their switch stays.
	if f := feature(t, Features(loadConfig(t, `{"access_requests": {"enabled": false, "approvers": ["x"]}}`), st, ""), "Answering from the command line"); f.Switch != CLIApprovers || !f.On {
		t.Errorf("approvers with requests off: %+v", f)
	}
	// With the secrets pages closed, nothing there is shown or changed.
	st.Set(FindSecrets, false)
	l := Features(loadConfig(t, all), st, "")
	for _, name := range []string{"Add and change secrets", "Show and copy secrets"} {
		if f := feature(t, l, name); f.On || f.Switch == "" {
			t.Errorf("%s with the pages closed: %+v", name, f)
		}
	}
}

// The session length is the one in force, and only a browser knows whether it
// notifies.
func TestSessionLengthAndBrowserState(t *testing.T) {
	roles := `"roles": {"dev": {"namespaces": ["dev/**"], "bootstrap_trust": ["bearer"]}}`
	for content, want := range map[string]string{`{"session": {"enabled": true, "ttl": "0s", ` + roles + `}}`: " 1h ", `{"session": {"enabled": true, "ttl": "15m", ` + roles + `}}`: " 15m ", `{"session": {"enabled": true, ` + roles + `}}`: " 1h "} {
		if f := feature(t, Features(loadConfig(t, content), noSwitches(t), ""), "Agent sessions and roles"); !strings.Contains(f.Value, want) || !strings.Contains(f.Value, "max_ttl") {
			t.Errorf("%s: %+v", content, f)
		}
	}
	l := Features(loadConfig(t, `{}`), noSwitches(t), "")
	browser, _ := json.Marshal(feature(t, l, "Browser notifications"))
	https, _ := json.Marshal(feature(t, l, "HTTPS"))
	if strings.Contains(string(browser), `"on"`) || !strings.Contains(string(https), `"on":false`) || !strings.Contains(string(https), `"how"`) {
		t.Errorf("%s\n%s", browser, https)
	}
}

// What else is missing is said, and what is secret is not.
func TestListSaysWhatIsMissing(t *testing.T) {
	l := Features(loadConfig(t, `{"dashboard": {"enabled": true}, "access_requests": {"enabled": true}}`), noSwitches(t), "/etc/phoenix.json")
	for name, want := range map[string]string{"Request alerts": "notify_url", "Look alerts": "notify_url", "Browser notifications": "HTTPS", "SSH logins": "ssh_ca.hosts"} {
		if f := feature(t, l, name); f.On || !strings.Contains(f.Why, want) {
			t.Errorf("%s: on %v, %q", name, f.On, f.Why)
		}
	}
	if f := feature(t, l, "Audit log"); !f.On || f.Switch != "" || f.Line != "" {
		t.Errorf("the log: %+v", f)
	}
	out := fmt.Sprintf("%+v", Features(loadConfig(t, `{"dashboard": {"enabled": true, "password_hash": "fake-hash"}, "access_requests": {"enabled": true, "notify_url": "https://ntfy.example.net/fake-topic"}}`), noSwitches(t), ""))
	if strings.Contains(out, "fake-topic") || strings.Contains(out, "fake-hash") {
		t.Error("the list holds something that works like a password")
	}
	if f := feature(t, l, "Browser notifications"); !f.PerBrowser || f.On {
		t.Error("only a browser knows whether it notifies")
	}
	for path, want := range map[string]string{"/etc/phoenix.json": " --config /etc/phoenix.json", "/a b/it's.json": ` --config '/a b/it'\''s.json'`, "": "--check-config"} {
		if got := Features(config.DefaultConfig(), nil, path).Check; !strings.HasSuffix(got, want) {
			t.Errorf("check command %q", got)
		}
	}
	st := noSwitches(t)
	st.Set(Requests, false)
	if f := feature(t, Features(loadConfig(t, `{"access_requests": {"enabled": true}, "ssh_ca": {"enabled": true, "hosts": {"a": {"address": "192.0.2.1"}}}}`), st, ""), "SSH logins"); f.On {
		t.Error("SSH logins show as on while access requests are off")
	}
}

// Plain HTTP on this machine only is already the safe setting, so the row
// offers no change; open to other machines, it offers the safe address.
func TestPlainHTTPOffersOnlyARealChange(t *testing.T) {
	for listen, wantLine := range map[string]bool{"127.0.0.1:9090": false, "0.0.0.0:9090": true} {
		f := feature(t, Features(loadConfig(t, `{"server": {"listen": "`+listen+`"}}`), noSwitches(t), "config.json"), "Plain HTTP")
		if (f.Line != "") != wantLine || (f.How != "") != wantLine {
			t.Errorf("listen %s: how %q, line %q", listen, f.How, f.Line)
		}
		if wantLine && !strings.Contains(f.Line, "127.0.0.1:9090") {
			t.Errorf("listen %s: line %q", listen, f.Line)
		}
	}
}

// TestDeviceAlertSwitches keeps webhook-only permissions out of push setup.
func TestDeviceAlertSwitches(t *testing.T) {
	cfg := loadConfig(t, `{"dashboard":{"enabled":true},"access_requests":{"enabled":true}}`)
	sw := noSwitches(t)
	for _, requests := range []bool{false, true} {
		l := FeaturesWithPush(cfg, sw, "", requests, !requests)
		for _, key := range []Switch{RequestAlerts, ChangeAlerts, RevealAlerts, PermissionAlerts, AlertNames, AlertLink} {
			_, ok := l.Find(key)
			want := requests && key == RequestAlerts || !requests && (key == ChangeAlerts || key == RevealAlerts || key == PermissionAlerts)
			if ok != want {
				t.Fatalf("request devices %v: switch %s available %v", requests, key, ok)
			}
		}
	}
}
