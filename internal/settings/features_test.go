package settings

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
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

// follow makes the change a feature's How and Line describe, to the letter.
func follow(t *testing.T, content string, f Feature) string {
	t.Helper()
	block, _, _ := strings.Cut(f.Key, ".")
	name := regexp.MustCompile(`"(\w+)":`).FindStringSubmatch(f.Line)[1]
	var old *regexp.Regexp
	at := 0
	switch {
	case strings.Contains(f.How, "replacing what is there"):
		var all, set map[string]map[string]json.RawMessage
		if err := json.Unmarshal([]byte(content), &all); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(`{"x": {`+f.Line+`}}`), &set); err != nil {
			t.Fatal(err)
		}
		for k, v := range set["x"] {
			all[block][k] = v
		}
		b, _ := json.Marshal(all)
		return string(b)
	case strings.Contains(f.How, "Put this in the file"):
		return f.Line
	case strings.Contains(f.How, ": null to"):
		old = regexp.MustCompile(`"` + block + `": null`)
	case strings.Contains(f.How, "change \""):
		old, at = regexp.MustCompile(`"`+name+`":\s*(\[[^\]]*\]|"[^"]*"|[^,}\s]+)`), strings.Index(content, `"`+block+`"`)
	case strings.Contains(f.How, "right after \""), strings.Contains(f.How, "which is empty"):
		old, f.Line = regexp.MustCompile(`"`+block+`": \{`), `"`+block+`": {`+f.Line
	case strings.Contains(f.How, "after the first {"):
		old, f.Line = regexp.MustCompile(`\{`), "{"+f.Line
	default:
		t.Fatalf("%s: what does %q mean?", f.Name, f.How)
	}
	loc := old.FindStringIndex(content[at:])
	if loc == nil {
		t.Fatalf("%s: nowhere to do %q", f.Name, f.How)
	}
	return content[:at+loc[0]] + f.Line + content[at+loc[1]:]
}

// Doing what the page says, to the letter, gives a config the server accepts,
// and for a setting that is on or off the list then says the opposite.
func TestConfigLinesDoWhatTheySay(t *testing.T) {
	// Values, and settings that also need something their Why names.
	alsoNeed := map[string]bool{"Always as an answer": true, "How long a request waits": true, "Usual length of access": true,
		"Longest access": true, "Plain HTTP": true, "Dashboard sign-in lasts": true, "Agent session lasts": true}
	needsMore := map[string]bool{"1Password": true /* its vault */, "SSH logins": true /* access requests, below */}
	const hash = "$2a$10$fakefakefakefakefakefakefakefakefakefakefakefakefakefakefa"
	for name, content := range map[string]string{
		"empty":               `{}`,
		"empty blocks":        `{"dashboard": {}, "access_requests": {}, "store": {"path": "/s", "master_key": "/k"}, "session": {}, "https_listener": {}, "ssh_ca": {}}`,
		"null blocks":         `{"dashboard": null, "access_requests": null, "session": null, "ssh_ca": null, "https_listener": null, "policy": null}`,
		"null file":           `null`,
		"a dotted name":       `{"session.enabled": true}`,
		"unusable companions": `{"session": {"roles": {}}, "ssh_ca": {"enabled": false, "hosts": {}}, "https_listener": {"enabled": false, "listen": "", "cert": ""}, "dashboard": {"password_hash": ""}, "access_requests": {"enabled": true}}`,
		"null companions":     `{"session": {"enabled": false, "roles": null}, "ssh_ca": {"hosts": null}, "access_requests": {"enabled": true}}`,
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
					if f.From == "" || f.What == "" || (!f.On && f.Why == "" && f.Line == "") {
						t.Errorf("%s: says too little: %+v", f.Name, f)
					}
					if f.Switch != "" && f.Line != "" {
						t.Errorf("%s: both a switch and a line", f.Name)
					}
					if f.Line == "" {
						continue
					}
					// The one thing only its owner can make.
					f.Line = strings.Replace(f.Line, "<from phoenix-server --hash-password>", hash, 1)
					cfg := loadConfig(t, follow(t, content, f))
					if err := cfg.Validate(); err != nil && !needsMore[f.Name] {
						t.Errorf("%s: after %s %s: %v", f.Name, f.How, f.Line, err)
					}
					after := feature(t, Features(cfg, noSwitches(t), "config.json"), f.Name)
					blocked := strings.Contains(f.Why, "Access requests are off") || strings.Contains(f.Why, "The dashboard is off") || strings.Contains(f.Why, "notify_url")
					if after.On == f.On && !blocked && !alsoNeed[f.Name] {
						t.Errorf("%s stays %v after %s", f.Name, f.On, f.Line)
					}
					if after.From != FromConfig && !alsoNeed[f.Name] && f.Name != "Look alerts" { // its line may be the address
						t.Errorf("%s: from %q after the change", f.Name, after.From)
					}
				}
			}
			// Off as --init leaves it, these come with what they need.
			for _, name := range []string{"Agent sessions and roles", "HTTPS", "SSH logins"} {
				if name == "SSH logins" && feature(t, before, "Access requests").On == false {
					continue // its Why says so
				}
				if f := feature(t, before, name); !f.On {
					if err := loadConfig(t, follow(t, content, f)).Validate(); err != nil {
						t.Errorf("%s: %v", name, err)
					}
				}
			}
		})
	}
}

// The page can only switch what the config allows, whatever is saved.
func TestConfigAllowsPageSwitchesWithin(t *testing.T) {
	const all = `{"dashboard": {"enabled": true, "reveal": true}, "access_requests": {"enabled": true, "notify_url": "https://ntfy.example.net/t"}}`
	names := map[Switch]string{Reveal: "Show and copy secrets", RevealAlerts: "Look alerts", Requests: "Access requests", Always: "Always as an answer", RequestAlerts: "Request alerts"}
	if len(names) != len(known) {
		t.Fatal("a switch is missing here")
	}
	for sw, name := range names {
		st := noSwitches(t)
		on := feature(t, Features(loadConfig(t, all), st, ""), name)
		if !on.On || on.Switch != sw || !on.SwitchOn {
			t.Errorf("%s, allowed: %+v", name, on)
		}
		if err := st.Set(sw, false); err != nil {
			t.Fatal(err)
		}
		off := feature(t, Features(loadConfig(t, all), st, ""), name)
		if off.On || off.Switch != sw || off.SwitchOn || off.From != FromPage {
			t.Errorf("%s, switched off: %+v", name, off)
		}
		// Not allowed: no switch, and off, even with nothing switched off.
		none := feature(t, Features(loadConfig(t, `{"dashboard": {"enabled": true}}`), noSwitches(t), ""), name)
		if none.On || none.Switch != "" {
			t.Errorf("%s, not allowed: %+v", name, none)
		}
		if _, ok := Features(loadConfig(t, `{}`), noSwitches(t), "").Find(sw); ok {
			t.Errorf("%s can be switched without the config", sw)
		}
	}
}

// The session length is the one in force, and only a browser knows whether it
// notifies.
func TestSessionLengthAndBrowserState(t *testing.T) {
	for content, want := range map[string]string{`{"session": {"enabled": true, "ttl": "0s"}}`: "1h", `{"session": {"enabled": true, "ttl": "15m"}}`: "15m", `{"session": {"enabled": true}}`: "1h"} {
		if f := feature(t, Features(loadConfig(t, content), noSwitches(t), ""), "Agent session lasts"); f.Value != want || !strings.Contains(f.What, "max_ttl") {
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
	for name, want := range map[string]string{"Request alerts": "notify_url", "Look alerts": "notify_url", "Browser notifications": "HTTPS", "Agent session lasts": "sessions are off", "SSH logins": "ssh_ca.hosts"} {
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
