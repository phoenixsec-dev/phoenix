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

// follow makes the change a feature's How and Line describe.
func follow(t *testing.T, content string, f Feature) string {
	t.Helper()
	block, name, _ := strings.Cut(f.Key, ".")
	if m := regexp.MustCompile(`"(\w+)":`).FindStringSubmatch(f.Line); m[1] != block {
		name = m[1] // "policy.path" style hints name their own key
	}
	switch {
	case strings.Contains(f.How, "change \""):
		old := regexp.MustCompile(`"` + name + `":\s*(\[[^\]]*\]|"[^"]*"|[^,}\s]+)`)
		at := strings.Index(content, `"`+block+`"`)
		loc := old.FindStringIndex(content[at:])
		return content[:at+loc[0]] + f.Line + content[at+loc[1]:]
	case strings.Contains(f.How, "right after \""), strings.Contains(f.How, "which is empty"):
		return strings.Replace(content, `"`+block+`": {`, `"`+block+`": {`+f.Line, 1)
	case strings.Contains(f.How, "after the first {"):
		out := strings.Replace(content, "{", "{"+f.Line, 1)
		return strings.Replace(out, ",}", "}", 1) // an otherwise empty file
	}
	t.Fatalf("%s: what does %q mean?", f.Name, f.How)
	return ""
}

// Doing what the page says gives a file that loads, and for a setting that is
// on or off the list then says the opposite.
func TestConfigLinesDoWhatTheySay(t *testing.T) {
	// Those that also need something else say so in Why, or are values.
	alsoNeed := map[string]bool{"Always as an answer": true, "How long a request waits": true, "Usual length of access": true,
		"Longest access": true, "Plain HTTP": true, "Dashboard sign-in lasts": true, "Secret names in request alerts": true,
		"Link in alerts": true, "Password for the alert service": true}
	for name, content := range map[string]string{
		"empty":        `{}`,
		"empty blocks": `{"dashboard": {}, "access_requests": {}, "store": {}}`,
		"example": func() string {
			cfg := config.ExampleConfig()
			cfg.Dashboard.Enabled = true
			b, _ := json.MarshalIndent(cfg, "", "  ")
			return string(b)
		}(),
		"everything": `{"dashboard": {"enabled": true, "reveal": true, "notify_on_reveal": false, "trusted_proxies": ["127.0.0.1"]},
			"access_requests": {"enabled": true, "deny_paths": ["a/**"], "approvers": ["x"], "notify_url": "https://ntfy.example.net/t",
			"notify_dashboard_url": "https://p.example.net", "notify_token_ref": "phoenix://a/b", "require_sealed": false},
			"policy": {"path": "/p.json"}, "audit": {"path": "/a.log", "rotate_mb": -1}, "https_listener": {"enabled": true}}`,
	} {
		t.Run(name, func(t *testing.T) {
			before := Features(loadConfig(t, content), noSwitches(t), "config.json")
			for _, g := range before.Groups {
				for _, f := range g.Features {
					if f.From == "" || f.What == "" || (!f.On && f.Why == "" && f.Line == "") {
						t.Errorf("%s: says too little: %+v", f.Name, f)
					}
					if (f.Switch != "") == (f.Line != "") && f.Switch != "" {
						t.Errorf("%s: both a switch and a line", f.Name)
					}
					if f.Line == "" {
						continue
					}
					changed := follow(t, content, f)
					after := feature(t, Features(loadConfig(t, changed), noSwitches(t), "config.json"), f.Name)
					needsMore := strings.Contains(f.Why, "Access requests are off") || strings.Contains(f.Why, "The dashboard is off") || strings.Contains(f.Why, "notify_url") || alsoNeed[f.Name]
					if after.On == f.On && !needsMore {
						t.Errorf("%s stays %v after %s", f.Name, f.On, f.Line)
					}
					if after.From != FromConfig && !needsMore {
						t.Errorf("%s: from %q after the change", f.Name, after.From)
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
	st := noSwitches(t)
	st.Set(Requests, false)
	if f := feature(t, Features(loadConfig(t, `{"access_requests": {"enabled": true}, "ssh_ca": {"enabled": true, "hosts": {"a": {"address": "192.0.2.1"}}}}`), st, ""), "SSH logins"); f.On {
		t.Error("SSH logins show as on while access requests are off")
	}
}
