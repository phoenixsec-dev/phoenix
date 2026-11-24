package main

import (
	"net/http"
	"strings"
	"testing"
)

// phoenix status prints the settings list, and works without one.
func TestStatusPrintsSettings(t *testing.T) {
	run := func(settings string) string {
		var out string
		withMockServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(`{"status":"ok","secrets":1,"agents":1` + settings + `}`))
		}, func() {
			out = captureStdout(t, func() {
				if err := cmdStatus(nil); err != nil {
					t.Error(err)
				}
			})
		})
		return out
	}
	out := run(`,"settings":{"config":"/etc/p.json","file":"/d/s.json","problem":"it is damaged","groups":[{"name":"Secrets","features":[
		{"name":"Show and copy secrets","on":false,"why":"Switched off on the Settings page.","from":"Settings page","key":"dashboard.reveal","switch":"show_secrets"},
		{"name":"Dashboard sign-in lasts","on":true,"value":"4h","from":"default","key":"dashboard.session_ttl"}]}]}`)
	for _, want := range []string{"off  Show and copy secrets (Settings page: dashboard.reveal, has a switch). Switched off on the Settings page.",
		"on   Dashboard sign-in lasts: 4h (default: dashboard.session_ttl)", "/d/s.json can't be used: it is damaged", "/etc/p.json"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if out := run(""); strings.Contains(out, "Settings") {
		t.Errorf("an older server:\n%s", out)
	}
}
