package policy

import "testing"

// Any matching rule hides, a narrower one never shows it again, and a rule
// that only hides leaves the address and sealing rules as they were.
func TestHidden(t *testing.T) {
	e, err := Load([]byte(`{"attestation":{
	  "infra/**":{"source_ip":["192.0.2.1"]},
	  "infra/pin/**":{"hidden":true},
	  "infra/pin/a":{"require_sealed":true},
	  "app/key":{"hidden":true}}}`))
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]bool{"infra/pin/a": true, "infra/pin/b/c": true, "infra/x": false, "app/key": true, "app/key2": false} {
		if _, got := e.Hidden(path); got != want {
			t.Errorf("Hidden(%q) = %v", path, got)
		}
	}
	if r, p := e.RuleFor("infra/pin/b/c"); r == nil || p != "infra/**" {
		t.Errorf("a hidden rule took the place of the address rule: %q", p)
	}
	if e.HidesAny() != true || (*Engine)(nil).HidesAny() || (*Engine)(nil).NamesHidden("x") {
		t.Error("HidesAny or the nil engine is wrong")
	}
	if _, err := Load([]byte(`{"attestation":{"a/*/b":{"hidden":true}}}`)); err == nil {
		t.Error("a hidden rule that matches nothing loaded")
	}
}

func TestNamesHidden(t *testing.T) {
	e, err := Load([]byte(`{"attestation":{"app/key":{"hidden":true},"infra/pin/**":{"hidden":true},"r&d/root":{"hidden":true},"odd/a\\u0026b":{"hidden":true}}}`))
	if err != nil {
		t.Fatal(err)
	}
	for text, want := range map[string]bool{
		"app/key": true, "app/other,app/key": true, "GET /v1/secrets/app/key": true, "phoenix://infra/pin/a": true,
		"rule infra/pin/** added: hidden": true, `[{"path":"r\u0026d/root","actions":["list"]}]`: true, "lost app/key.": true,
		`rule odd/a\u0026b added`: true, `[{"path":"odd/a\\u0026b"}]`: true,
		"app/key2": false, "app/keys/a": false, "myapp/key": false, "infra/pins/a": false, "infra/**": false, "": false,
	} {
		if got := e.NamesHidden(text); got != want {
			t.Errorf("NamesHidden(%q) = %v", text, got)
		}
	}
}

// Hiding everything masks names, not every word.
func TestNamesHiddenEverywhere(t *testing.T) {
	for _, pattern := range []string{"*", "**"} {
		e, err := Load([]byte(`{"attestation":{"` + pattern + `":{"hidden":true}}}`))
		if err != nil {
			t.Fatal(err)
		}
		if !e.NamesHidden("app/key") || e.NamesHidden("req_0123") || e.NamesHidden("agents") {
			t.Errorf("%s masks the wrong things", pattern)
		}
	}
}
