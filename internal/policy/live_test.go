package policy

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// newFileEngine writes a policy file with one rule and loads it.
func newFileEngine(t *testing.T) (*Engine, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(path, []byte(`{"attestation": {"app/*": {"source_ip": ["192.0.2.1"]}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	e, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return e, path
}

// A set rule is enforced at once and is what the next start loads.
func TestSetRuleLiveAndSaved(t *testing.T) {
	e, path := newFileEngine(t)
	after := &Rule{AllowedIPs: []string{"192.0.2.1", "198.51.100.0/24"}, RequireSealed: true}
	if err := e.SetRule("app/*", &Rule{AllowedIPs: []string{"192.0.2.1"}}, after); err != nil {
		t.Fatal(err)
	}
	if err := e.Evaluate("app/x", &RequestContext{SourceIP: "198.51.100.7"}); err == nil {
		t.Error("sealed not required at once")
	}
	again, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !SameRule(again.Rule("app/*"), after) {
		t.Errorf("saved %+v", again.Rule("app/*"))
	}
	if err := e.SetRule("app/*", after, nil); err != nil || e.Rule("app/*") != nil {
		t.Errorf("remove: %v", err)
	}
}

// Refused: stale before, a hand edit, a bad address, no file.
func TestSetRuleRefuses(t *testing.T) {
	e, path := newFileEngine(t)
	if err := e.SetRule("app/*", nil, &Rule{RequireSealed: true}); !errors.Is(err, ErrChangedSince) {
		t.Errorf("stale: %v", err)
	}
	if err := e.SetRule("x/*", nil, &Rule{AllowedIPs: []string{"not-an-ip"}}); err == nil {
		t.Error("bad address accepted")
	}
	if err := e.SetRule("a*b", nil, &Rule{RequireSealed: true}); err == nil {
		t.Error("bad pattern accepted")
	}
	if err := os.WriteFile(path, []byte(`{"attestation": {}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := e.SetRule("x/*", nil, &Rule{RequireSealed: true}); !errors.Is(err, ErrEditedOnDisk) {
		t.Errorf("hand edit: %v", err)
	}
	_, sum, err := e.ReadFileForReload()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.Reload(sum); err != nil || e.Rule("app/*") != nil {
		t.Errorf("reload: %v", err)
	}
	if err := NewEngine().SetRule("x/*", nil, &Rule{RequireSealed: true}); !errors.Is(err, ErrNoFile) {
		t.Errorf("no file: %v", err)
	}
}

// A failed save never loosens: a loosening is taken back, a tightening stays.
func TestSetRuleFailedSave(t *testing.T) {
	e, _ := newFileEngine(t)
	e.writeFile = func(string, []byte, os.FileMode) error { return errors.New("disk full") }
	cur := e.Rule("app/*")
	var ns *ErrNotSaved
	if err := e.SetRule("app/*", cur, nil); !errors.As(err, &ns) || ns.InForce || e.Rule("app/*") == nil {
		t.Errorf("loosening: %v", err)
	}
	tighter := &Rule{AllowedIPs: []string{"192.0.2.1"}, RequireSealed: true}
	if err := e.SetRule("app/*", cur, tighter); !errors.As(err, &ns) || !ns.InForce || !SameRule(e.Rule("app/*"), tighter) {
		t.Errorf("tightening: %v", err)
	}
}

func TestLoosens(t *testing.T) {
	ip := func(s ...string) *Rule { return &Rule{AllowedIPs: s} }
	for _, c := range []struct {
		b, a *Rule
		want bool
	}{
		{nil, ip("192.0.2.1"), false},
		{ip("192.0.2.1"), nil, true},
		{ip("192.0.2.1"), ip("192.0.2.1", "192.0.2.2"), true},
		{ip("192.0.2.1", "192.0.2.2"), ip("192.0.2.1"), false},
		{&Rule{RequireSealed: true}, &Rule{AllowUnseal: true}, true},
		{nil, &Rule{AllowUnseal: true}, true},
	} {
		if got := Loosens(c.b, c.a); got != c.want {
			t.Errorf("Loosens(%+v, %+v) = %v", c.b, c.a, got)
		}
	}
}
