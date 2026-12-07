package policy

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/phoenixsec/phoenix/internal/fsutil"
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
	// New rules are checked strictly; SetRule itself takes what a start takes,
	// so an undo can restore any rule the file held.
	if err := CheckChange("x/*", &Rule{AllowedIPs: []string{"not-an-ip"}}); err == nil {
		t.Error("bad address accepted")
	}
	if err := CheckChange("a*b", &Rule{RequireSealed: true}); err == nil {
		t.Error("bad pattern accepted")
	}
	if err := CheckChange("x/*", &Rule{}); err == nil {
		t.Error("an empty new rule accepted")
	}
	if err := e.SetRule("app/x", nil, &Rule{}); err != nil {
		t.Errorf("restoring an empty rule (undo): %v", err)
	}
	e.SetRule("app/x", &Rule{}, nil)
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
	if _, _, err := e.Reload(sum, nil); err != nil || e.Rule("app/*") != nil {
		t.Errorf("reload: %v", err)
	}
	if err := NewEngine().SetRule("x/*", nil, &Rule{RequireSealed: true}); !errors.Is(err, ErrNoFile) {
		t.Errorf("no file: %v", err)
	}
}

// A failed save never keeps a rule change: even a stricter-looking new rule
// can replace a stricter rule on a wider pattern. A save the disk did not
// confirm is in the file, so it stays and says so.
func TestSetRuleFailedSave(t *testing.T) {
	e, _ := newFileEngine(t)
	cur := e.Rule("app/*")
	e.writeFile = func(string, []byte, os.FileMode) error { return errors.New("disk full") }
	var ns *ErrNotSaved
	// app/x would replace the IP rule on app/* for app/x.
	if err := e.SetRule("app/x", nil, &Rule{RequireSealed: true}); !errors.As(err, &ns) || ns.InForce || e.Rule("app/x") != nil {
		t.Errorf("new exact rule: %v", err)
	}
	if err := e.Evaluate("app/x", &RequestContext{SourceIP: "198.51.100.1", SealKeyPresented: true}); err == nil {
		t.Error("the wider IP rule no longer applies")
	}
	e.writeFile = func(p string, d []byte, m os.FileMode) error {
		if err := os.WriteFile(p, d, m); err != nil {
			return err
		}
		return fmt.Errorf("%w: test", fsutil.ErrDirSyncFailed)
	}
	if err := e.SetRule("app/*", cur, nil); !errors.As(err, &ns) || !ns.InForce || e.Rule("app/*") != nil {
		t.Errorf("unconfirmed save: %v", err)
	}
}

// A second failed save does not cancel the retry an earlier unconfirmed one
// needs; patterns with spaces or invisible characters are refused.
func TestSecondFailedSaveKeepsRetry(t *testing.T) {
	e, _ := newFileEngine(t)
	cur := e.Rule("app/*")
	e.writeFile = func(p string, d []byte, m os.FileMode) error {
		os.WriteFile(p, d, m)
		return fmt.Errorf("%w: test", fsutil.ErrDirSyncFailed)
	}
	e.SetRule("app/*", cur, nil)
	e.writeFile = func(string, []byte, os.FileMode) error { return errors.New("disk full") }
	e.SetRule("x/*", nil, &Rule{RequireSealed: true})
	if !e.dirty {
		t.Error("the unconfirmed save lost its retry")
	}
	for _, p := range []string{"app/\u0085x", " app/*", "app/a b"} {
		if CheckChange(p, &Rule{RequireSealed: true}) == nil {
			t.Errorf("%q accepted", p)
		}
	}
}
