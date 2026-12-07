package acl

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/phoenixsec/phoenix/internal/crypto"

	"github.com/phoenixsec/phoenix/internal/fsutil"
)

// newFileACL makes an ACL file with an admin and a worker, and opens it.
func newFileACL(t *testing.T) (*ACL, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "acl.json")
	a, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.AddAgent("admin", "admin-token", []Permission{{Path: "*", Actions: []Action{ActionAdmin}}}); err != nil {
		t.Fatal(err)
	}
	if err := a.AddAgent("worker", "worker-token", []Permission{{Path: "app/*", Actions: []Action{ActionList}}}); err != nil {
		t.Fatal(err)
	}
	return a, path
}

func perms(path string, acts ...Action) []Permission {
	return []Permission{{Path: path, Actions: acts}}
}

// A change keeps the token, is in force at once, and is what a restart loads.
func TestSetPermissionsKeepsTokenAndSurvivesRestart(t *testing.T) {
	a, path := newFileACL(t)
	before, _ := a.GetAgent("worker")
	after := perms("app/*", ActionList, ActionReadValue)
	if err := a.SetPermissions("worker", perms("app/*", ActionList), after, nil); err != nil {
		t.Fatal(err)
	}
	if a.Authorize("worker", "app/db", ActionReadValue) != nil {
		t.Error("not in force")
	}
	got, _ := a.GetAgent("worker")
	if got.TokenHash != before.TokenHash || got.CredentialID != before.CredentialID || got.Serial != before.Serial {
		t.Error("token, credential or serial changed")
	}
	again, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	if again.Authorize("worker", "app/db", ActionReadValue) != nil {
		t.Error("not saved")
	}
}

// The guardrails: stale before, a hand edit, the last manager, rules "always" owns.
func TestSetPermissionsRefuses(t *testing.T) {
	a, path := newFileACL(t)
	if err := a.SetPermissions("worker", perms("other/*", ActionList), nil, nil); !errors.Is(err, ErrChangedSince) {
		t.Errorf("stale before: %v", err)
	}
	if err := a.SetPermissions("admin", perms("*", ActionAdmin), perms("app/*", ActionList), nil); !errors.Is(err, ErrLastManager) {
		t.Errorf("last manager: %v", err)
	}
	if err := a.SetPermissions("worker", nil, []Permission{{Path: "x", Actions: []Action{ActionList}, Always: &AlwaysOrigin{RequestID: "r"}}}, nil); err == nil {
		t.Error("an always rule was set by hand")
	}
	data, _ := os.ReadFile(path)
	if err := os.WriteFile(path, append(data, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	if err := a.SetPermissions("worker", perms("app/*", ActionList), nil, nil); !errors.Is(err, ErrEditedOnDisk) {
		t.Errorf("hand edit: %v", err)
	}
	if a.Authorize("worker", "app/x", ActionList) != nil {
		t.Error("a refused change took effect")
	}
}

// A failed save never gives access: a widening is taken back, a narrowing stays.
func TestSetPermissionsFailedSave(t *testing.T) {
	a, _ := newFileACL(t)
	a.writeFile = func(string, []byte, os.FileMode) error { return errors.New("disk full") }
	var ns *ErrNotSaved
	err := a.SetPermissions("worker", perms("app/*", ActionList), perms("app/*", ActionList, ActionReadValue), nil)
	if !errors.As(err, &ns) || ns.InForce || a.Authorize("worker", "app/x", ActionReadValue) == nil {
		t.Errorf("widening: %v", err)
	}
	err = a.SetPermissions("worker", perms("app/*", ActionList), nil, nil)
	if !errors.As(err, &ns) || !ns.InForce || a.Authorize("worker", "app/x", ActionList) == nil {
		t.Errorf("narrowing: %v", err)
	}
}

// No writer goes over a hand edit, also not the ones that came before live
// changes, and a save the disk did not confirm is reported as in force.
func TestNoWriterOverwritesHandEdit(t *testing.T) {
	a, path := newFileACL(t)
	edited := []byte(`{"agents": {}}`)
	if err := os.WriteFile(path, edited, 0600); err != nil {
		t.Fatal(err)
	}
	if err := a.AddAgent("other", "other-token", nil); !errors.Is(err, ErrEditedOnDisk) {
		t.Errorf("add agent over a hand edit: %v", err)
	}
	a.retrySave()
	if got, _ := os.ReadFile(path); string(got) != string(edited) {
		t.Error("the hand edit was overwritten")
	}

	a, path = newFileACL(t)
	a.writeFile = func(p string, d []byte, m os.FileMode) error {
		if err := os.WriteFile(p, d, m); err != nil {
			return err
		}
		return fmt.Errorf("%w: test", fsutil.ErrDirSyncFailed)
	}
	var ns *ErrNotSaved
	err := a.SetPermissions("worker", perms("app/*", ActionList), perms("app/*", ActionList, ActionReadValue), nil)
	if !errors.As(err, &ns) || !ns.InForce || a.Authorize("worker", "app/x", ActionReadValue) != nil {
		t.Errorf("unconfirmed save: %v", err)
	}
	again, _ := New(path)
	if again.Authorize("worker", "app/x", ActionReadValue) != nil {
		t.Error("in force here but not in the file")
	}
}

// Reload loads a checked hand edit, refuses one a start would refuse, and one
// that leaves nobody to change permissions.
func TestReload(t *testing.T) {
	a, path := newFileACL(t)
	if _, _, err := a.ReadFileForReload(); !errors.Is(err, ErrNothingToLoad) {
		t.Errorf("unchanged file: %v", err)
	}
	write := func(edit func(*ACLConfig)) {
		cfg := a.Snapshot()
		edit(cfg)
		b := mustMarshal(t, cfg)
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(func(c *ACLConfig) {
		w := c.Agents["worker"]
		w.Permissions = append(w.Permissions, Permission{Path: "logs/**", Actions: []Action{ActionList}})
		c.Agents["worker"] = w
	})
	_, sum, err := a.ReadFileForReload()
	if err != nil {
		t.Fatal(err)
	}
	old, loaded, err := a.Reload(sum)
	if err != nil || a.Authorize("worker", "logs/a", ActionList) != nil {
		t.Fatalf("reload: %v", err)
	}
	if d := DescribeReload(old, loaded); d != "worker: added list on logs/**" {
		t.Errorf("described as %q", d)
	}
	// A change after a reload is not refused as a hand edit.
	cur, _, _ := a.Permissions("worker")
	if err := a.SetPermissions("worker", cur, perms("app/*", ActionList), nil); err != nil {
		t.Errorf("change after a reload: %v", err)
	}
	write(func(c *ACLConfig) { delete(c.Agents, "admin") })
	if _, _, err := a.ReadFileForReload(); !errors.Is(err, ErrLastManager) {
		t.Errorf("no manager left: %v", err)
	}
	if err := os.WriteFile(path, []byte(`{"agents": {"x": {"permissions": [{"path": "a", "actions": ["read"]}]}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.ReadFileForReload(); err == nil {
		t.Error("a file the start refuses was accepted")
	}
}

// Widens errs towards yes; only literal or broader-by-name rules cover.
func TestWidens(t *testing.T) {
	for _, c := range []struct {
		before, after []Permission
		want          bool
	}{
		{perms("app/*", ActionList), perms("app/*", ActionList), false},
		{perms("app/*", ActionList, ActionReadValue), perms("app/*", ActionList), false},
		{perms("app/*", ActionList), perms("app/*", ActionReadValue), true},
		{perms("app/**", ActionReadValue), perms("app/x", ActionReadValue), true}, // errs to yes
		{perms("*", ActionAdmin), perms("anything", ActionWrite), false},
		{nil, perms("agents", ActionAsk), true},
		// The read rights count only on exactly their path: a wildcard list
		// does not already hold them, a wildcard admin does.
		{perms("*", ActionList), perms("audit", ActionList), true},
		{perms("**", ActionList), perms("status", ActionList), true},
		{perms("audit", ActionList), perms("audit", ActionList), false},
		{perms("**", ActionAdmin), perms("status", ActionList), false},
		{perms("**", ActionWrite), perms("audit", ActionWrite), false}, // only list is exact-only
	} {
		if got := Widens(c.before, c.after); got != c.want {
			t.Errorf("Widens(%v, %v) = %v", c.before, c.after, got)
		}
	}
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A manager whose stored hash no token can match does not count.
func TestMalformedHashIsNoManager(t *testing.T) {
	a, path := newFileACL(t)
	cfg := a.Snapshot()
	adm := cfg.Agents["admin"]
	adm.TokenHash = "sha256:not-a-hash"
	cfg.Agents["admin"] = adm
	if err := os.WriteFile(path, mustMarshal(t, cfg), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.ReadFileForReload(); !errors.Is(err, ErrLastManager) {
		t.Errorf("reload with only a malformed manager: %v", err)
	}
}

// A hash that decodes but isn't exactly what HashToken writes matches no token.
func TestNoncanonicalHashIsNoManager(t *testing.T) {
	good := crypto.HashToken("x")
	for _, bad := range []string{good + "\n", strings.TrimSuffix(good, "=") + "\n=", good[:len(good)-2] + "Z="} {
		if wellFormedHash(bad) {
			t.Errorf("%q counted as a usable hash", bad)
		}
	}
	if !wellFormedHash(good) {
		t.Error("a real hash does not count")
	}
}

// A refusal over a hand edit leaves nothing behind: the token still works,
// and the edit can be loaded at once.
func TestRefusalOverHandEditLeavesNothing(t *testing.T) {
	a, path := newFileACL(t)
	cfg := a.Snapshot()
	w := cfg.Agents["worker"]
	w.Permissions = append(w.Permissions, Permission{Path: "logs/**", Actions: []Action{ActionList}})
	cfg.Agents["worker"] = w
	os.WriteFile(path, mustMarshal(t, cfg), 0600)
	if err := a.AddAgent("other", "other-token", nil); !errors.Is(err, ErrEditedOnDisk) {
		t.Errorf("add: %v", err)
	}
	if err := a.UpdateAgent("worker", "new-token", nil); !errors.Is(err, ErrEditedOnDisk) {
		t.Errorf("update: %v", err)
	}
	if name, err := a.Authenticate("worker-token"); err != nil || name != "worker" {
		t.Error("the old token stopped working")
	}
	_, sum, err := a.ReadFileForReload()
	if err != nil {
		t.Fatalf("the edit can't be loaded: %v", err)
	}
	if _, _, err := a.Reload(sum); err != nil || a.Authorize("worker", "logs/x", ActionList) != nil {
		t.Errorf("reload: %v", err)
	}
	// ReplaceAgentIf changes nothing when its condition refuses.
	if err := a.ReplaceAgentIf("worker", "new-token", nil, LabelChange{}, false, func(Agent, *ACLConfig) error { return ErrChangedSince }); !errors.Is(err, ErrChangedSince) {
		t.Errorf("cond: %v", err)
	}
	if _, err := a.Authenticate("worker-token"); err != nil {
		t.Error("a refused replacement changed the token")
	}
}

// A file Phoenix can't read is never written over; and changes Phoenix could
// not save do not stop a hand edit from loading.
func TestUnreadableEditIsKept(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads anything")
	}
	a, path := newFileACL(t)
	edited := []byte(`{"agents": {}}`)
	os.WriteFile(path, edited, 0600)
	os.Chmod(path, 0)
	if err := a.AddAgent("other", "other-token", nil); err == nil {
		t.Error("saved over a file it could not read")
	}
	os.Chmod(path, 0600)
	if got, _ := os.ReadFile(path); string(got) != string(edited) {
		t.Error("the unreadable edit was replaced")
	}

	a, path = newFileACL(t)
	a.writeFile = func(string, []byte, os.FileMode) error { return errors.New("disk full") }
	a.RemoveToken("worker")
	a.writeFile = fsutil.WriteFileAtomicStrict
	cfg := a.Snapshot()
	os.WriteFile(path, mustMarshal(t, cfg), 0600)
	if _, _, err := a.ReadFileForReload(); err != nil {
		t.Errorf("an unsaved change blocks loading a hand edit: %v", err)
	}
}

// Token changes count in both directions, so loading a file and the old one
// again never revives a token's grants.
func TestTokenChangedBothWays(t *testing.T) {
	with := &ACLConfig{Agents: map[string]Agent{"x": {TokenHash: "h1", CredentialID: "c1"}}}
	without := &ACLConfig{Agents: map[string]Agent{"x": {}}}
	gone := &ACLConfig{Agents: map[string]Agent{}}
	for name, pair := range map[string][2]*ACLConfig{"taken away": {with, without}, "given back": {without, with}, "removed": {with, gone}, "added": {gone, with}} {
		if got := TokenChanged(pair[0], pair[1]); len(got) != 1 || got[0] != "x" {
			t.Errorf("%s: %v", name, got)
		}
	}
	if got := TokenChanged(with, with); len(got) != 0 {
		t.Errorf("unchanged: %v", got)
	}
}

// A removal refused only because the file could not be read is saved by the
// retry once it can be: the token stays gone after a restart.
func TestRemovalSurvivesPassingReadError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads anything")
	}
	a, path := newFileACL(t)
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadFile(path); err == nil {
		t.Skip("the file is still readable; this user can't run the test")
	}
	if _, err := a.RemoveToken("worker"); err == nil {
		t.Fatal("the save went through, so the retry is not tested")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	a.retrySave()
	again, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := again.Authenticate("worker-token"); err == nil {
		t.Error("the removed token came back")
	}
}

// InstallReload loads exactly the file that was checked, also when it was
// edited once more since: that edit waits for the next reload.
func TestInstallReloadIsTheCheckedFile(t *testing.T) {
	a, path := newFileACL(t)
	cfg := a.Snapshot()
	w := cfg.Agents["worker"]
	w.Permissions = perms("a/*", ActionList)
	cfg.Agents["worker"] = w
	os.WriteFile(path, mustMarshal(t, cfg), 0600)
	preview, sum, err := a.ReadFileForReload()
	if err != nil {
		t.Fatal(err)
	}
	w.Permissions = perms("b/*", ActionList)
	cfg.Agents["worker"] = w
	os.WriteFile(path, mustMarshal(t, cfg), 0600)
	if _, _, err := a.InstallReload(preview, sum, nil); err != nil {
		t.Fatal(err)
	}
	if a.Authorize("worker", "a/x", ActionList) != nil || a.Authorize("worker", "b/x", ActionList) == nil {
		t.Error("not the checked file")
	}
	if _, _, err := a.ReadFileForReload(); err != nil {
		t.Errorf("the newer edit can't be loaded next: %v", err)
	}
}
