package acl

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"github.com/phoenixsec/phoenix/internal/crypto"
	"github.com/phoenixsec/phoenix/internal/fsutil"
)

func machineACL(t *testing.T) (*ACL, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "acl.json")
	a := reload(t, path)
	perms := []Permission{{Path: "a/*", Actions: []Action{ActionReadValue}}, {Path: "b", Actions: []Action{ActionList}}}
	if err := errors.Join(a.AddAgent("svc", "fake-1", perms), a.AddTokenlessAgent("box", perms, LabelChange{Who: ptr("robin")})); err != nil {
		t.Fatal(err)
	}
	return a, path
}

// T-NT-1: an identity without a token is never logged in as.
func TestTokenlessIdentity(t *testing.T) {
	a, path := machineACL(t)
	box, _ := reload(t, path).GetAgent("box")
	if box.TokenHash != "" || box.CredentialID != "" || box.Serial == "" || box.Who != "robin" || len(box.Permissions) != 2 {
		t.Errorf("box = %+v", box)
	}
	for _, tok := range []string{"", "x", box.Serial} {
		if name, _, err := a.AuthenticateAgent(tok); err == nil {
			t.Errorf("logged in as %s", name)
		}
	}
	if !errors.Is(a.AddTokenlessAgent("box", nil, LabelChange{}), ErrAgentExists) {
		t.Error("added twice")
	}
	a.writeFile = func(string, []byte, os.FileMode) error { return syscall.ENOSPC }
	if a.AddTokenlessAgent("late", nil, LabelChange{}) == nil {
		t.Error("no error")
	}
	if _, err := a.GetAgent("late"); err == nil {
		t.Error("a failed add stayed in memory")
	}
}

// T-NT-3, 3c: a token is taken and given without touching anything else.
func TestRemoveAndSetToken(t *testing.T) {
	a, path := machineACL(t)
	if err := a.SetAgentSealKey("svc", keyA); err != nil {
		t.Fatal(err)
	}
	before, _ := a.GetAgent("svc")
	had, err := a.RemoveToken("svc")
	if !had || err != nil {
		t.Fatal(had, err)
	}
	if had, err := a.RemoveToken("svc"); had || err != nil {
		t.Error("removed twice:", had, err)
	}
	if err := a.SetToken("svc", "fake-1"); err != nil {
		t.Fatal(err)
	}
	after, _ := reload(t, path).GetAgent("svc")
	if after.CredentialID == before.CredentialID || after.CredentialID == "" {
		t.Error("the same token given again is not a new credential")
	}
	after.CredentialID = before.CredentialID
	if !reflect.DeepEqual(before, after) {
		t.Errorf("%+v became %+v", before, after)
	}
	if !errors.Is(a.SetToken("box", "fake-1"), ErrTokenInUse) || a.SetToken("box", "") == nil || !errors.Is(a.SetToken("ghost", "x"), ErrAgentNotFound) {
		t.Error("a token was set that should not be")
	}
	if _, err := a.RemoveToken("ghost"); !errors.Is(err, ErrAgentNotFound) {
		t.Error(err)
	}
}

// T-NT-3a: after a failed save the old token is dead and the new one is not
// used, also if the file was written and only the sync failed. Until that is
// saved the token is not gone for certain, and removing it retries, however it
// was replaced.
func TestTokenChangeNotSaved(t *testing.T) {
	for fault, want := range map[string]error{"disk full": syscall.ENOSPC, "dir sync failed": fsutil.ErrDirSyncFailed} {
		for how, replace := range map[string]func(*ACL) error{
			"set":   func(a *ACL) error { return a.SetToken("svc", "fake-2") },
			"force": func(a *ACL) error { return a.UpdateAgent("svc", "fake-2", nil) },
		} {
			t.Run(fault+", "+how, func(t *testing.T) {
				a, path := machineACL(t)
				write := a.writeFile
				a.writeFile = diskFaults(write)[fault]
				works := func(tok string) bool { _, err := a.Authenticate(tok); return err == nil }
				if err := replace(a); !errors.Is(err, want) {
					t.Fatal(err)
				}
				if works("fake-1") || works("fake-2") || a.HasToken("svc") || a.TokenGone("svc") {
					t.Errorf("old works %v, new works %v, or the token is said to be gone for certain", works("fake-1"), works("fake-2"))
				}
				if _, err := a.RemoveToken("svc"); !errors.Is(err, want) {
					t.Error("removed:", err)
				}
				a.writeFile = write
				if had, err := a.RemoveToken("svc"); !had || err != nil || !a.TokenGone("svc") {
					t.Error("retry:", had, err)
				}
				if ag, _ := reload(t, path).GetAgent("svc"); ag.TokenHash != "" {
					t.Error("the retry was not saved")
				}
			})
		}
	}
}

// T-SB-1, 2: the serial-checked calls answer like the plain ones, or not at all.
func TestSerialChecks(t *testing.T) {
	a, _ := machineACL(t)
	ag, _ := a.GetAgent("svc")
	for _, c := range []struct {
		path string
		act  Action
	}{{"a/x", ActionReadValue}, {"a/x", ActionWrite}, {"a/x/y", ActionReadValue}, {"b", ActionList}, {"c", ActionList}} {
		if got, want := a.AuthorizeSerial("svc", ag.Serial, c.path, c.act), a.Authorize("svc", c.path, c.act); got != want {
			t.Errorf("%v: %v, want %v", c, got, want)
		}
	}
	if err := a.SetAgentSealKey("svc", keyA); err != nil {
		t.Fatal(err)
	}
	if k, err := a.SealKeyBySerial("svc", ag.Serial); err != nil || k != keyA {
		t.Error("not the registered seal key:", err)
	}
	if got, err := a.IdentityBySerial("svc", ag.Serial); err != nil || got.Name != "svc" {
		t.Error(err)
	}
	for _, c := range [][2]string{{"svc", "wrong"}, {"svc", ""}, {"ghost", ag.Serial}, {"ghost", ""}} {
		_, e1 := a.IdentityBySerial(c[0], c[1])
		_, e2 := a.SealKeyBySerial(c[0], c[1])
		e3 := a.AuthorizeSerial(c[0], c[1], "a/x", ActionReadValue)
		for _, err := range []error{e1, e2, e3} {
			if !errors.Is(err, ErrIdentityChanged) {
				t.Errorf("%v: %v", c, err)
			}
		}
	}
}

// T-MS-21, the ACL half: a serial is returned only once it is in the file.
func TestEnsureSerialIsOnDisk(t *testing.T) {
	path := filepath.Join(t.TempDir(), "acl.json")
	old := `{"agents":{"svc":{"name":"svc","token_hash":"sha256:x","permissions":[]}}}`
	if err := os.WriteFile(path, []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	a := reload(t, path)
	write := a.writeFile
	a.writeFile = func(string, []byte, os.FileMode) error { return syscall.ENOSPC }
	for range 2 { // the second finds a serial in memory that is not on disk
		if s, err := a.EnsureSerial("svc"); err == nil {
			t.Fatalf("serial %q given out unsaved", s)
		}
	}
	a.writeFile = write
	serial, err := a.EnsureSerial("svc")
	if err != nil || readAgents(t, path)["svc"]["serial"] != serial {
		t.Errorf("serial %q, file %v, %v", serial, readAgents(t, path)["svc"]["serial"], err)
	}
	if _, err := a.EnsureSerial("ghost"); !errors.Is(err, ErrAgentNotFound) {
		t.Error(err)
	}

	// A block copied by hand: the serial given out is one that stays.
	shared := `{"agents":{"a":{"name":"a","serial":"s1","permissions":[]},"b":{"name":"b","serial":"s1","permissions":[]}}}`
	if err := os.WriteFile(path, []byte(shared), 0600); err != nil {
		t.Fatal(err)
	}
	a = reload(t, path)
	serial, err = a.EnsureSerial("a")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.AddAgent("c", "fake-c", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := reload(t, path).IdentityBySerial("a", serial); err != nil || serial == "s1" {
		t.Error("the serial did not last:", err)
	}
}

// P-01: one token never belongs to two identities, whichever path sets it.
func TestSharedTokenRefused(t *testing.T) {
	cond := func(Agent, *ACLConfig) error { return nil }
	for how, set := range map[string]func(*ACL) error{
		"add":       func(a *ACL) error { return a.AddAgent("new", "fake-1", nil) },
		"update":    func(a *ACL) error { return a.UpdateAgent("other", "fake-1", nil) },
		"own":       func(a *ACL) error { return a.UpdateOwnAgent("other", "fake-1", nil, LabelChange{}) },
		"force":     func(a *ACL) error { return a.ReplaceAgentIf("other", "fake-1", nil, LabelChange{}, false, cond) },
		"set":       func(a *ACL) error { return a.SetToken("other", "fake-1") },
		"set own":   func(a *ACL) error { return a.SetOwnToken("other", "fake-1") },
		"tokenless": func(a *ACL) error { return a.SetToken("box", "fake-1") },
	} {
		a, path := machineACL(t)
		if err := a.AddAgent("other", "fake-2", nil); err != nil {
			t.Fatal(err)
		}
		if err := set(a); !errors.Is(err, ErrTokenInUse) {
			t.Errorf("%s: %v", how, err)
		}
		if name, _ := a.Authenticate("fake-1"); name != "svc" {
			t.Errorf("%s: fake-1 logs in as %q", how, name)
		}
		if name, _ := reload(t, path).Authenticate("fake-1"); name != "svc" {
			t.Errorf("%s: after a restart fake-1 logs in as %q", how, name)
		}
	}
	// Its own token again is not someone else's.
	a, _ := machineACL(t)
	if err := a.UpdateAgent("svc", "fake-1", nil); err != nil {
		t.Error(err)
	}
}

// P-01: a file that gives two identities one token does not load, at a start
// or a reload, and the error names them without the hash.
func TestSharedTokenInFileRefused(t *testing.T) {
	a, path := machineACL(t)
	svc, _ := a.GetAgent("svc")
	data := `{"agents": {"svc": {"name": "svc", "token_hash": "` + svc.TokenHash + `", "permissions": []},
		"box": {"name": "box", "token_hash": "` + svc.TokenHash + `", "permissions": []}}}`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.ReadFileForReload(); err == nil || !strings.Contains(err.Error(), "box, svc") {
		t.Errorf("reload: %v", err)
	}
	_, err := New(path)
	if err == nil || !strings.Contains(err.Error(), "box, svc") || strings.Contains(err.Error(), svc.TokenHash) {
		t.Errorf("start: %v", err)
	}
}

// The documented fix for a shared token (docs/authentication.md, "One token
// per identity"): blank it on every identity, give a manager a fresh one. The
// file then loads, the shared token logs in as nobody, the fresh one works.
func TestSharedTokenRecovery(t *testing.T) {
	_, path := machineACL(t)
	fresh := crypto.HashToken("fresh-manager-token")
	data := `{"agents": {"svc": {"name": "svc", "token_hash": "", "permissions": [{"path": "agents", "actions": ["admin"]}]},
		"box": {"name": "box", "token_hash": "", "permissions": []},
		"ops": {"name": "ops", "token_hash": "` + fresh + `", "permissions": [{"path": "agents", "actions": ["admin"]}]}}}`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	b, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	if name, _ := b.Authenticate("fake-1"); name != "" {
		t.Errorf("the shared token logs in as %s", name)
	}
	if name, _ := b.Authenticate("fresh-manager-token"); name != "ops" {
		t.Errorf("the fresh token logs in as %q", name)
	}
}
