package acl

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/phoenixsec/phoenix/internal/crypto"
	"github.com/phoenixsec/phoenix/internal/fsutil"
)

func testACL() *ACL {
	config := &ACLConfig{
		Agents: map[string]Agent{
			"admin": {
				Name:      "admin",
				TokenHash: crypto.HashToken("admin-token"),
				Permissions: []Permission{
					{Path: "*", Actions: []Action{ActionAdmin}},
				},
			},
			"courier": {
				Name:      "courier",
				TokenHash: crypto.HashToken("courier-token"),
				Permissions: []Permission{
					{Path: "openclaw/*", Actions: []Action{ActionList, ActionReadValue}},
					{Path: "courier/*", Actions: []Action{ActionList, ActionReadValue, ActionWrite}},
					{Path: "infra/*", Actions: []Action{ActionList, ActionReadValue}},
				},
			},
			"openclaw": {
				Name:      "openclaw",
				TokenHash: crypto.HashToken("openclaw-token"),
				Permissions: []Permission{
					{Path: "openclaw/*", Actions: []Action{ActionList, ActionReadValue}},
				},
			},
		},
	}
	return NewFromConfig(config)
}

func TestAuthenticate(t *testing.T) {
	a := testACL()

	name, err := a.Authenticate("admin-token")
	if err != nil {
		t.Fatalf("Authenticate admin: %v", err)
	}
	if name != "admin" {
		t.Fatalf("expected 'admin', got %q", name)
	}

	name, err = a.Authenticate("courier-token")
	if err != nil {
		t.Fatalf("Authenticate courier: %v", err)
	}
	if name != "courier" {
		t.Fatalf("expected 'courier', got %q", name)
	}
}

func TestAuthenticateInvalid(t *testing.T) {
	a := testACL()

	_, err := a.Authenticate("wrong-token")
	if err != ErrUnauthorized {
		t.Fatalf("expected ErrUnauthorized, got %v", err)
	}
}

func TestAuthorizeAdmin(t *testing.T) {
	a := testACL()

	// Admin has wildcard with admin action (covers all actions)
	if err := a.Authorize("admin", "openclaw/api-key", ActionReadValue); err != nil {
		t.Fatalf("admin read openclaw: %v", err)
	}
	if err := a.Authorize("admin", "openclaw/api-key", ActionWrite); err != nil {
		t.Fatalf("admin write openclaw: %v", err)
	}
	if err := a.Authorize("admin", "proxmox/token", ActionDelete); err != nil {
		t.Fatalf("admin delete proxmox: %v", err)
	}
}

func TestAuthorizeCourier(t *testing.T) {
	a := testACL()

	// Courier can read openclaw/*
	if err := a.Authorize("courier", "openclaw/api-key", ActionReadValue); err != nil {
		t.Fatalf("courier read openclaw: %v", err)
	}

	// Courier can read+write courier/*
	if err := a.Authorize("courier", "courier/config", ActionWrite); err != nil {
		t.Fatalf("courier write courier: %v", err)
	}

	// Courier CANNOT write to openclaw/*
	if err := a.Authorize("courier", "openclaw/api-key", ActionWrite); err != ErrAccessDenied {
		t.Fatalf("courier should not write openclaw, got %v", err)
	}

	// Courier CANNOT read proxmox/*
	if err := a.Authorize("courier", "proxmox/admin-token", ActionReadValue); err != ErrAccessDenied {
		t.Fatalf("courier should not read proxmox, got %v", err)
	}
}

func TestAuthorizeOpenClaw(t *testing.T) {
	a := testACL()

	// OpenClaw can read its own secrets
	if err := a.Authorize("openclaw", "openclaw/api-key", ActionReadValue); err != nil {
		t.Fatalf("openclaw read own: %v", err)
	}

	// OpenClaw CANNOT read proxmox secrets
	if err := a.Authorize("openclaw", "proxmox/admin-token", ActionReadValue); err != ErrAccessDenied {
		t.Fatalf("openclaw should not read proxmox, got %v", err)
	}

	// OpenClaw CANNOT write its own secrets
	if err := a.Authorize("openclaw", "openclaw/api-key", ActionWrite); err != ErrAccessDenied {
		t.Fatalf("openclaw should not write, got %v", err)
	}
}

func TestMatchPath(t *testing.T) {
	tests := []struct {
		pattern string
		path    string
		match   bool
	}{
		{"*", "anything/here", true},
		{"*", "deep/nested/path", true},
		{"openclaw/*", "openclaw/api-key", true},
		{"openclaw/*", "openclaw/token", true},
		{"openclaw/*", "openclaw/deep/nested", false}, // single level only
		{"openclaw/*", "other/api-key", false},
		{"openclaw/**", "openclaw/api-key", true},
		{"openclaw/**", "openclaw/deep/nested", true}, // recursive
		{"openclaw/**", "other/api-key", false},
		{"openclaw/api-key", "openclaw/api-key", true}, // exact
		{"openclaw/api-key", "openclaw/other", false},
	}

	for _, tt := range tests {
		got := matchPath(tt.pattern, tt.path)
		if got != tt.match {
			t.Errorf("matchPath(%q, %q) = %v, want %v", tt.pattern, tt.path, got, tt.match)
		}
	}
}

func TestHasAction(t *testing.T) {
	actions := []Action{ActionReadValue, ActionWrite}

	if !hasAction(actions, ActionReadValue) {
		t.Error("should have read_value")
	}
	if hasAction(actions, ActionList) {
		t.Error("read_value should not imply list")
	}
	if !hasAction(actions, ActionWrite) {
		t.Error("should have write")
	}
	if hasAction(actions, ActionDelete) {
		t.Error("should not have delete")
	}

	// Admin action grants everything
	adminActions := []Action{ActionAdmin}
	if !hasAction(adminActions, ActionReadValue) {
		t.Error("admin should cover read")
	}
	if !hasAction(adminActions, ActionDelete) {
		t.Error("admin should cover delete")
	}
}

func TestAddAndRemoveAgent(t *testing.T) {
	a := NewFromConfig(&ACLConfig{Agents: make(map[string]Agent)})

	err := a.AddAgent("test", "test-token", []Permission{
		{Path: "test/*", Actions: []Action{ActionList, ActionReadValue}},
	})
	if err != nil {
		t.Fatalf("AddAgent: %v", err)
	}

	name, err := a.Authenticate("test-token")
	if err != nil {
		t.Fatalf("Authenticate new agent: %v", err)
	}
	if name != "test" {
		t.Fatalf("expected 'test', got %q", name)
	}

	err = a.RemoveAgent("test")
	if err != nil {
		t.Fatalf("RemoveAgent: %v", err)
	}

	_, err = a.Authenticate("test-token")
	if err != ErrUnauthorized {
		t.Fatalf("expected ErrUnauthorized after remove, got %v", err)
	}
}

func TestValidatePermissions(t *testing.T) {
	tests := []struct {
		name    string
		perms   []Permission
		wantErr bool
	}{
		{"valid", []Permission{{Path: "ns/*", Actions: []Action{ActionList, ActionReadValue, ActionWrite}}}, false},
		{"empty path", []Permission{{Path: "", Actions: []Action{ActionList, ActionReadValue}}}, true},
		{"no actions", []Permission{{Path: "ns/*", Actions: []Action{}}}, true},
		{"invalid action", []Permission{{Path: "ns/*", Actions: []Action{"rread"}}}, true},
		{"mixed valid and invalid", []Permission{{Path: "ns/*", Actions: []Action{ActionList, ActionReadValue, "bogus"}}}, true},
		{"nil perms", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidatePermissions(tt.perms)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ValidatePermissions() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestGetAgent(t *testing.T) {
	a := testACL()

	agent, err := a.GetAgent("courier")
	if err != nil {
		t.Fatalf("GetAgent: %v", err)
	}
	if agent.Name != "courier" {
		t.Fatalf("expected name 'courier', got %q", agent.Name)
	}
	if len(agent.Permissions) != 3 {
		t.Fatalf("expected 3 permissions, got %d", len(agent.Permissions))
	}
}

func TestGetAgentNotFound(t *testing.T) {
	a := testACL()

	_, err := a.GetAgent("nonexistent")
	if err != ErrAgentNotFound {
		t.Fatalf("expected ErrAgentNotFound, got %v", err)
	}
}

func TestAddAgentDuplicate(t *testing.T) {
	a := NewFromConfig(&ACLConfig{Agents: make(map[string]Agent)})

	err := a.AddAgent("agent", "token1", []Permission{
		{Path: "ns1/*", Actions: []Action{ActionList, ActionReadValue}},
	})
	if err != nil {
		t.Fatalf("first AddAgent: %v", err)
	}

	// Second AddAgent with same name should return ErrAgentExists
	err = a.AddAgent("agent", "token2", []Permission{
		{Path: "ns2/*", Actions: []Action{ActionWrite}},
	})
	if err != ErrAgentExists {
		t.Fatalf("expected ErrAgentExists, got %v", err)
	}

	// Original token and permissions should be preserved
	name, err := a.Authenticate("token1")
	if err != nil {
		t.Fatalf("original token should still work: %v", err)
	}
	if name != "agent" {
		t.Fatalf("expected 'agent', got %q", name)
	}

	agent, _ := a.GetAgent("agent")
	if agent.Permissions[0].Path != "ns1/*" {
		t.Fatalf("expected original 'ns1/*', got %q", agent.Permissions[0].Path)
	}
}

func TestListAgents(t *testing.T) {
	a := testACL()
	names := a.ListAgents()

	if len(names) != 3 {
		t.Fatalf("expected 3 agents, got %d", len(names))
	}

	// Check all expected agents are present (order not guaranteed)
	found := map[string]bool{}
	for _, n := range names {
		found[n] = true
	}
	for _, expected := range []string{"admin", "courier", "openclaw"} {
		if !found[expected] {
			t.Fatalf("missing agent %q in list", expected)
		}
	}
}

func TestRemoveAgentNotFound(t *testing.T) {
	a := NewFromConfig(&ACLConfig{Agents: make(map[string]Agent)})
	err := a.RemoveAgent("nonexistent")
	if err != ErrAgentNotFound {
		t.Fatalf("expected ErrAgentNotFound, got %v", err)
	}
}

func TestFilePersistence(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/acl.json"

	a1, _ := New(path)
	a1.AddAgent("test", "token123", []Permission{
		{Path: "ns/*", Actions: []Action{ActionList, ActionReadValue}},
	})
	a1.Save()

	a2, err := New(path)
	if err != nil {
		t.Fatalf("reload ACL: %v", err)
	}

	name, err := a2.Authenticate("token123")
	if err != nil {
		t.Fatalf("auth after reload: %v", err)
	}
	if name != "test" {
		t.Fatalf("expected 'test', got %q", name)
	}
}

func TestRemoveAgentPersists(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/acl.json"

	a1, _ := New(path)
	a1.AddAgent("ephemeral", "tok1", []Permission{
		{Path: "ns/*", Actions: []Action{ActionList, ActionReadValue}},
	})
	a1.AddAgent("keeper", "tok2", []Permission{
		{Path: "ns/*", Actions: []Action{ActionList, ActionReadValue}},
	})

	// Remove one agent
	if err := a1.RemoveAgent("ephemeral"); err != nil {
		t.Fatalf("remove: %v", err)
	}

	// Reload from disk — removed agent must stay gone
	a2, err := New(path)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}

	if _, err := a2.Authenticate("tok1"); err == nil {
		t.Fatal("removed agent 'ephemeral' should not authenticate after reload")
	}
	if _, err := a2.Authenticate("tok2"); err != nil {
		t.Fatalf("surviving agent 'keeper' should still authenticate: %v", err)
	}
}

func TestAddAgentConcurrent(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/acl.json"

	a, _ := New(path)

	// Concurrently add 20 agents
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			name := fmt.Sprintf("agent-%d", i)
			token := fmt.Sprintf("token-%d", i)
			a.AddAgent(name, token, []Permission{
				{Path: "ns/*", Actions: []Action{ActionList, ActionReadValue}},
			})
		}(i)
	}
	wg.Wait()

	// All 20 must be present in memory
	agents := a.ListAgents()
	if len(agents) != 20 {
		t.Fatalf("expected 20 agents, got %d", len(agents))
	}

	// Reload from disk — all 20 must survive
	a2, err := New(path)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	agents2 := a2.ListAgents()
	if len(agents2) != 20 {
		t.Fatalf("expected 20 agents after reload, got %d", len(agents2))
	}
}

// The old "read" shorthand is refused by name, both in an ACL file (startup
// fails, naming each agent and path) and through ValidatePermissions.
func TestRemovedReadActionRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "acl.json")
	data := `{"agents": {"old": {"name": "old", "token_hash": "x", "permissions": [{"path": "ns/*", "actions": ["read"]}]}}}`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	_, err := New(path)
	if err == nil || !strings.Contains(err.Error(), `agent "old" path "ns/*"`) || !strings.Contains(err.Error(), "read_value") {
		t.Fatalf("ACL file with read: %v", err)
	}
	err = ValidatePermissions([]Permission{{Path: "ns/*", Actions: []Action{"read"}}})
	if err == nil || !strings.Contains(err.Error(), "was removed") {
		t.Fatalf("ValidatePermissions with read: %v", err)
	}
}

func TestAuthorizeListOnly(t *testing.T) {
	config := &ACLConfig{
		Agents: map[string]Agent{
			"lister": {
				Name:      "lister",
				TokenHash: crypto.HashToken("lister-token"),
				Permissions: []Permission{
					{Path: "test/*", Actions: []Action{ActionList}},
				},
			},
		},
	}
	a := NewFromConfig(config)

	if err := a.Authorize("lister", "test/secret", ActionList); err != nil {
		t.Fatalf("lister should be allowed to list: %v", err)
	}
	if err := a.Authorize("lister", "test/secret", ActionReadValue); err != ErrAccessDenied {
		t.Fatalf("lister should be denied read_value, got %v", err)
	}
}

func TestAuthorizeReadValueOnly(t *testing.T) {
	config := &ACLConfig{
		Agents: map[string]Agent{
			"reader": {
				Name:      "reader",
				TokenHash: crypto.HashToken("reader-token"),
				Permissions: []Permission{
					{Path: "test/*", Actions: []Action{ActionReadValue}},
				},
			},
		},
	}
	a := NewFromConfig(config)

	if err := a.Authorize("reader", "test/secret", ActionReadValue); err != nil {
		t.Fatalf("reader should be allowed read_value: %v", err)
	}
	if err := a.Authorize("reader", "test/secret", ActionList); err != ErrAccessDenied {
		t.Fatalf("reader should be denied list, got %v", err)
	}
}

func TestAuthorizeLegacyReadBackcompat(t *testing.T) {
	config := &ACLConfig{
		Agents: map[string]Agent{
			"legacy": {
				Name:      "legacy",
				TokenHash: crypto.HashToken("legacy-token"),
				Permissions: []Permission{
					{Path: "test/*", Actions: []Action{ActionList, ActionReadValue}},
				},
			},
		},
	}
	a := NewFromConfig(config)

	if err := a.Authorize("legacy", "test/secret", ActionList); err != nil {
		t.Fatalf("legacy read should grant list: %v", err)
	}
	if err := a.Authorize("legacy", "test/secret", ActionReadValue); err != nil {
		t.Fatalf("legacy read should grant read_value: %v", err)
	}
}

func TestValidatePermissionsNewActions(t *testing.T) {
	perms := []Permission{
		{Path: "ns/*", Actions: []Action{ActionList}},
		{Path: "ns/*", Actions: []Action{ActionReadValue}},
		{Path: "ns/*", Actions: []Action{ActionList, ActionReadValue, ActionWrite}},
	}
	if err := ValidatePermissions(perms); err != nil {
		t.Fatalf("new actions should be valid: %v", err)
	}
}

func TestSetAgentSealKey(t *testing.T) {
	a := NewFromConfig(&ACLConfig{Agents: make(map[string]Agent)})
	a.AddAgent("test", "tok", []Permission{{Path: "ns/*", Actions: []Action{ActionList, ActionReadValue}}})

	// Valid 32-byte key in base64
	validKey := keyA

	if err := a.SetAgentSealKey("test", validKey); err != nil {
		t.Fatalf("SetAgentSealKey: %v", err)
	}

	got, err := a.GetAgentSealKey("test")
	if err != nil {
		t.Fatalf("GetAgentSealKey: %v", err)
	}
	if got != validKey {
		t.Errorf("seal key = %q, want %q", got, validKey)
	}
}

func TestSetAgentSealKeyNotFound(t *testing.T) {
	a := NewFromConfig(&ACLConfig{Agents: make(map[string]Agent)})

	if err := a.SetAgentSealKey("nonexistent", keyA); err != ErrAgentNotFound {
		t.Errorf("expected ErrAgentNotFound, got %v", err)
	}
}

func TestSetAgentSealKeyBadBase64(t *testing.T) {
	a := NewFromConfig(&ACLConfig{Agents: make(map[string]Agent)})
	a.AddAgent("test", "tok", []Permission{{Path: "ns/*", Actions: []Action{ActionList, ActionReadValue}}})

	if err := a.SetAgentSealKey("test", "not-valid-base64!!!"); err == nil {
		t.Error("expected error for bad base64")
	}
}

func TestSetAgentSealKeyWrongSize(t *testing.T) {
	a := NewFromConfig(&ACLConfig{Agents: make(map[string]Agent)})
	a.AddAgent("test", "tok", []Permission{{Path: "ns/*", Actions: []Action{ActionList, ActionReadValue}}})

	// 16 bytes instead of 32
	shortKey := "AAAAAAAAAAAAAAAAAAAAAA=="
	if err := a.SetAgentSealKey("test", shortKey); err == nil {
		t.Error("expected error for wrong key size")
	}
}

func TestGetAgentSealKeyNoKey(t *testing.T) {
	a := NewFromConfig(&ACLConfig{Agents: make(map[string]Agent)})
	a.AddAgent("test", "tok", []Permission{{Path: "ns/*", Actions: []Action{ActionList, ActionReadValue}}})

	got, err := a.GetAgentSealKey("test")
	if err != nil {
		t.Fatalf("GetAgentSealKey: %v", err)
	}
	if got != "" {
		t.Errorf("expected empty seal key, got %q", got)
	}
}

func TestGetAgentSealKeyNotFound(t *testing.T) {
	a := NewFromConfig(&ACLConfig{Agents: make(map[string]Agent)})

	_, err := a.GetAgentSealKey("nonexistent")
	if err != ErrAgentNotFound {
		t.Errorf("expected ErrAgentNotFound, got %v", err)
	}
}

func TestSealKeyPersistence(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/acl.json"

	a1, _ := New(path)
	a1.AddAgent("test", "tok", []Permission{{Path: "ns/*", Actions: []Action{ActionList, ActionReadValue}}})

	validKey := keyA
	if err := a1.SetAgentSealKey("test", validKey); err != nil {
		t.Fatalf("SetAgentSealKey: %v", err)
	}

	// Reload from disk
	a2, err := New(path)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}

	got, err := a2.GetAgentSealKey("test")
	if err != nil {
		t.Fatalf("GetAgentSealKey after reload: %v", err)
	}
	if got != validKey {
		t.Errorf("seal key after reload = %q, want %q", got, validKey)
	}
}

func TestSealKeyBackwardCompat(t *testing.T) {
	// Simulate loading an old ACL config with no seal_public_key field
	dir := t.TempDir()
	path := dir + "/acl.json"

	oldConfig := `{"agents":{"legacy":{"name":"legacy","token_hash":"sha256:abc","permissions":[{"path":"ns/*","actions":["list"]}]}}}`
	if err := os.WriteFile(path, []byte(oldConfig), 0600); err != nil {
		t.Fatalf("writing old config: %v", err)
	}

	a, err := New(path)
	if err != nil {
		t.Fatalf("loading old config: %v", err)
	}

	got, err := a.GetAgentSealKey("legacy")
	if err != nil {
		t.Fatalf("GetAgentSealKey: %v", err)
	}
	if got != "" {
		t.Errorf("expected empty seal key for old config, got %q", got)
	}
}

func TestUpdateAgentPreservesSealKey(t *testing.T) {
	a := NewFromConfig(&ACLConfig{Agents: make(map[string]Agent)})
	a.AddAgent("test", "tok1", []Permission{{Path: "ns/*", Actions: []Action{ActionList, ActionReadValue}}})

	validKey := keyA
	a.SetAgentSealKey("test", validKey)

	// UpdateAgent with new token and permissions
	if err := a.UpdateAgent("test", "tok2", []Permission{{Path: "other/*", Actions: []Action{ActionWrite}}}); err != nil {
		t.Fatalf("UpdateAgent: %v", err)
	}

	got, err := a.GetAgentSealKey("test")
	if err != nil {
		t.Fatalf("GetAgentSealKey after update: %v", err)
	}
	if got != validKey {
		t.Errorf("seal key after UpdateAgent = %q, want %q (should be preserved)", got, validKey)
	}
}

func TestSetAgentSealKeyOverwrite(t *testing.T) {
	a := NewFromConfig(&ACLConfig{Agents: make(map[string]Agent)})
	a.AddAgent("test", "tok", []Permission{{Path: "ns/*", Actions: []Action{ActionList, ActionReadValue}}})

	key1 := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	key2 := "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="

	a.SetAgentSealKey("test", key1)
	a.SetAgentSealKey("test", key2)

	got, _ := a.GetAgentSealKey("test")
	if got != key2 {
		t.Errorf("seal key = %q, want %q (should be overwritten)", got, key2)
	}
}

// Each newly issued token gets its own credential ID, also when the same token
// is issued again; changing only permissions keeps it.
func TestCredentialID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "acl.json")
	a, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	id := func() string {
		t.Helper()
		b, err := New(path) // what a restart would read
		if err != nil {
			t.Fatal(err)
		}
		agent, err := b.GetAgent("x")
		if err != nil {
			t.Fatal(err)
		}
		return agent.CredentialID
	}
	step := func(what string, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		if got := id(); got == "" || seen[got] {
			t.Errorf("%s: credential ID %q is empty or reused", what, got)
		} else {
			seen[got] = true
		}
	}
	step("add", a.AddAgent("x", "one", nil))
	before := id()
	if err := a.UpdateAgent("x", "one", []Permission{{Path: "a", Actions: []Action{ActionList}}}); err != nil {
		t.Fatal(err)
	}
	if id() != before {
		t.Error("same token: credential ID changed")
	}
	step("new token", a.UpdateAgent("x", "two", nil))
	step("back to the old token", a.UpdateAgent("x", "one", nil))
	if err := a.RemoveAgent("x"); err != nil {
		t.Fatal(err)
	}
	step("delete and add again", a.AddAgent("x", "one", nil))
}

// A save whose directory sync failed may not survive a power cut, so the token
// change is not reported as done.
func TestTokenChangeNotDoneUntilDurable(t *testing.T) {
	a, err := New(filepath.Join(t.TempDir(), "acl.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.AddAgent("x", "one", nil); err != nil {
		t.Fatal(err)
	}
	if reflect.ValueOf(a.writeFile).Pointer() != reflect.ValueOf(fsutil.WriteFileAtomicStrict).Pointer() {
		t.Error("the ACL file is not saved with fsutil.WriteFileAtomicStrict")
	}
	a.writeFile = func(p string, data []byte, perm os.FileMode) error {
		return fsutil.WriteFileAtomicStrictOps(p, data, perm, fsutil.AtomicOps{SyncDir: func(string) error { return errors.New("no sync") }})
	}
	for what, err := range map[string]error{"update": a.UpdateAgent("x", "two", nil), "remove": a.RemoveAgent("x")} {
		if !errors.Is(err, fsutil.ErrDirSyncFailed) {
			t.Errorf("%s: %v, want ErrDirSyncFailed", what, err)
		}
	}
}

// diskFaults are the two ways a save can fail: nothing was written, or the file
// was replaced and only the directory sync failed.
func diskFaults(write func(string, []byte, os.FileMode) error) map[string]func(string, []byte, os.FileMode) error {
	return map[string]func(string, []byte, os.FileMode) error{
		"disk full": func(string, []byte, os.FileMode) error { return syscall.ENOSPC },
		"dir sync failed": func(p string, d []byte, m os.FileMode) error {
			return errors.Join(write(p, d, m), fsutil.ErrDirSyncFailed)
		},
	}
}

// A change answered with an error gives nobody any access: not now, not by the
// next save that works, and not after a restart. A replaced token stays dead
// all the same; a token that was not replaced, or is the caller's own, works on.
func TestFailedSaveGivesNothing(t *testing.T) {
	keys := []string{keyA, keyB}
	all := []Permission{{Path: "**", Actions: []Action{ActionAdmin}}}
	for name := range diskFaults(nil) {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "acl.json")
			a, err := New(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := errors.Join(a.AddAgent("same", "fake-1", nil), a.SetAgentSealKey("same", keys[0]),
				a.AddAgent("replaced", "fake-2", nil), a.AddAgent("own", "fake-3", nil),
				a.AddAgent("set", "fake-4", nil), a.AddAgent("setown", "fake-5", nil),
				a.AddTokenlessAgent("box", nil, LabelChange{})); err != nil {
				t.Fatal(err)
			}
			write := a.writeFile
			a.writeFile = diskFaults(write)[name]
			if a.AddAgent("late", "fake-late", all) == nil || a.SetAgentSealKey("same", keys[1]) == nil ||
				a.UpdateAgent("same", "fake-1", all) == nil || a.UpdateOwnAgent("own", "fake-own", all, LabelChange{}) == nil ||
				a.AddTokenlessAgent("latebox", all, LabelChange{}) == nil || a.SetToken("box", "fake-box") == nil {
				t.Fatal("all should fail")
			}
			if err := a.UpdateAgent("replaced", "fake-new", all); !errors.Is(err, ErrReplacedNotSaved) {
				t.Fatalf("replacing: %v, want ErrReplacedNotSaved", err)
			}
			if err := a.SetToken("set", "fake-set"); !errors.Is(err, ErrReplacedNotSaved) {
				t.Fatalf("setting: %v, want ErrReplacedNotSaved", err)
			}
			if err := a.SetOwnToken("setown", "fake-setown"); !errors.Is(err, ErrOwnNotSaved) {
				t.Fatalf("setting its own: %v, want ErrOwnNotSaved", err)
			}
			check := func(when string, x *ACL) {
				t.Helper()
				for of, c := range map[string]struct {
					tok  string
					want bool
				}{"set, old": {"fake-4", false}, "set, new": {"fake-set", false}, "setown, old": {"fake-5", true},
					"setown, new": {"fake-setown", false}, "box": {"fake-box", false},
					"same": {"fake-1", true}, "replaced, old": {"fake-2", false}, "own, old": {"fake-3", true},
					"late": {"fake-late", false}, "replaced, new": {"fake-new", false}, "own, new": {"fake-own", false}} {
					if _, err := x.Authenticate(c.tok); (err == nil) != c.want {
						t.Errorf("%s: token of %s works %v, want %v", when, of, err == nil, c.want)
					}
				}
				for _, agent := range []string{"same", "replaced", "own", "late", "latebox"} {
					if x.Authorize(agent, "x/y", ActionWrite) == nil {
						t.Errorf("%s: %s got wider permissions", when, agent)
					}
				}
				if key, _ := x.GetAgentSealKey("same"); key != keys[0] {
					t.Errorf("%s: the seal key changed", when)
				}
			}
			check("now", a)
			a.writeFile = write
			a.retrySave()
			check("after the retry", a)
			again, err := New(path)
			if err != nil {
				t.Fatal(err)
			}
			check("after a restart", again)
			if err := a.UpdateAgent("replaced", "fake-new", all); err != nil {
				t.Fatal(err)
			}
			if _, err := a.Authenticate("fake-new"); err != nil {
				t.Error("running it again did not put the new token in force")
			}
		})
	}
}

// Access taken away is gone at once when the save fails, says so, and is saved
// by the next retry.
func TestFailedRemovalIsRetried(t *testing.T) {
	path := filepath.Join(t.TempDir(), "acl.json")
	a, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(a.AddAgent("gone", "fake-1", nil), a.AddAgent("reader", "fake-2", nil),
		a.StageAlways("reader", AlwaysOrigin{RequestID: "req_1", By: "someone"}, []string{"infra/a"}, "", func(Agent) error { return nil }),
		a.FinishAlways("reader", "req_1", true, "", func(Agent) error { return nil })); err != nil {
		t.Fatal(err)
	}
	write := a.writeFile
	a.writeFile = diskFaults(write)["disk full"]
	if _, err := a.RemoveAlways("reader", "infra/a", "req_1"); err == nil || a.RemoveAgent("gone") == nil {
		t.Fatal("both removals should fail")
	}
	check := func(when string, x *ACL) {
		t.Helper()
		if _, err := x.Authenticate("fake-1"); err == nil || x.Authorize("reader", "infra/a", ActionReadValue) == nil {
			t.Errorf("%s: access that was taken away works", when)
		}
	}
	check("now", a)
	a.retrySave() // still full
	a.writeFile = write
	a.retrySave()
	again, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	check("after the retry and a restart", again)
	if len(a.ListAlways()) != 0 {
		t.Error("the saved removal is still listed as unsaved")
	}
}

// R2-01: when the file holds a refused change (the rename happened, the
// directory sync failed) and taking it back cannot be saved either, it is
// retried at once and then every refusedRetry, not at the next interval.
func TestRefusedChangeOnDiskRetriedSoon(t *testing.T) {
	defer func(d time.Duration) { refusedRetry = d }(refusedRetry) // runs after the worker ended
	refusedRetry = 5 * time.Millisecond
	path := filepath.Join(t.TempDir(), "acl.json")
	a, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	write := a.writeFile
	var calls atomic.Int32
	a.writeFile = func(p string, d []byte, m os.FileMode) error {
		switch n := calls.Add(1); {
		case n == 1: // the change: renamed in, the sync failed
			return errors.Join(write(p, d, m), fsutil.ErrDirSyncFailed)
		case n <= 4: // taking it back, then the worker's first two tries
			return syscall.ENOSPC
		}
		return write(p, d, m)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.RetrySaves(ctx, time.Hour); close(done) }()
	defer func() { cancel(); <-done }()
	if a.AddAgent("late", "fake-late", nil) == nil {
		t.Fatal("no error")
	}
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if again, err := New(path); err == nil {
			if _, err := again.GetAgent("late"); err != nil {
				if calls.Load() < 5 {
					t.Errorf("saved after %d writes", calls.Load())
				}
				return
			}
		}
	}
	t.Errorf("the file still holds the refused identity after %d writes", calls.Load())
}
