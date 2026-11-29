package api

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/phoenixsec/phoenix/internal/acl"
	"github.com/phoenixsec/phoenix/internal/audit"
	"github.com/phoenixsec/phoenix/internal/change"
	"github.com/phoenixsec/phoenix/internal/config"
	"github.com/phoenixsec/phoenix/internal/policy"
	"github.com/phoenixsec/phoenix/internal/settings"
	"github.com/phoenixsec/phoenix/internal/store"
)

// changeEnv is a server with files on disk and four identities:
// ops (admin on agents and policy), vector (ask on both), worker (neither) and
// admin (admin on everything).
type changeEnv struct {
	t        *testing.T
	dir      string
	srv      *Server
	switches *settings.Store
}

func newChangeEnv(t *testing.T, cfg config.PermissionChangesConfig) *changeEnv {
	t.Helper()
	e := &changeEnv{t: t, dir: t.TempDir()}
	a, err := acl.New(filepath.Join(e.dir, "acl.json"))
	if err != nil {
		t.Fatal(err)
	}
	for name, perms := range map[string]string{
		"admin": "*:admin", "ops": "agents:admin;policy:admin", "vector": "agents:ask;policy:ask", "worker": "app/*:list",
	} {
		var ps []acl.Permission
		for _, rule := range strings.Split(perms, ";") {
			path, act, _ := strings.Cut(rule, ":")
			ps = append(ps, acl.Permission{Path: path, Actions: []acl.Action{acl.Action(act)}})
		}
		if err := a.AddAgent(name, name+"-token", ps); err != nil {
			t.Fatal(err)
		}
	}
	st, err := store.New(filepath.Join(e.dir, "store.json"), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(e.dir, "audit.log")
	al, err := audit.NewLogger(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { al.Close() })
	e.srv = NewServer(store.NewFileBackend(st), a, al, auditPath)
	policyPath := filepath.Join(e.dir, "policy.json")
	if err := os.WriteFile(policyPath, []byte(`{"attestation": {}}`), 0600); err != nil {
		t.Fatal(err)
	}
	pe, err := policy.LoadFile(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	e.srv.SetPolicy(pe)
	e.switches = settings.Open(filepath.Join(e.dir, "dashboard-settings.json"))
	e.srv.SetSettings(e.switches, nil)
	cs, err := change.Open(filepath.Join(e.dir, "changes.json"))
	if err != nil {
		t.Fatal(err)
	}
	e.srv.SetChanges(cs, cfg)
	return e
}

// call sends one request as who and decodes the reply.
func (e *changeEnv) call(who, method, path string, body any) (int, changeReply, string) {
	e.t.Helper()
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(method, path, strings.NewReader(string(b)))
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set("Authorization", "Bearer "+who+"-token")
	w := httptest.NewRecorder()
	e.srv.ServeHTTP(w, req)
	var r changeReply
	json.Unmarshal(w.Body.Bytes(), &r)
	return w.Code, r, w.Body.String()
}

func (e *changeEnv) perms(who, agent, op, path string, acts ...acl.Action) (int, changeReply, string) {
	return e.call(who, "POST", "/v1/agents/"+agent+"/permissions", map[string]any{"op": op, "permissions": []acl.Permission{{Path: path, Actions: acts}}})
}

func (e *changeEnv) can(agent, path string, act acl.Action) bool {
	return e.srv.acl.Authorize(agent, path, act) == nil
}

// admin applies at once, ask waits for a person, neither is refused.
func TestChangeRouting(t *testing.T) {
	e := newChangeEnv(t, config.PermissionChangesConfig{})
	if code, r, body := e.perms("ops", "worker", "add", "app/*", acl.ActionReadValue); code != 200 || r.Status != "applied" || !e.can("worker", "app/x", acl.ActionReadValue) {
		t.Fatalf("admin: %d %s", code, body)
	}
	code, r, body := e.perms("vector", "worker", "add", "logs/**", acl.ActionList)
	if code != 202 || r.Status != "asked" || e.can("worker", "logs/x", acl.ActionList) || !strings.Contains(r.Message, "ask, not admin") {
		t.Fatalf("ask: %d %s", code, body)
	}
	if code, _, body := e.perms("worker", "worker", "add", "logs/**", acl.ActionList); code != 403 {
		t.Fatalf("neither: %d %s", code, body)
	}
	// A person approves; the change is in force and recorded.
	c, err := e.srv.ApproveChange(r.Request.ID, "dashboard@192.0.2.9", "192.0.2.9")
	if err != nil || !e.can("worker", "logs/x", acl.ActionList) || c.ApprovedBy != "dashboard@192.0.2.9" {
		t.Fatalf("approve: %v", err)
	}
	if _, err := e.srv.ApproveChange(r.Request.ID, "dashboard@192.0.2.9", "192.0.2.9"); err == nil {
		t.Error("approved twice")
	}
}

// Giving yourself more waits for a person unless the config and the page both
// allow it live. Taking from yourself is live.
func TestSelfWidening(t *testing.T) {
	e := newChangeEnv(t, config.PermissionChangesConfig{})
	if code, r, _ := e.perms("ops", "ops", "add", "app/*", acl.ActionReadValue); code != 202 || !strings.Contains(r.Message, "self_widen") {
		t.Errorf("default: %d %+v", code, r)
	}
	if code, _, _ := e.perms("ops", "ops", "add", "app/*", acl.ActionList); code != 202 {
		t.Errorf("default, another: %d", code)
	}
	e = newChangeEnv(t, config.PermissionChangesConfig{SelfWiden: config.SelfWidenLive})
	if code, _, body := e.perms("ops", "ops", "add", "app/*", acl.ActionReadValue); code != 200 {
		t.Errorf("config live: %d %s", code, body)
	}
	if err := e.switches.Set(settings.SelfWidenLive, false); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := e.perms("ops", "ops", "add", "logs/*", acl.ActionList); code != 202 {
		t.Errorf("page switched off: %d", code)
	}
	if code, _, body := e.perms("ops", "ops", "remove", "app/*"); code != 200 {
		t.Errorf("taking away: %d %s", code, body)
	}
	// agent create --force on yourself can't skip it.
	if code, _, body := e.call("ops", "POST", "/v1/agents?force=true", map[string]any{"name": "ops", "token": "ops-token",
		"permissions": []acl.Permission{{Path: "*", Actions: []acl.Action{acl.ActionAdmin}}}}); code != 403 || !strings.Contains(body, "agent permissions") {
		t.Errorf("force on itself: %d %s", code, body)
	}
}

// With the page's "apply at once" off, every change by an agent waits.
func TestEveryChangeAsks(t *testing.T) {
	e := newChangeEnv(t, config.PermissionChangesConfig{SelfWiden: config.SelfWidenLive})
	if err := e.switches.Set(settings.LiveChanges, false); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := e.perms("ops", "worker", "add", "app/*", acl.ActionReadValue); code != 202 || e.can("worker", "app/x", acl.ActionReadValue) {
		t.Errorf("permissions: %d", code)
	}
	if code, _, _ := e.call("ops", "POST", "/v1/policy/rules", map[string]any{"op": "set", "path": "app/*", "rule": map[string]any{"require_sealed": true}}); code != 202 {
		t.Errorf("policy: %d", code)
	}
	if code, _, _ := e.call("admin", "POST", "/v1/agents?force=true", map[string]any{"name": "worker", "token": "worker-token",
		"permissions": []acl.Permission{{Path: "*", Actions: []acl.Action{acl.ActionReadValue}}}}); code != 403 {
		t.Errorf("force: %d", code)
	}
}

// Undo puts it back, refuses after a later change, and an approval made stale
// by another change is refused and closed.
func TestUndoAndStaleApproval(t *testing.T) {
	e := newChangeEnv(t, config.PermissionChangesConfig{})
	_, first, _ := e.perms("ops", "worker", "add", "a/*", acl.ActionList)
	_, asked, _ := e.perms("vector", "worker", "add", "c/*", acl.ActionList)
	_, second, _ := e.perms("ops", "worker", "add", "b/*", acl.ActionList)
	if code, _, body := e.call("ops", "POST", "/v1/changes/"+first.Change.ID+"/undo", nil); code != 409 || !strings.Contains(body, second.Change.ID) {
		t.Errorf("undo under a later change: %d %s", code, body)
	}
	if _, err := e.srv.ApproveChange(asked.Request.ID, "dashboard@x", "x"); err == nil || e.can("worker", "c/x", acl.ActionList) {
		t.Errorf("stale approval: %v", err)
	}
	if rq, _ := e.srv.changes.store.Get(asked.Request.ID); rq.Status != change.Failed {
		t.Errorf("stale request is %s", rq.Status)
	}
	if code, _, body := e.call("ops", "POST", "/v1/changes/"+second.Change.ID+"/undo", nil); code != 200 || e.can("worker", "b/x", acl.ActionList) {
		t.Errorf("undo: %d %s", code, body)
	}
}

// Each change is one audit line with before and after, and never a token.
func TestChangeAuditLine(t *testing.T) {
	e := newChangeEnv(t, config.PermissionChangesConfig{})
	_, r, _ := e.perms("ops", "worker", "add", "app/*", acl.ActionReadValue)
	data, _ := os.ReadFile(filepath.Join(e.dir, "audit.log"))
	var found bool
	for _, line := range strings.Split(string(data), "\n") {
		var en audit.Entry
		if json.Unmarshal([]byte(line), &en) != nil || en.Action != "permissions.change" {
			continue
		}
		found = true
		md := en.Metadata
		if en.Agent != "ops" || en.Path != "worker" || md["change_id"] != r.Change.ID || !strings.Contains(md["after"], "read_value") || md["before"] == "" || md["how"] != "live" {
			t.Errorf("line: %+v", en)
		}
	}
	if !found {
		t.Fatal("no audit line")
	}
	for _, tok := range []string{"worker-token", "ops-token", "token_hash"} {
		if strings.Contains(string(data), tok) {
			t.Errorf("the audit log holds %q", tok)
		}
	}
}

// Rules for secrets: set at once and enforced, refused for a hand edit.
func TestPolicyChange(t *testing.T) {
	e := newChangeEnv(t, config.PermissionChangesConfig{})
	code, _, body := e.call("ops", "POST", "/v1/policy/rules", map[string]any{"op": "set", "path": "app/*", "rule": map[string]any{"source_ip": []string{"192.0.2.1"}}})
	if code != 200 || e.srv.policy.Evaluate("app/x", &policy.RequestContext{SourceIP: "198.51.100.1"}) == nil {
		t.Fatalf("set: %d %s", code, body)
	}
	if err := os.WriteFile(filepath.Join(e.dir, "policy.json"), []byte(`{"attestation": {}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if code, _, body := e.call("ops", "POST", "/v1/policy/rules", map[string]any{"op": "remove", "path": "app/*"}); code != 409 || !strings.Contains(body, "phoenix reload policy") {
		t.Errorf("hand edit: %d %s", code, body)
	}
	if code, _, body := e.call("ops", "POST", "/v1/reload", map[string]any{"file": "policy"}); code != 200 || e.srv.policy.Rule("app/*") != nil {
		t.Errorf("reload: %d %s", code, body)
	}
	if code, _, _ := e.call("worker", "POST", "/v1/reload", map[string]any{"file": "acl"}); code != 403 {
		t.Errorf("reload without a right: %d", code)
	}
}
