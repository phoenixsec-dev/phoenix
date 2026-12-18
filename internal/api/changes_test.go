package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/phoenixsec/phoenix/internal/acl"
	"github.com/phoenixsec/phoenix/internal/audit"
	"github.com/phoenixsec/phoenix/internal/change"
	"github.com/phoenixsec/phoenix/internal/config"
	"github.com/phoenixsec/phoenix/internal/crypto"
	"github.com/phoenixsec/phoenix/internal/policy"
	"github.com/phoenixsec/phoenix/internal/settings"
	"github.com/phoenixsec/phoenix/internal/store"
)

// changeEnv is a server with files on disk and four identities:
// ops (admin on agents and policy), asker (ask on both), worker (neither) and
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
		"admin": "*:admin", "ops": "agents:admin;policy:admin", "asker": "agents:ask;policy:ask", "worker": "app/*:list",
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
	code, r, body := e.perms("asker", "worker", "add", "logs/**", acl.ActionList)
	if code != 202 || r.Status != "asked" || e.can("worker", "logs/x", acl.ActionList) || !strings.Contains(r.Message, "ask, not admin") {
		t.Fatalf("ask: %d %s", code, body)
	}
	if code, _, body := e.perms("worker", "worker", "add", "logs/**", acl.ActionList); code != 403 {
		t.Fatalf("neither: %d %s", code, body)
	}
	// A person approves; the change is in force and recorded.
	c, _, err := e.srv.ApproveChange(r.Request.ID, "dashboard@192.0.2.9", "192.0.2.9")
	if err != nil || !e.can("worker", "logs/x", acl.ActionList) || c.ApprovedBy != "dashboard@192.0.2.9" {
		t.Fatalf("approve: %v", err)
	}
	if _, _, err := e.srv.ApproveChange(r.Request.ID, "dashboard@192.0.2.9", "192.0.2.9"); err == nil {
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
	_, asked, _ := e.perms("asker", "worker", "add", "c/*", acl.ActionList)
	_, second, _ := e.perms("ops", "worker", "add", "b/*", acl.ActionList)
	if code, _, body := e.call("ops", "POST", "/v1/changes/"+first.Change.ID+"/undo", nil); code != 409 || !strings.Contains(body, second.Change.ID) {
		t.Errorf("undo under a later change: %d %s", code, body)
	}
	if _, _, err := e.srv.ApproveChange(asked.Request.ID, "dashboard@x", "x"); err == nil || e.can("worker", "c/x", acl.ActionList) {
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

// audit:list and status:list let an identity read the audit log and the
// status, granted live like any permission, without *:admin. A wildcard list
// rule does not count, and neither right reaches anything else.
func TestAuditAndStatusReadRight(t *testing.T) {
	e := newChangeEnv(t, config.PermissionChangesConfig{})
	if err := e.srv.acl.AddAgent("lister", "lister-token", []acl.Permission{{Path: "*", Actions: []acl.Action{acl.ActionList}}, {Path: "**", Actions: []acl.Action{acl.ActionList}}}); err != nil {
		t.Fatal(err)
	}
	get := func(who, path string) (int, string) {
		code, _, body := e.call(who, "GET", path, nil)
		return code, body
	}
	for _, who := range []string{"ops", "lister"} {
		for _, path := range []string{"/v1/audit", "/v1/status"} {
			if code, body := get(who, path); code != 403 || !strings.Contains(body, ":list") {
				t.Fatalf("%s %s before: %d %s", who, path, code, body)
			}
		}
	}
	// An identity that may change permissions and lists every name still
	// waits for a person before it reads the log: *:list is not audit:list.
	if err := e.srv.acl.UpdateAgent("ops", "ops-token", []acl.Permission{
		{Path: "agents", Actions: []acl.Action{acl.ActionAdmin}}, {Path: "policy", Actions: []acl.Action{acl.ActionAdmin}},
		{Path: "**", Actions: []acl.Action{acl.ActionList}}}); err != nil {
		t.Fatal(err)
	}
	if code, _, body := e.perms("ops", "ops", "add", "audit", acl.ActionList); code != 202 {
		t.Fatalf("self-grant of audit:list over **:list: %d %s", code, body)
	}
	if code, _, body := e.perms("admin", "ops", "add", "audit", acl.ActionList); code != 200 {
		t.Fatalf("grant audit:list: %d %s", code, body)
	}
	if code, _, body := e.perms("admin", "ops", "add", "status", acl.ActionList); code != 200 {
		t.Fatalf("grant status:list: %d %s", code, body)
	}
	for _, path := range []string{"/v1/audit", "/v1/status"} {
		code, body := get("ops", path)
		if code != 200 {
			t.Fatalf("ops %s after: %d %s", path, code, body)
		}
		for _, leak := range []string{"sha256:", "ops-token", "token_hash"} {
			if strings.Contains(body, leak) {
				t.Errorf("%s answer holds %q", path, leak)
			}
		}
	}
	// Reading is all it gives.
	if err := e.srv.acl.AddAgent("auditor", "auditor-token", []acl.Permission{{Path: "audit", Actions: []acl.Action{acl.ActionList}}, {Path: "status", Actions: []acl.Action{acl.ActionList}}}); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/v1/audit", "/v1/status"} {
		if code, body := get("auditor", path); code != 200 {
			t.Fatalf("auditor %s: %d %s", path, code, body)
		}
	}
	for _, path := range []string{"/v1/agents", "/v1/sessions?agent=ops", "/v1/policy/rules"} {
		if code, body := get("auditor", path); code == 200 {
			t.Errorf("auditor reached %s: %s", path, body)
		}
	}
}

// add_source_ip widens the address list of one rule and leaves the rest of
// it alone; it never makes a rule where there was no address limit.
func TestPolicyAddSourceIP(t *testing.T) {
	e := newChangeEnv(t, config.PermissionChangesConfig{})
	add := func(who, path string, rule map[string]any) (int, string) {
		code, _, body := e.call(who, "POST", "/v1/policy/rules", map[string]any{"op": "add_source_ip", "path": path, "rule": rule})
		return code, body
	}
	ip := func(a string) map[string]any { return map[string]any{"source_ip": []string{a}} }
	if code, body := add("ops", "app/*", ip("198.51.100.7")); code != 400 || !strings.Contains(body, "use set") {
		t.Fatalf("no rule yet: %d %s", code, body)
	}
	if code, _, body := e.call("ops", "POST", "/v1/policy/rules", map[string]any{"op": "set", "path": "app/*", "rule": map[string]any{"source_ip": []string{"192.0.2.1"}, "require_sealed": true}}); code != 200 {
		t.Fatalf("set: %d %s", code, body)
	}
	if code, body := add("asker", "app/*", ip("198.51.100.7")); code != 202 {
		t.Fatalf("asker: %d %s", code, body)
	}
	if code, body := add("ops", "app/*", map[string]any{"source_ip": []string{"198.51.100.7"}, "require_sealed": true}); code != 400 {
		t.Fatalf("other fields: %d %s", code, body)
	}
	if code, body := add("ops", "app/*", ip("not-an-ip")); code != 400 {
		t.Fatalf("bad address: %d %s", code, body)
	}
	if code, body := add("ops", "app/*", ip("198.51.100.7")); code != 200 {
		t.Fatalf("ops: %d %s", code, body)
	}
	r := e.srv.policy.Rule("app/*")
	if r == nil || !slices.Equal(r.AllowedIPs, []string{"192.0.2.1", "198.51.100.7"}) || !r.RequireSealed {
		t.Fatalf("rule after add = %+v", r)
	}
	if code, _, _ := e.call("ops", "POST", "/v1/policy/rules", map[string]any{"op": "add_source_ip", "path": "app/*", "rule": ip("192.0.2.1")}); code != 200 {
		t.Fatalf("re-adding: %d", code)
	}
	if r := e.srv.policy.Rule("app/*"); len(r.AllowedIPs) != 2 {
		t.Fatalf("an address was added twice: %v", r.AllowedIPs)
	}
	if code, _ := add("worker", "app/*", ip("203.0.113.9")); code != 403 {
		t.Fatalf("worker: %d", code)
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

// Each area's history and requests show only to those with a right there, or
// to the identity that asked; a refusal says nothing about the target's rules.
func TestChangesShowOnlyToTheirArea(t *testing.T) {
	e := newChangeEnv(t, config.PermissionChangesConfig{})
	if err := e.srv.acl.AddAgent("polly", "polly-token", []acl.Permission{{Path: "policy", Actions: []acl.Action{acl.ActionAsk}}}); err != nil {
		t.Fatal(err)
	}
	e.perms("ops", "worker", "add", "app/*", acl.ActionReadValue)
	_, asked, _ := e.perms("asker", "worker", "add", "logs/*", acl.ActionList)
	_, _, body := e.call("polly", "GET", "/v1/changes", nil)
	if strings.Contains(body, "worker") {
		t.Errorf("a policy-only identity sees permission changes: %s", body)
	}
	_, _, body = e.call("asker", "GET", "/v1/changes", nil)
	if !strings.Contains(body, asked.Request.ID) {
		t.Errorf("the asker can't see its own request: %s", body)
	}
	a, _, _ := e.perms("polly", "worker", "remove", "app/*")
	b, _, _ := e.perms("polly", "worker", "remove", "nothing/*")
	if a != 403 || b != 403 {
		t.Errorf("refusals differ by the target's rules: %d %d", a, b)
	}
}

// A change made against an older state never applies, even when the rules
// look the same again; nor one about an identity made again under the name.
func TestOlderStateNeverApplies(t *testing.T) {
	e := newChangeEnv(t, config.PermissionChangesConfig{})
	_, first, _ := e.perms("ops", "worker", "add", "a/*", acl.ActionList)
	_, asked, _ := e.perms("asker", "worker", "add", "c/*", acl.ActionList)
	e.perms("ops", "worker", "add", "b/*", acl.ActionList)
	e.perms("ops", "worker", "remove", "b/*") // back to how it was
	if code, _, body := e.call("ops", "POST", "/v1/changes/"+first.Change.ID+"/undo", nil); code != 409 {
		t.Errorf("undo across a round trip: %d %s", code, body)
	}
	if _, _, err := e.srv.ApproveChange(asked.Request.ID, "dashboard@x", "x"); err == nil || e.can("worker", "c/x", acl.ActionList) {
		t.Errorf("approval across a round trip: %v", err)
	}

	_, asked, _ = e.perms("asker", "worker", "add", "d/*", acl.ActionList)
	cur, _, _ := e.srv.acl.Permissions("worker")
	if err := e.srv.acl.RemoveAgent("worker"); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.acl.AddAgent("worker", "worker-token", cur); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.srv.ApproveChange(asked.Request.ID, "dashboard@x", "x"); err == nil || e.can("worker", "d/x", acl.ActionList) {
		t.Errorf("approval for an identity made again: %v", err)
	}
}

// set needs the list: left out or null is refused, [] clears on purpose.
func TestSetNeedsAList(t *testing.T) {
	e := newChangeEnv(t, config.PermissionChangesConfig{})
	for _, body := range []map[string]any{{"op": "set"}, {"op": "set", "permissions": nil}} {
		if code, _, _ := e.call("ops", "POST", "/v1/agents/worker/permissions", body); code != 400 || !e.can("worker", "app/x", acl.ActionList) {
			t.Errorf("%v: %d", body, code)
		}
	}
	if code, _, _ := e.call("ops", "POST", "/v1/agents/worker/permissions", map[string]any{"op": "set", "permissions": []acl.Permission{}}); code != 200 || e.can("worker", "app/x", acl.ActionList) {
		t.Errorf("set []: %d", code)
	}
}

// Alerts name secret paths only where request alerts may. One that asks is
// high priority; one that reports a change is not.
func TestChangeAlertsHideNames(t *testing.T) {
	bodies := make(chan string, 4)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies <- r.Header.Get("Priority") + "|" + string(b)
	}))
	defer ts.Close()
	e := newChangeEnv(t, config.PermissionChangesConfig{})
	e.srv.SetAccessRequests(config.AccessRequestsSettings{NotifyURL: ts.URL})
	if err := e.switches.Set(settings.PermissionAlerts, true); err != nil {
		t.Fatal(err)
	}
	e.perms("asker", "worker", "add", "secret-place/*", acl.ActionList)
	e.perms("ops", "worker", "add", "secret-place/*", acl.ActionList)
	for i := 0; i < 2; i++ {
		select {
		case b := <-bodies:
			if strings.Contains(b, "secret-place") || !strings.Contains(b, "worker's permissions") {
				t.Errorf("alert: %q", b)
			}
			if asks := strings.Contains(b, "asks to change"); asks != strings.HasPrefix(b, "high|") {
				t.Errorf("priority of %q", b)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("no alert")
		}
	}
}

// --force changes permissions only as a live change would, and is recorded
// so it can be undone; it never drops the last manager.
func TestForcedChangeIsRecorded(t *testing.T) {
	e := newChangeEnv(t, config.PermissionChangesConfig{})
	code, _, body := e.call("ops", "POST", "/v1/agents?force=true", map[string]any{"name": "worker", "token": "worker-token-2",
		"permissions": []acl.Permission{{Path: "app/*", Actions: []acl.Action{acl.ActionList, acl.ActionReadValue}}}})
	if code != 200 || !e.can("worker", "app/x", acl.ActionReadValue) {
		t.Fatalf("force: %d %s", code, body)
	}
	hist := e.srv.changes.store.History(1)
	if len(hist) != 1 || hist[0].How != change.HowForce || hist[0].Target != "worker" {
		t.Fatalf("not recorded: %+v", hist)
	}
	if code, _, body := e.call("ops", "POST", "/v1/changes/"+hist[0].ID+"/undo", nil); code != 200 || e.can("worker", "app/x", acl.ActionReadValue) {
		t.Errorf("undo of a forced change: %d %s", code, body)
	}
	// admin and ops are the managers; ops can't take admin's and its own.
	e.perms("admin", "admin", "set", "app/*", acl.ActionList)
	if code, _, body := e.call("ops", "POST", "/v1/agents?force=true", map[string]any{"name": "ops", "token": "ops-token",
		"permissions": []acl.Permission{{Path: "policy", Actions: []acl.Action{acl.ActionAdmin}}}}); code != 403 || !strings.Contains(body, "change permissions") || !e.can("ops", "agents", acl.ActionAdmin) {
		t.Errorf("last manager by force: %d %s", code, body)
	}
}

// A reload that changes a token ends that token's sessions for good: putting
// the old file back does not revive them.
func TestReloadEndsChangedTokenSessions(t *testing.T) {
	e := newCredEnv(t)
	// An operator can still rotate a protected approver through the ACL file.
	e.srv.SetAccessRequests(config.AccessRequestsSettings{Approvers: []string{"worker"}})
	cs, err := change.Open(filepath.Join(e.dir, "changes.json"))
	if err != nil {
		t.Fatal(err)
	}
	e.srv.SetChanges(cs, config.PermissionChangesConfig{})
	sess := e.mint("old-token")
	path := filepath.Join(e.dir, "acl.json")
	orig, _ := os.ReadFile(path)
	var cfg map[string]map[string]map[string]any
	json.Unmarshal(orig, &cfg)
	cfg["agents"]["worker"]["token_hash"] = crypto.HashToken("new-token")
	edited, _ := json.Marshal(cfg)
	reload := func() {
		t.Helper()
		if code, body := e.do("POST", "/v1/reload", "admin-token", `{"file":"acl"}`); code != 200 {
			t.Fatalf("reload: %d %s", code, failBody(body))
		}
	}
	os.WriteFile(path, edited, 0600)
	reload()
	for tok, want := range map[string]int{"new-token": 200, "old-token": 401} {
		if code, _ := e.do("GET", "/v1/grants?agent=admin", tok, ""); code != want {
			t.Errorf("approver access after reload: %d, want %d", code, want)
		}
	}
	os.WriteFile(path, orig, 0600)
	reload()
	e.wantDead("after the old file came back", sess)
	e.wantAlive("a new session", e.mint("old-token"))
}

// A misspelled field in a rule is refused, never read as "the whole rule".
func TestRuleTypoIsRefused(t *testing.T) {
	e := newChangeEnv(t, config.PermissionChangesConfig{})
	code, _, _ := e.call("ops", "POST", "/v1/agents/worker/permissions", map[string]any{"op": "remove",
		"permissions": []map[string]any{{"path": "app/*", "action": []string{"list"}}}})
	if code != 400 || !e.can("worker", "app/x", acl.ActionList) {
		t.Errorf("typo: %d", code)
	}
}

// An identity from before serials gets one before anything about it is
// recorded, so a request for it can't apply to one made again under the name.
// A change to the same thing closes waiting requests at once.
func TestSerialLessIdentityIsBound(t *testing.T) {
	e := newChangeEnv(t, config.PermissionChangesConfig{})
	path := filepath.Join(e.dir, "acl.json")
	var raw map[string]map[string]map[string]any
	data, _ := os.ReadFile(path)
	json.Unmarshal(data, &raw)
	delete(raw["agents"]["worker"], "serial")
	data, _ = json.Marshal(raw)
	os.WriteFile(path, data, 0600)
	if code, _, body := e.call("admin", "POST", "/v1/reload", map[string]any{"file": "acl"}); code != 200 {
		t.Fatalf("reload: %d %s", code, body)
	}
	_, asked, _ := e.perms("asker", "worker", "add", "d/*", acl.ActionList)
	if asked.Request == nil || asked.Request.TargetID == "" {
		t.Fatalf("request not bound: %+v", asked)
	}
	cur, _, _ := e.srv.acl.Permissions("worker")
	e.srv.acl.RemoveAgent("worker")
	e.srv.acl.AddAgent("worker", "worker-token", cur)
	if _, _, err := e.srv.ApproveChange(asked.Request.ID, "dashboard@x", "x"); err == nil || e.can("worker", "d/x", acl.ActionList) {
		t.Errorf("approved for an identity made again: %v", err)
	}

	_, asked, _ = e.perms("asker", "worker", "add", "e/*", acl.ActionList)
	e.perms("ops", "worker", "add", "f/*", acl.ActionList)
	if rq, _ := e.srv.changes.store.Get(asked.Request.ID); rq.Status != change.Failed {
		t.Errorf("stale request is %s", rq.Status)
	}
}

// A hand edit loads also where an identity has no serial yet (from v0.24.0
// and older), and the token routes refuse over it before ending anything.
func TestReloadWithLegacyIdentity(t *testing.T) {
	e := newChangeEnv(t, config.PermissionChangesConfig{})
	path := filepath.Join(e.dir, "acl.json")
	edit := func(f func(map[string]map[string]map[string]any)) {
		var raw map[string]map[string]map[string]any
		data, _ := os.ReadFile(path)
		json.Unmarshal(data, &raw)
		f(raw)
		data, _ = json.Marshal(raw)
		os.WriteFile(path, data, 0600)
	}
	edit(func(r map[string]map[string]map[string]any) { delete(r["agents"]["asker"], "serial") })
	e.call("admin", "POST", "/v1/reload", map[string]any{"file": "acl"})
	edit(func(r map[string]map[string]map[string]any) { r["agents"]["worker"]["permissions"] = []any{} })
	if code, _, _ := e.call("ops", "POST", "/v1/agent-tokens/remove", map[string]any{"name": "worker"}); code != 409 {
		t.Errorf("token removal over a hand edit: %d", code)
	}
	if name, err := e.srv.acl.Authenticate("worker-token"); err != nil || name != "worker" {
		t.Error("a refused token removal ended the token")
	}
	if code, _, body := e.call("admin", "POST", "/v1/reload", map[string]any{"file": "acl"}); code != 200 {
		t.Fatalf("reload with a serial-less identity: %d %s", code, body)
	}
	if e.can("worker", "app/x", acl.ActionList) {
		t.Error("the edit is not in force")
	}
}

// A rule written before the stricter checks can still be removed.
func TestRemoveLegacyRule(t *testing.T) {
	e := newChangeEnv(t, config.PermissionChangesConfig{})
	os.WriteFile(filepath.Join(e.dir, "policy.json"), []byte(`{"attestation": {"old rule/*": {"require_sealed": true}}}`), 0600)
	e.call("ops", "POST", "/v1/reload", map[string]any{"file": "policy"})
	if code, _, body := e.call("ops", "POST", "/v1/policy/rules", map[string]any{"op": "remove", "path": "old rule/*"}); code != 200 {
		t.Errorf("remove: %d %s", code, body)
	}
	if code, _, _ := e.call("ops", "POST", "/v1/policy/rules", map[string]any{"op": "set", "path": "old rule/*", "rule": map[string]any{"require_sealed": true}}); code != 400 {
		t.Errorf("a new rule with a space: %d", code)
	}
}

// Approving a reload loads exactly the file that was asked about: one edited
// again since is refused, and nothing is revoked or loaded for it.
func TestApprovedReloadIsThatFile(t *testing.T) {
	e := newChangeEnv(t, config.PermissionChangesConfig{})
	path := filepath.Join(e.dir, "acl.json")
	cfg := e.srv.acl.Snapshot()
	w := cfg.Agents["worker"]
	w.Permissions = append(w.Permissions, acl.Permission{Path: "a/*", Actions: []acl.Action{acl.ActionList}})
	cfg.Agents["worker"] = w
	data, _ := json.Marshal(cfg)
	os.WriteFile(path, data, 0600)
	_, asked, body := e.call("asker", "POST", "/v1/reload", map[string]any{"file": "acl"})
	if asked.Request == nil {
		t.Fatalf("not asked: %s", body)
	}
	w.Permissions = append(w.Permissions, acl.Permission{Path: "b/*", Actions: []acl.Action{acl.ActionList}})
	cfg.Agents["worker"] = w
	data, _ = json.Marshal(cfg)
	os.WriteFile(path, data, 0600)
	if _, _, err := e.srv.ApproveChange(asked.Request.ID, "dashboard@x", "x"); err == nil || e.can("worker", "b/x", acl.ActionList) {
		t.Errorf("approved a file nobody saw: %v", err)
	}
}

// An ask-only identity without a serial can ask for a reload over a hand edit,
// and a person can approve it.
func TestAskedReloadWithoutSerial(t *testing.T) {
	e := newChangeEnv(t, config.PermissionChangesConfig{})
	path := filepath.Join(e.dir, "acl.json")
	var raw map[string]map[string]map[string]any
	data, _ := os.ReadFile(path)
	json.Unmarshal(data, &raw)
	delete(raw["agents"]["asker"], "serial")
	data, _ = json.Marshal(raw)
	os.WriteFile(path, data, 0600)
	e.call("admin", "POST", "/v1/reload", map[string]any{"file": "acl"})
	raw["agents"]["worker"]["permissions"] = []any{}
	data, _ = json.Marshal(raw)
	os.WriteFile(path, data, 0600)
	code, asked, body := e.call("asker", "POST", "/v1/reload", map[string]any{"file": "acl"})
	if code != 202 {
		t.Fatalf("ask: %d %s", code, body)
	}
	if _, _, err := e.srv.ApproveChange(asked.Request.ID, "dashboard@x", "x"); err != nil || e.can("worker", "app/x", acl.ActionList) {
		t.Errorf("approve: %v", err)
	}
}

// FC-01: a token set during a reload's revoke window, after the old file was
// put back by hand, must not be undone by the file. The reload is refused and
// the new token stays; without the check at the swap the file would bring the
// identity's old token back, with grants nobody revoked.
func TestReloadRefusesTokenSetMeanwhile(t *testing.T) {
	e := newCredEnv(t)
	cs, err := change.Open(filepath.Join(e.dir, "changes.json"))
	if err != nil {
		t.Fatal(err)
	}
	e.srv.SetChanges(cs, config.PermissionChangesConfig{})
	if err := e.srv.acl.AddAgent("other", "other-token", nil); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(e.dir, "acl.json")
	orig, _ := os.ReadFile(path)
	// The hand edit gives "other" a new token, so its grants are revoked and
	// the swap runs inside the grant lock.
	var cfg map[string]map[string]map[string]any
	json.Unmarshal(orig, &cfg)
	cfg["agents"]["other"]["token_hash"] = crypto.HashToken("other-token-2")
	edited, _ := json.Marshal(cfg)
	os.WriteFile(path, edited, 0600)
	e.srv.beforeReloadSwap = func() {
		// Meanwhile: the old file is put back by hand, so a token set for
		// worker saves, and then the edit comes back.
		os.WriteFile(path, orig, 0600)
		if err := e.srv.acl.SetToken("worker", "worker-new-token"); err != nil {
			t.Errorf("token set in the window: %v", err)
		}
		os.WriteFile(path, edited, 0600)
	}
	if code, body := e.do("POST", "/v1/reload", "admin-token", `{"file":"acl"}`); code != http.StatusConflict || !strings.Contains(body, "changed while the file was loading") {
		t.Errorf("reload: %d %s, want 409 naming the token change", code, failBody(body))
	}
	if name, err := e.srv.acl.Authenticate("old-token"); err == nil {
		t.Errorf("the old token of %s works again", name)
	}
	if _, err := e.srv.acl.Authenticate("worker-new-token"); err != nil {
		t.Error("the token set meanwhile was undone")
	}
}

// --force drops rules from Always answers as it always did, now as a recorded
// change; an undo brings back the other rules, not the Always ones.
func TestForceDropsAlwaysRulesRecorded(t *testing.T) {
	e := newChangeEnv(t, config.PermissionChangesConfig{})
	origin := acl.AlwaysOrigin{RequestID: "req_" + strings.Repeat("a", 32), By: "dashboard@x", At: time.Now()}
	ok := func(acl.Agent) error { return nil }
	if err := e.srv.acl.StageAlways("worker", origin, []string{"app/a"}, "", ok); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.acl.FinishAlways("worker", origin.RequestID, true, "", ok); err != nil {
		t.Fatal(err)
	}
	if !e.can("worker", "app/a", acl.ActionReadValue) {
		t.Fatal("no Always rule to drop")
	}
	code, _, body := e.call("ops", "POST", "/v1/agents?force=true", map[string]any{"name": "worker", "token": "worker-token-2",
		"permissions": []acl.Permission{{Path: "app/*", Actions: []acl.Action{acl.ActionList}}}})
	if code != 200 || e.can("worker", "app/a", acl.ActionReadValue) {
		t.Fatalf("force: %d %s", code, body)
	}
	hist := e.srv.changes.store.History(1)
	if len(hist) != 1 || hist[0].How != change.HowForce || !strings.Contains(hist[0].Summary, "Always answers on app/a") {
		t.Fatalf("not recorded: %+v", hist)
	}
}

// With only the audit log unwritable, --force goes ahead without its attempt
// line only when it really replaces a token: with the same token (or a first
// one) there is nothing to end, so wider rules are refused like a live change.
func TestForceWithoutAuditOnlyForANewToken(t *testing.T) {
	e := newChangeEnv(t, config.PermissionChangesConfig{})
	e.srv.audit.Close() // the audit log can't be written; the ACL can
	wider := []acl.Permission{{Path: "app/*", Actions: []acl.Action{acl.ActionList, acl.ActionReadValue}}}
	code, _, body := e.call("ops", "POST", "/v1/agents?force=true", map[string]any{"name": "worker", "token": "worker-token", "permissions": wider})
	if code != 500 || e.can("worker", "app/x", acl.ActionReadValue) {
		t.Errorf("same token, audit down: %d %s", code, body)
	}
	code, _, body = e.call("ops", "POST", "/v1/agents?force=true", map[string]any{"name": "worker", "token": "worker-token-2", "permissions": wider})
	if code != 200 || !strings.Contains(body, "No audit line") {
		t.Errorf("new token, audit down: %d %s", code, body)
	}
	if _, err := e.srv.acl.Authenticate("worker-token"); err == nil {
		t.Error("the replaced token still works")
	}
}

// A staged Always rule (no actions yet) is named in the --force record too.
func TestForceNamesStagedAlwaysPaths(t *testing.T) {
	e := newChangeEnv(t, config.PermissionChangesConfig{})
	origin := acl.AlwaysOrigin{RequestID: "req_" + strings.Repeat("b", 32), By: "dashboard@x", At: time.Now()}
	if err := e.srv.acl.StageAlways("worker", origin, []string{"app/staged"}, "", func(acl.Agent) error { return nil }); err != nil {
		t.Fatal(err)
	}
	code, _, body := e.call("ops", "POST", "/v1/agents?force=true", map[string]any{"name": "worker", "token": "worker-token-3",
		"permissions": []acl.Permission{{Path: "app/*", Actions: []acl.Action{acl.ActionList}}}})
	if code != 200 {
		t.Fatalf("force: %d %s", code, body)
	}
	if hist := e.srv.changes.store.History(1); len(hist) != 1 || !strings.Contains(hist[0].Summary, "app/staged") {
		t.Errorf("staged path not named: %+v", hist)
	}
}

// RecentChangeRequests gives at most n answered requests; 0 or less gives none.
func TestRecentChangeRequestsLimit(t *testing.T) {
	e := newChangeEnv(t, config.PermissionChangesConfig{})
	if err := e.switches.Set(settings.LiveChanges, false); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"a/*", "b/*"} {
		_, rq, _ := e.perms("ops", "worker", "add", p, acl.ActionList)
		if _, err := e.srv.DenyChange(rq.Request.ID, "dashboard@x", "", ""); err != nil {
			t.Fatal(err)
		}
	}
	for n, want := range map[int]int{-1: 0, 0: 0, 1: 1, 5: 2} {
		if got := len(e.srv.RecentChangeRequests(n)); got != want {
			t.Errorf("n=%d: %d requests, want %d", n, got, want)
		}
	}
}
