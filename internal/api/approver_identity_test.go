package api

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/phoenixsec/phoenix/internal/acl"
	"github.com/phoenixsec/phoenix/internal/audit"
	"github.com/phoenixsec/phoenix/internal/config"
	"github.com/phoenixsec/phoenix/internal/grant"
	"github.com/phoenixsec/phoenix/internal/settings"
)

// An agent manager cannot change who logs in as a configured approver,
// including one that is missing from the ACL or has no token yet.
func TestApproverIdentityReserved(t *testing.T) {
	e := newCredEnv(t)
	if err := e.srv.acl.AddAgent("manager", "manager-token", []acl.Permission{{Path: "agents", Actions: []acl.Action{acl.ActionAdmin}}}); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.acl.AddTokenlessAgent("bare", nil, acl.LabelChange{}); err != nil {
		t.Fatal(err)
	}
	e.srv.SetAccessRequests(config.AccessRequestsSettings{Approvers: []string{"worker", "team/new", "bare", "admin"}})
	sess := e.mint("old-token")
	for _, c := range []struct{ action, target, path, body string }{
		{"agent.token_set", "worker", "/v1/agent-tokens/set", `{"name":"worker","token":"candidate"}`},
		{"agent.token_set", "bare", "/v1/agent-tokens/set", `{"name":"bare","token":"candidate"}`},
		{"agent.token_removed", "worker", "/v1/agent-tokens/remove", `{"name":"worker"}`},
		{"update-agent", "worker", "/v1/agents?force=true", `{"name":"worker","token":"candidate","permissions":` + workerACL + `}`},
		{"delete-agent", "worker", "/v1/agents/worker", ""},
		{"create-agent", "team/new", "/v1/agents", `{"name":"team/new","token":"candidate"}`},
		{"create-agent", "team/new", "/v1/agents", `{"name":"team/new","no_token":true}`},
		{"update-agent", "team/new", "/v1/agents?force=true", `{"name":"team/new","token":"candidate"}`},
	} {
		method := "POST"
		if c.body == "" {
			method = "DELETE"
		}
		code, body := e.do(method, c.path, "manager-token", c.body)
		if code != 403 || !strings.Contains(body, "access_requests.approvers") || strings.Contains(body, "candidate") {
			t.Fatalf("%s on %s: status %d, want safe approver refusal", c.action, c.target, code)
		}
		lines := e.lines(audit.QueryOptions{})
		last := lines[len(lines)-1]
		if last.Agent != "manager" || last.Path != c.target || last.Status != "denied" || last.Action != c.action || last.Reason != "protected_approver" {
			t.Fatalf("missing %s denial for %s", c.action, c.target)
		}
	}
	if code, _ := e.do("POST", "/v1/agent-tokens/set", adminTok, `{"name":"admin","token":"candidate"}`); code != 403 {
		t.Errorf("listed admin replacing its own credential: %d", code)
	}
	if b, err := os.ReadFile(filepath.Join(e.dir, "audit.log")); err != nil || strings.Contains(string(b), "candidate") {
		t.Error("audit unavailable or includes proposed token")
	}
	e.wantAlive("after refused changes", sess)
	if _, err := e.srv.acl.Authenticate("candidate"); err == nil {
		t.Error("refused token works")
	}
	if _, err := e.srv.acl.GetAgent("team/new"); err == nil {
		t.Error("reserved identity created")
	}
}

// Pausing API approval must not let an admin prepare a new login for when it resumes.
func TestApproverIdentityWhilePaused(t *testing.T) {
	e := newGrantEnv(t)
	e.addSessions(t)
	sw := e.switches(t)
	active := e.approve(t, e.request(t, courierTok, "infra/other"), "")
	waiting := e.request(t, courierTok, "infra/b2/app-key")
	e.set(func(s *config.AccessRequestsSettings) { s.Approvers = append(s.Approvers, "courier") })
	if err := sw.Set(settings.CLIApprovers, false); err != nil {
		t.Fatal(err)
	}
	expect(t, e.do("POST", "/v1/agent-tokens/remove", adminTok, `{"name":"courier"}`), 403, "")
	expect(t, e.do("DELETE", "/v1/agents/courier", adminTok, ""), 403, "")
	expect(t, e.do("POST", "/v1/agent-tokens/set", adminTok, `{"name":"approver","token":"candidate"}`), 403, "")
	if g, ok := e.store.GetGrant(active); !ok || !g.RevokedAt.IsZero() {
		t.Error("refusal revoked a grant")
	}
	if r, ok := e.store.GetRequest(waiting); !ok || r.Status != grant.StatusPending {
		t.Error("refusal ended a request")
	}
	if err := sw.Set(settings.CLIApprovers, true); err != nil {
		t.Fatal(err)
	}
	if e.srv.isApprover(&authInfo{Agent: "approver", UsedMachine: true}) {
		t.Error("a socket mapping conferred approval authority")
	}
	approve := "/v1/access-requests/" + waiting + "/approve"
	expect(t, e.do("POST", approve, "candidate", ""), 401, "")
	expect(t, e.do("POST", approve, adminTok, ""), 403, CodeApproverRequired)
	expect(t, e.do("POST", approve, e.mintSession(t, ""), ""), 403, CodeApproverRequired)
	e.approve(t, waiting, "")
}

// The list in force after reading a slow body controls the write. Delisting
// returns ordinary management rights without retaining approval authority.
func TestApproverIdentityConfigChange(t *testing.T) {
	e := newCredEnv(t)
	body := `{"name":"worker","token":"candidate"}`
	code, _ := e.doReader("POST", "/v1/agent-tokens/set", adminTok, &hookBody{Reader: strings.NewReader(body), hook: func() {
		e.srv.SetAccessRequests(config.AccessRequestsSettings{Approvers: []string{"worker"}})
	}})
	if code != 403 {
		t.Fatalf("listed while reading body: %d", code)
	}
	e.srv.SetAccessRequests(config.AccessRequestsSettings{})
	if code, _ := e.do("POST", "/v1/agent-tokens/set", adminTok, body); code != 200 {
		t.Fatalf("delisted: %d", code)
	}
	if code, resp := e.do("POST", "/v1/access-requests/req_x/approve", "candidate", ""); code != 403 || !strings.Contains(resp, CodeApproverRequired) {
		t.Error("delisted identity retained approver authority")
	}
}
