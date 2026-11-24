package api

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/phoenixsec/phoenix/internal/acl"
	"github.com/phoenixsec/phoenix/internal/audit"
	"github.com/phoenixsec/phoenix/internal/config"
	"github.com/phoenixsec/phoenix/internal/crypto"
)

// T-NT-2, 4: making an identity without a token, and seeing which have one.
func TestCreateWithoutToken(t *testing.T) {
	e := newMachineEnv(t, false)
	e.admin("POST", "/v1/agents", `{"name":"x","no_token":true,"token":"t"}`, 400)
	e.admin("POST", "/v1/agents?force=true", `{"name":"x","no_token":true}`, 400)
	e.admin("POST", "/v1/agents", `{"name":"x"}`, 400)
	got := map[string]any{}
	for _, v := range e.admin("GET", "/v1/agents", "", 200)["identities"].([]any) {
		id := v.(map[string]any)
		got[id["name"].(string)] = id["has_token"]
	}
	if !reflect.DeepEqual(got, map[string]any{"admin": true, "worker": true, "app": false}) {
		t.Errorf("has_token %v", got)
	}
}

// count counts the audit lines with this action about this path.
func (e *credEnv) count(action, path string) int {
	n := 0
	for _, l := range e.lines(audit.QueryOptions{}) {
		if l.Action == action && l.Path == path {
			n++
		}
	}
	return n
}

// T-NT-3, 3a, 3c: what taking a token away ends, what it leaves, and giving
// one back.
func TestRemoveAndSetTokenRoutes(t *testing.T) {
	e := newMachineEnv(t, false)
	e.allow("nas", "worker", "worker")
	if err := e.srv.acl.SetAgentSealKey("worker", strings.Repeat("A", 43)+"="); err != nil {
		t.Fatal(err)
	}
	e.label(`{"who":"robin","authority":"night-desk"}`)
	socket := func(when string) {
		t.Helper()
		if a := e.send("POST", "/v1/resolve", e.headers(`{"v":1,"socket":"worker","uid":1}`), refsBody("test/a")); a.code != 200 || a.refCode("test/a") != "" {
			t.Errorf("%s: the socket: %v", when, a)
		}
	}
	before, _ := e.srv.acl.GetAgent("worker")
	sess := e.mint("old-token")

	for _, c := range []struct {
		name, tok, path, body string
		code                  int
	}{
		{"unknown", "admin-token", "remove", `{"name":"ghost"}`, 404},
		{"own", "admin-token", "remove", `{"name":"admin"}`, 400},
		{"extra field", "admin-token", "remove", `{"name":"worker","x":1}`, 400},
		{"unknown", "admin-token", "set", `{"name":"ghost","token":"fake"}`, 404},
		{"empty", "admin-token", "set", `{"name":"worker","token":""}`, 400},
		{"line break", "admin-token", "set", `{"name":"worker","token":"a\nb"}`, 400},
		{"space", "admin-token", "set", `{"name":"worker","token":"a b"}`, 400},
		{"not ascii", "admin-token", "set", `{"name":"worker","token":"a\u00e9"}`, 400},
		{"session prefix", "admin-token", "set", `{"name":"worker","token":"phxs_x"}`, 400},
		{"another's", "admin-token", "set", `{"name":"worker","token":"admin-token"}`, 409},
		{"not an admin", "old-token", "remove", `{"name":"app"}`, 403},
		{"not an admin", "old-token", "set", `{"name":"app","token":"fake"}`, 403},
		{"session", e.mint("admin-token"), "remove", `{"name":"worker"}`, 401},
	} {
		if code, _ := e.do("POST", "/v1/agent-tokens/"+c.path, c.tok, c.body); code != c.code {
			t.Errorf("%s, %s: %d, want %d", c.path, c.name, code, c.code)
		}
	}
	e.wantAlive("after refused calls", sess)
	n := e.auditCount()
	if m := e.admin("POST", "/v1/agent-tokens/remove", `{"name":"app"}`, 200); m["removed"] != false || e.auditCount() != n {
		t.Errorf("removing from one without: removed %v", m["removed"])
	}

	if m := e.admin("POST", "/v1/agent-tokens/remove", `{"name":"worker"}`, 200); m["removed"] != true || m["note"] != nil {
		t.Errorf("remove: removed %v, note %v", m["removed"], m["note"])
	}
	after, _ := e.srv.acl.GetAgent("worker")
	if after.TokenHash != "" || after.CredentialID != "" {
		t.Error("the token is still there")
	}
	bare := *before
	bare.TokenHash, bare.CredentialID = "", ""
	if !reflect.DeepEqual(&bare, after) {
		t.Error("something besides the token changed")
	}
	e.wantDead("after remove", sess)
	e.wantEnded("admin", "token_removed")
	if code, _ := e.do("GET", "/v1/whoami", "old-token", ""); code != 401 {
		t.Errorf("the removed token: %d", code)
	}
	if e.count("agent.token_removed", "worker") != 1 {
		t.Error("not exactly one agent.token_removed line")
	}
	socket("after remove")

	e.admin("POST", "/v1/agent-tokens/set", `{"name":"worker","token":"new-token"}`, 200)
	sess = e.mint("new-token")
	socket("after set")
	e.admin("POST", "/v1/agent-tokens/set", `{"name":"worker","token":"newer-token"}`, 200)
	e.wantDead("after another set", sess)
	if code, _ := e.do("GET", "/v1/whoami", "new-token", ""); code != 401 {
		t.Errorf("the replaced token: %d", code)
	}
	if code, _ := e.do("GET", "/v1/whoami", "newer-token", ""); code != 200 {
		t.Errorf("the new token: %d", code)
	}
	if e.count("agent.token_set", "worker") != 2 {
		t.Error("not one agent.token_set line for each")
	}
	if b, _ := os.ReadFile(filepath.Join(e.dir, "audit.log")); bytes.Contains(b, []byte("newer-token")) {
		t.Error("the audit log holds a token")
	}
}

// T-NT-3b: an identity name with a slash is never taken for a token address.
func TestTokenRoutesAndSlashNames(t *testing.T) {
	e := newMachineEnv(t, false)
	for _, n := range []string{"a", "a/token"} {
		e.admin("POST", "/v1/agents", `{"name":"`+n+`","token":"tok-`+n+`","permissions":[]}`, 200)
	}
	e.admin("POST", "/v1/agent-tokens/remove", `{"name":"a"}`, 200)
	if e.srv.acl.HasToken("a") || !e.srv.acl.HasToken("a/token") {
		t.Error("the wrong token was removed")
	}
	e.admin("POST", "/v1/agent-tokens/set", `{"name":"a","token":"back"}`, 200)
	e.admin("DELETE", "/v1/agents/a/token", "", 200)
	if _, err := e.srv.acl.GetAgent("a/token"); err == nil || !e.srv.acl.HasToken("a") {
		t.Error("the delete hit the wrong thing")
	}
}

// T-NT-3a: a change that was not saved kills the old token all the same, drops
// the new one, and says what a restart may do.
func TestTokenRoutesFailedSave(t *testing.T) {
	for _, c := range [][2]string{{"set", `{"name":"worker","token":"new-token"}`}, {"remove", `{"name":"worker"}`}} {
		e := newMachineEnv(t, false)
		e.srv.grants = nil // its file is in the same folder
		writable := lockDir(t, e.dir)
		code, body := e.do("POST", "/v1/agent-tokens/"+c[0], "admin-token", c[1])
		writable()
		if code != 500 || !strings.Contains(body, "after a restart") {
			t.Errorf("%s: %d", c[0], code)
		}
		for _, tok := range []string{"old-token", "new-token"} {
			if code, _ := e.do("GET", "/v1/whoami", tok, ""); code != 401 {
				t.Errorf("%s: a token still works: %d", c[0], code)
			}
		}
		lines := e.lines(audit.QueryOptions{Path: "worker"})
		if l := lines[len(lines)-1]; !strings.HasPrefix(l.Action, "agent.token_") || l.Reason != "not_saved" {
			t.Errorf("%s: line %+v", c[0], l)
		}
	}
}

// T-NT-3d: a request running with a removed or replaced token is refused, and
// hands over nothing.
func TestRunningRequestAfterTokenRemoved(t *testing.T) {
	for name, change := range map[string]func(*credEnv) (int, string){
		"remove": func(e *credEnv) (int, string) {
			return e.do("POST", "/v1/agent-tokens/remove", "admin-token", `{"name":"worker"}`)
		},
		"set": func(e *credEnv) (int, string) {
			return e.do("POST", "/v1/agent-tokens/set", "admin-token", `{"name":"worker","token":"new-token"}`)
		},
		"set the same again": func(e *credEnv) (int, string) {
			return e.do("POST", "/v1/agent-tokens/set", "admin-token", `{"name":"worker","token":"old-token"}`)
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newCredEnv(t)
			hook := &hookBody{Reader: strings.NewReader(refsBody("test/a")), hook: func() {
				if code, _ := change(e); code != 200 {
					t.Errorf("the change: %d", code)
				}
			}}
			code, body := e.doReader("POST", "/v1/resolve", "old-token", hook)
			if code != 401 || strings.Contains(body, "synthetic-value") {
				t.Errorf("%d, want 401 and no value", code)
			}
			if b, _ := os.ReadFile(filepath.Join(e.dir, "audit.log")); !strings.Contains(string(b), `"reason":"token_replaced"`) {
				t.Error("no token_replaced line")
			}
		})
	}
}

// T-NT-3, 3d: grants end with the token, and so does an SSH login under one. A
// request the token made can no longer be approved.
func TestRemoveTokenEndsGrantsAndLogins(t *testing.T) {
	e := newSSHEnv(t)
	login := e.loginGrant(t, deployerTok, "build-1", "192.0.2.30")
	if !e.windowOpen(t, "build-1", login) {
		t.Fatal("window not open")
	}
	e.set(func(s *config.AccessRequestsSettings) { s.DenyPaths = nil })
	pending := e.request(t, deployerTok, "infra/other")
	expect(t, e.do("POST", "/v1/agent-tokens/remove", adminTok, `{"name":"deployer"}`), http.StatusOK, "")
	if e.windowOpen(t, "build-1", login) {
		t.Error("the login is still open")
	}
	if b, _ := os.ReadFile(e.srv.auditPath); !regexp.MustCompile(`"action":"grant.revoked"[^\n]*"grant_id":"` + login).Match(b) {
		t.Error("no line about the revoked grant")
	}
	if g, _ := e.store.GetGrant(login); g.RevokedAt.IsZero() || g.RevokedBy != "admin" {
		t.Errorf("grant %+v", g)
	}
	expect(t, e.do("POST", "/v1/access-requests/"+pending+"/approve", approverTok, `{}`), http.StatusConflict, CodeCredentialChanged)
	// The same token given again revives neither.
	expect(t, e.do("POST", "/v1/agent-tokens/set", adminTok, `{"name":"deployer","token":"`+deployerTok+`"}`), http.StatusOK, "")
	if e.windowOpen(t, "build-1", login) {
		t.Error("the login came back with the token")
	}
	expect(t, e.do("POST", "/v1/access-requests/"+pending+"/approve", approverTok, `{}`), http.StatusConflict, CodeCredentialChanged)
}

// T-NT-3a: when the revoke cannot be saved, the token stays.
func TestRemoveTokenNeedsSavedRevoke(t *testing.T) {
	e := newGrantEnv(t)
	e.approve(t, e.request(t, vectorTok, "infra/other"), "")
	writable := lockDir(t, e.dir)
	w := e.do("POST", "/v1/agent-tokens/remove", adminTok, `{"name":"vector"}`)
	expect(t, w, http.StatusInternalServerError, CodeRevokeNotDurable)
	if !e.srv.acl.HasToken("vector") {
		t.Error("the token is gone although its grants may come back")
	}
	// An identity without a token is answered without touching that store.
	if err := e.srv.acl.AddTokenlessAgent("bare", nil, acl.LabelChange{}); err != nil {
		t.Fatal(err)
	}
	expect(t, e.do("POST", "/v1/agent-tokens/remove", adminTok, `{"name":"bare"}`), http.StatusOK, "")
	writable()
	expect(t, e.do("POST", "/v1/agent-tokens/remove", adminTok, `{"name":"vector"}`), http.StatusOK, "")
	if e.srv.acl.HasToken("vector") {
		t.Error("the retry did not remove it")
	}
}

// T-NT-3e: what a human answered with Always is the identity's, not the
// token's. It stays, a socket can use it, and the answer says so.
func TestRemoveTokenLeavesAlways(t *testing.T) {
	e := newMachineEnv(t, false)
	e.allow("nas", "worker", "worker")
	anyAgent := func(acl.Agent) error { return nil }
	origin := acl.AlwaysOrigin{RequestID: "req_x", By: "someone", At: time.Now()}
	if err := e.srv.acl.StageAlways("worker", origin, []string{"other/b"}, anyAgent); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.acl.FinishAlways("worker", "req_x", anyAgent); err != nil {
		t.Fatal(err)
	}
	m := e.admin("POST", "/v1/agent-tokens/remove", `{"name":"worker"}`, 200)
	if !reflect.DeepEqual(m["always"], []any{"other/b"}) || m["note"] == nil {
		t.Errorf("always %v, note %v", m["always"], m["note"])
	}
	if a := e.send("POST", "/v1/resolve", e.headers(`{"v":1,"socket":"worker","uid":1}`), refsBody("other/b")); a.refCode("other/b") != "" {
		t.Errorf("the socket: %v", a)
	}
}

// lockDir makes a folder unwritable, and skips the test where that stops
// nobody (root). The returned function undoes it.
func lockDir(t *testing.T, dir string) func() {
	t.Helper()
	if err := os.Chmod(dir, 0500); err != nil {
		t.Fatal(err)
	}
	undo := func() { os.Chmod(dir, 0700) }
	t.Cleanup(undo)
	if f, err := os.CreateTemp(dir, "probe"); err == nil {
		f.Close()
		t.Skip("running as a user the mode does not stop")
	}
	return undo
}

// T-NT-3d: a token taken away while the secret is being read is not handed the
// value, by any way of reading, sealed or not.
func TestTokenRemovedWhileReading(t *testing.T) {
	kp, _ := crypto.GenerateSealKeyPair()
	sealKey := crypto.EncodeSealKey(&kp.PublicKey)
	for how, change := range map[string]string{"remove": `{"name":"worker"}`, "set": `{"name":"worker","token":"new-token"}`} {
		for _, read := range []struct {
			method, path, body string
			sealed             bool
		}{
			{"GET", "/v1/secrets/test/a", "", false}, {"GET", "/v1/secrets/test/a", "", true},
			{"POST", "/v1/resolve", refsBody("test/a"), false}, {"POST", "/v1/resolve", refsBody("test/a"), true},
			{"POST", "/v1/resolve?dry_run=true", refsBody("test/a"), false}, {"POST", "/v1/resolve-approved", refsBody("test/a"), false},
			{"GET", "/v1/metadata/test/a", "", false},
		} {
			t.Run(fmt.Sprintf("%s %s %s sealed=%v", how, read.method, read.path, read.sealed), func(t *testing.T) {
				e := newCredEnv(t)
				if err := e.srv.acl.SetAgentSealKey("worker", sealKey); err != nil {
					t.Fatal(err)
				}
				anyAgent := func(acl.Agent) error { return nil }
				if err := errors.Join(e.srv.acl.StageAlways("worker", acl.AlwaysOrigin{RequestID: "req_x", By: "someone"}, []string{"test/a"}, anyAgent),
					e.srv.acl.FinishAlways("worker", "req_x", anyAgent)); err != nil {
					t.Fatal(err)
				}
				ran := false
				real := e.srv.backend
				e.srv.backend = &pausedBackend{real, func() {
					if ran {
						return
					}
					ran = true
					if code, _ := e.do("POST", "/v1/agent-tokens/"+how, "admin-token", change); code != 200 {
						t.Errorf("the change: %d", code)
					}
				}}
				r := httptest.NewRequest(read.method, read.path, strings.NewReader(read.body))
				r.RemoteAddr = "127.0.0.1:1"
				r.Header.Set("Authorization", "Bearer old-token")
				if read.sealed {
					r.Header.Set("X-Phoenix-Seal-Key", sealKey)
				}
				w := httptest.NewRecorder()
				e.srv.ServeHTTP(w, r)
				if !ran || w.Code != 401 || strings.Contains(w.Body.String(), "synthetic-value") || strings.Contains(w.Body.String(), "sealed_value") {
					t.Errorf("ran %v, %d, want 401 and nothing delivered", ran, w.Code)
				}
				if b, _ := os.ReadFile(filepath.Join(e.dir, "audit.log")); !strings.Contains(string(b), `"reason":"token_replaced"`) {
					t.Error("no token_replaced line")
				}
			})
		}
	}
}
