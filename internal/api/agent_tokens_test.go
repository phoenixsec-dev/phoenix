package api

import (
	"bytes"
	"encoding/json"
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
	"github.com/phoenixsec/phoenix/internal/grant"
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
	if err := e.srv.acl.SetAgentSealKey("worker", otherKey()); err != nil {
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
		{"outer space", "admin-token", "set", `{"name":"worker","token":"a "}`, 400},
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
	for _, c := range [][3]string{{"set", `{"name":"worker","token":"new-token"}`, "denied"}, {"remove", `{"name":"worker"}`, "allowed"}} {
		e := newMachineEnv(t, false)
		e.srv.grants = nil // its file is in the same folder
		writable := breakDir(t, e.dir)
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
		if l := lines[len(lines)-1]; !strings.HasPrefix(l.Action, "agent.token_") || l.Reason != "not_saved" || l.Status != c[2] {
			t.Errorf("%s: line %+v", c[0], l)
		}
	}
}

// An admin whose own new token could not be saved is not locked out: the old
// one goes on working, and the answer and the audit line say so.
func TestSetOwnTokenFailedSave(t *testing.T) {
	e := newMachineEnv(t, false)
	writable := breakDir(t, e.dir)
	code, body := e.do("POST", "/v1/agent-tokens/set", "admin-token", `{"name":"admin","token":"new-token"}`)
	writable()
	if code != 500 || !strings.Contains(body, "your old token still works and the new one does not") {
		t.Errorf("%d", code)
	}
	for tok, want := range map[string]int{"admin-token": 200, "new-token": 401} {
		if code, _ := e.do("GET", "/v1/whoami", tok, ""); code != want {
			t.Errorf("whoami = %d, want %d", code, want)
		}
	}
	if l := e.lines(audit.QueryOptions{Path: "admin", Limit: 1})[0]; l.Action != "agent.token_set" || l.Status != "denied" || l.Reason != "not_saved" {
		t.Errorf("line %+v", l)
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
	e.approve(t, e.request(t, courierTok, "infra/other"), "")
	writable := breakDir(t, e.dir)
	w := e.do("POST", "/v1/agent-tokens/remove", adminTok, `{"name":"courier"}`)
	expect(t, w, http.StatusInternalServerError, CodeRevokeNotDurable)
	if n, err := e.srv.acl.Authenticate(courierTok); err != nil || n != "courier" {
		t.Error("the token is gone although its grants may come back")
	}
	// An identity without a token is answered without touching that store.
	if err := e.srv.acl.AddTokenlessAgent("bare", nil, acl.LabelChange{}); err != nil {
		t.Fatal(err)
	}
	expect(t, e.do("POST", "/v1/agent-tokens/remove", adminTok, `{"name":"bare"}`), http.StatusOK, "")
	writable()
	expect(t, e.do("POST", "/v1/agent-tokens/remove", adminTok, `{"name":"courier"}`), http.StatusOK, "")
	if e.srv.acl.HasToken("courier") {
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
	if err := e.srv.acl.StageAlways("worker", origin, []string{"other/b"}, "", anyAgent); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.acl.FinishAlways("worker", "req_x", true, "", anyAgent); err != nil {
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

// breakDir makes every save into a folder fail, for root too: the folder is
// moved away and a file put in its place. Files already open stay usable. The
// returned function undoes it.
func breakDir(t *testing.T, dir string) func() {
	t.Helper()
	away := dir + ".away"
	if err := os.Rename(dir, away); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, nil, 0600); err != nil {
		t.Fatal(err)
	}
	done := false
	undo := func() {
		if !done {
			done = true
			os.Remove(dir)
			os.Rename(away, dir)
		}
	}
	t.Cleanup(undo)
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
			{"GET", "/v1/metadata/test/a", "", false}, {"GET", "/v1/metadata/test/missing", "", false}, {"GET", "/v1/secrets/test/missing", "", false},
			{"POST", "/v1/resolve", refsBody("test/missing"), false}, {"POST", "/v1/resolve?dry_run=true", refsBody("test/missing"), false},
			// An earlier refusal must not skip the check.
			{"POST", "/v1/resolve?dry_run=true", `{"refs":["bad","phoenix://test/a"],"all_or_nothing":true}`, false},
			{"POST", "/v1/resolve", `{"refs":["bad","phoenix://test/a"],"all_or_nothing":true}`, false},
			{"POST", "/v1/resolve-approved?dry_run=true", `{"refs":["bad","phoenix://test/a"],"all_or_nothing":true}`, false},
		} {
			t.Run(fmt.Sprintf("%s %s %s sealed=%v", how, read.method, read.path, read.sealed), func(t *testing.T) {
				e := newCredEnv(t)
				if err := e.srv.acl.SetAgentSealKey("worker", sealKey); err != nil {
					t.Fatal(err)
				}
				anyAgent := func(acl.Agent) error { return nil }
				if err := errors.Join(e.srv.acl.StageAlways("worker", acl.AlwaysOrigin{RequestID: "req_x", By: "someone"}, []string{"test/a"}, "", anyAgent),
					e.srv.acl.FinishAlways("worker", "req_x", true, "", anyAgent)); err != nil {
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
				b, _ := os.ReadFile(filepath.Join(e.dir, "audit.log"))
				if !strings.Contains(string(b), `"reason":"token_replaced"`) {
					t.Error("no token_replaced line")
				}
				for _, l := range e.lines(audit.QueryOptions{Agent: "worker"}) {
					if l.Status == "allowed" {
						t.Errorf("audited as allowed: %s %s", l.Action, l.Path)
					}
				}
			})
		}
	}
}

// A use is not spent on an answer that is refused, by GET or by resolve.
func TestTokenReplacedWhileReadingSpendsNoUse(t *testing.T) {
	for _, read := range [][3]string{{"GET", "/v1/secrets/infra/other", ""}, {"POST", "/v1/resolve", refsBody("infra/other")}, {"POST", "/v1/resolve-approved", refsBody("infra/other")}} {
		e := newGrantEnv(t)
		e.set(func(s *config.AccessRequestsSettings) { s.RequireSealed = false })
		id := e.request(t, courierTok, "infra/other")
		gid := expect(t, e.do("POST", "/v1/access-requests/"+id+"/approve-limited", approverTok, `{"uses":1}`), http.StatusOK, "")["grant_id"]
		ran := false
		e.srv.backend = &pausedBackend{e.srv.backend, func() {
			if !ran {
				ran = true
				expect(t, e.do("POST", "/v1/agent-tokens/set", adminTok, `{"name":"courier","token":"another-token"}`), http.StatusOK, "")
			}
		}}
		w := e.do(read[0], read[1], courierTok, read[2])
		g, ok := e.store.GetGrant(fmt.Sprint(gid))
		refused := w.Code == http.StatusUnauthorized || w.Code == http.StatusForbidden
		if !ran || !refused || strings.Contains(w.Body.String(), "other-secret-value") || !ok || g.UseCount != 0 {
			t.Errorf("%s %s: ran %v, %d, grant found %v, %d uses", read[0], read[1], ran, w.Code, ok, g.UseCount)
		}
	}
}

// A token with a space or a letter outside ASCII in it works today, so it can
// be taken away and given back.
func TestSetTokenTakesWhatCreateTakes(t *testing.T) {
	e := newMachineEnv(t, false)
	for i, tok := range []string{"two words", "caf\u00e9", " leading", "\u00a0nbsp\u00a0"} {
		login := func() int {
			return e.send("GET", "/v1/whoami", http.Header{"Authorization": {"Bearer " + tok}}, "").code
		}
		e.admin("POST", "/v1/agents", fmt.Sprintf(`{"name":"svc","token":%q,"permissions":[]}`, tok), 200)
		made := login()
		e.admin("POST", "/v1/agent-tokens/remove", `{"name":"svc"}`, 200)
		gone := login()
		e.admin("POST", "/v1/agent-tokens/set", fmt.Sprintf(`{"name":"svc","token":%q}`, tok), 200)
		if again := login(); made != 200 || gone != 401 || again != 200 {
			t.Errorf("token %d: login after create %d, remove %d, set %d", i, made, gone, again)
		}
		e.admin("DELETE", "/v1/agents/svc", "", 200)
	}
}

// The token is taken away after the last read, before a ref that is refused
// without one: the values read before it are not handed over.
func TestTokenRemovedBeforeRefusedRef(t *testing.T) {
	for _, target := range []string{"/v1/resolve", "/v1/resolve-approved", "/v1/resolve?dry_run=true", "/v1/resolve-approved?dry_run=true"} {
		for _, last := range []string{"bad", "phoenix://none/x"} {
			for _, all := range []bool{false, true} {
				e := newCredEnv(t)
				anyAgent := func(acl.Agent) error { return nil }
				if err := errors.Join(e.srv.acl.StageAlways("worker", acl.AlwaysOrigin{RequestID: "req_x", By: "someone"}, []string{"test/a"}, "", anyAgent),
					e.srv.acl.FinishAlways("worker", "req_x", true, "", anyAgent)); err != nil {
					t.Fatal(err)
				}
				e.srv.beforeResolveRef = func(i int) {
					if i == 1 {
						if code, _ := e.do("POST", "/v1/agent-tokens/remove", "admin-token", `{"name":"worker"}`); code != 200 {
							t.Errorf("remove: %d", code)
						}
					}
				}
				code, body := e.do("POST", target, "old-token", fmt.Sprintf(`{"refs":["phoenix://test/a",%q],"all_or_nothing":%v}`, last, all))
				if code != 401 || strings.Contains(body, "values") {
					t.Errorf("%s, then %s, all_or_nothing %v: %d, want 401 and nothing", target, last, all, code)
				}
			}
		}
	}
}

// pausedFS runs a hook while the grant store saves.
type pausedFS struct {
	grant.OSFS
	hook func()
}

// WriteFileAtomic runs the hook right before the real write.
func (p *pausedFS) WriteFileAtomic(name string, data []byte, perm os.FileMode) error {
	if p.hook != nil {
		p.hook()
	}
	return p.OSFS.WriteFileAtomic(name, data, perm)
}

// The token is replaced while the use is being saved. A use that is spent goes
// with a value, and a refusal spends none.
func TestTokenReplacedWhileSpending(t *testing.T) {
	for _, read := range [][3]string{{"GET", "/v1/secrets/infra/other", ""}, {"POST", "/v1/resolve", refsBody("infra/other")}, {"POST", "/v1/resolve-approved", refsBody("infra/other")}} {
		fs := &pausedFS{}
		e := newGrantEnv(t, func(o *grant.Options) { o.FS = fs })
		e.set(func(s *config.AccessRequestsSettings) { s.RequireSealed = false })
		id := e.request(t, courierTok, "infra/other")
		gid := expect(t, e.do("POST", "/v1/access-requests/"+id+"/approve-limited", approverTok, `{"uses":1}`), http.StatusOK, "")["grant_id"]
		ran := false
		fs.hook = func() {
			if !ran {
				ran = true
				expect(t, e.do("POST", "/v1/agent-tokens/set", adminTok, `{"name":"courier","token":"another-token"}`), http.StatusOK, "")
			}
		}
		w := e.do(read[0], read[1], courierTok, read[2])
		g, ok := e.store.GetGrant(fmt.Sprint(gid))
		delivered := w.Code == http.StatusOK && strings.Contains(w.Body.String(), "other-secret-value")
		if !ran || !ok || delivered != (g.UseCount == 1) {
			t.Errorf("%s %s: ran %v, grant found %v, delivered %v, %d uses", read[0], read[1], ran, ok, delivered, g.UseCount)
		}
	}
}

// The token is replaced inside Spend, just before it checks the credential. The
// secret in the same batch that costs no use is not handed over either.
func TestTokenReplacedInsideSpend(t *testing.T) {
	for _, target := range []string{"/v1/resolve", "/v1/resolve-approved"} {
		for _, all := range []bool{false, true} {
			var armed, ran bool
			var e *grantEnv
			e = newGrantEnv(t, func(o *grant.Options) {
				exists := o.AgentExists
				o.AgentExists = func(name string) bool {
					if armed && !ran {
						ran = true
						expect(t, e.do("POST", "/v1/agent-tokens/set", adminTok, `{"name":"courier","token":"another-token"}`), http.StatusOK, "")
					}
					return exists(name)
				}
			})
			e.set(func(s *config.AccessRequestsSettings) { s.RequireSealed = false })
			anyAgent := func(acl.Agent) error { return nil }
			if err := errors.Join(e.srv.acl.StageAlways("courier", acl.AlwaysOrigin{RequestID: "req_x", By: "someone"}, []string{"infra/b2/app-key"}, "", anyAgent),
				e.srv.acl.FinishAlways("courier", "req_x", true, "", anyAgent)); err != nil {
				t.Fatal(err)
			}
			id := e.request(t, courierTok, "infra/other")
			gid := expect(t, e.do("POST", "/v1/access-requests/"+id+"/approve-limited", approverTok, `{"uses":1}`), http.StatusOK, "")["grant_id"]
			reads := 0
			e.srv.backend = &hookBackend{e.srv.backend, func() {
				if reads++; reads == 2 {
					armed = true // what asks next is Spend
				}
			}}
			w := e.do("POST", target, courierTok, fmt.Sprintf(`{"refs":["phoenix://infra/b2/app-key","phoenix://infra/other"],"all_or_nothing":%v}`, all))
			g, ok := e.store.GetGrant(fmt.Sprint(gid))
			if !ran || w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), "values") || strings.Contains(w.Body.String(), "errors") || !ok || g.UseCount != 0 {
				t.Errorf("%s, all_or_nothing %v: ran %v, %d, grant found %v, %d uses", target, all, ran, w.Code, ok, g.UseCount)
			}
		}
	}
}

// Two uses in one all-or-nothing batch: one approval ends and the token is
// replaced inside Spend, after it checked the credential. Nothing is spent, and
// the whole request is refused.
func TestTokenReplacedWhileAllOrNothingRefuses(t *testing.T) {
	for _, target := range []string{"/v1/resolve", "/v1/resolve-approved"} {
		var armed, ran bool
		var e *grantEnv
		e = newGrantEnv(t, func(o *grant.Options) {
			now := o.Now
			o.Now = func() time.Time {
				if armed && !ran {
					ran = true
					e.clock.Advance(2 * time.Minute)
					expect(t, e.do("POST", "/v1/agent-tokens/set", adminTok, `{"name":"courier","token":"another-token"}`), http.StatusOK, "")
				}
				return now()
			}
		})
		e.set(func(s *config.AccessRequestsSettings) { s.RequireSealed = false })
		var gids []string
		for path, ttl := range map[string]string{"infra/other": "1m", "infra/b2/app-key": "15m"} {
			id := e.request(t, courierTok, path)
			m := expect(t, e.do("POST", "/v1/access-requests/"+id+"/approve-limited", approverTok, `{"uses":1,"ttl":"`+ttl+`"}`), http.StatusOK, "")
			gids = append(gids, fmt.Sprint(m["grant_id"]))
		}
		reads := 0
		e.srv.backend = &hookBackend{e.srv.backend, func() {
			if reads++; reads == 2 {
				armed = true // the next time the clock is asked is inside Spend
			}
		}}
		w := e.do("POST", target, courierTok, `{"refs":["phoenix://infra/other","phoenix://infra/b2/app-key"],"all_or_nothing":true}`)
		uses := int64(0)
		for _, id := range gids {
			g, _ := e.store.GetGrant(id)
			uses += g.UseCount
		}
		if !ran || w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), "error_codes") || uses != 0 {
			t.Errorf("%s: ran %v, %d, %d uses", target, ran, w.Code, uses)
		}
	}
}

// P-01: agent create and --force refuse a token another identity already
// has, so one token never logs in as two identities.
func TestCreateAgentSharedTokenRefused(t *testing.T) {
	srv, adminToken := setupTestServer(t)
	readerRules := []acl.Permission{{Path: "test/*", Actions: []acl.Action{acl.ActionList, acl.ActionReadValue}}}
	for _, c := range []struct {
		how, query, name, token string
	}{
		{"create", "", "new", "reader-token"},
		{"force on a new name", "?force=true", "new", "reader-token"},
		{"force on another identity", "?force=true", "reader", "admin-token"},
	} {
		body, _ := json.Marshal(createAgentRequest{Name: c.name, Token: c.token, Permissions: readerRules})
		req := httptest.NewRequest("POST", "/v1/agents"+c.query, bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+adminToken)
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)
		if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "another identity already has that token") {
			t.Errorf("%s: %d %s", c.how, w.Code, w.Body.String())
		}
	}
	for tok, want := range map[string]string{"reader-token": "reader", "admin-token": "admin"} {
		if name, err := srv.acl.Authenticate(tok); name != want {
			t.Errorf("%s logs in as %q (%v)", want, name, err)
		}
	}
	if _, err := srv.acl.GetAgent("new"); err == nil {
		t.Error("the refused identity was made")
	}
}

// P-03: POST /v1/agents refuses a field it does not know, so a misspelled
// "permissions" never makes an identity with no rules.
func TestCreateAgentUnknownFieldRefused(t *testing.T) {
	srv, adminToken := setupTestServer(t)
	for _, body := range []string{
		`{"name":"new","token":"new-token","permisions":[{"path":"a/*","actions":["list"]}]}`,
		`{"name":"new","token":"new-token","permissions":[{"path":"a/*","action":["list"]}]}`,
		`{"name":"new","token":"new-token","permissions":[]} {}`,
		`{"name":"new","token":"new-token","SYNTHETIC-MARK-1":1,"permissions":[]}`,
		`{"name":"new","token":"new-token","permissions":[{"path":"a","actions":["list"],"always":{"at":"SYNTHETIC-MARK-2"}}]}`,
	} {
		req := httptest.NewRequest("POST", "/v1/agents", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+adminToken)
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid request body") {
			t.Errorf("%s: %d %s", body, w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), "SYNTHETIC-MARK") { // never repeats what was sent
			t.Errorf("%s: the reply repeats the body: %s", body, w.Body.String())
		}
	}
	if _, err := srv.acl.GetAgent("new"); err == nil {
		t.Error("an identity was made from a refused body")
	}
}

// Plain agent create checks the caller's admin right again after the body is
// read: one taken away meanwhile makes nothing, with a token or without.
func TestCreateAgentRecheckedAfterBody(t *testing.T) {
	for _, body := range []string{`{"name":"new","token":"new-token","permissions":[]}`, `{"name":"new","no_token":true,"permissions":[]}`} {
		srv, _ := setupTestServer(t)
		if err := srv.acl.AddAgent("ops", "ops-token", []acl.Permission{{Path: "agents", Actions: []acl.Action{acl.ActionAdmin}}}); err != nil {
			t.Fatal(err)
		}
		rest := strings.NewReader(body)
		taken := false
		req := httptest.NewRequest("POST", "/v1/agents", readerFunc(func(p []byte) (int, error) {
			if !taken { // while the body is read, another admin takes the right away
				taken = true
				if err := srv.acl.UpdateAgent("ops", "ops-token", nil); err != nil {
					t.Fatal(err)
				}
			}
			return rest.Read(p)
		}))
		req.Header.Set("Authorization", "Bearer ops-token")
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Errorf("%s: %d %s", body, w.Code, w.Body.String())
		}
		if _, err := srv.acl.GetAgent("new"); err == nil {
			t.Errorf("%s: the identity was made", body)
		}
	}
}
