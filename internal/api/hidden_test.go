package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/phoenixsec/phoenix/internal/acl"
	"github.com/phoenixsec/phoenix/internal/change"
	"github.com/phoenixsec/phoenix/internal/config"
	"github.com/phoenixsec/phoenix/internal/grant"
	"github.com/phoenixsec/phoenix/internal/policy"
)

// Values no answer about names may hold.
const (
	plainValue  = "synthetic-plain-value"
	hiddenValue = "synthetic-hidden-value"
)

// newNamesEnv is a change env with secrets app/db, app/mail/key, vault/root
// and vault/pin/code, and an agent "fresh" made without an access list.
func newNamesEnv(t *testing.T) *changeEnv {
	t.Helper()
	e := newChangeEnv(t, config.PermissionChangesConfig{})
	for path, value := range map[string]string{"app/db": plainValue, "app/mail/key": plainValue, "vault/root": hiddenValue, "vault/pin/code": hiddenValue} {
		if err := e.srv.backend.Set(path, value, "admin", "about "+path, []string{"t"}); err != nil {
			t.Fatal(err)
		}
	}
	if code, _, body := e.call("admin", "POST", "/v1/agents", map[string]any{"name": "fresh", "token": "fresh-token"}); code != 200 {
		t.Fatalf("create: %d %s", code, body)
	}
	return e
}

// addAuditor makes an agent that may read the audit log and the status.
func (e *changeEnv) addAuditor() {
	e.t.Helper()
	if err := e.srv.acl.AddAgent("auditor", "auditor-token", []acl.Permission{
		{Path: "audit", Actions: []acl.Action{acl.ActionList}}, {Path: "status", Actions: []acl.Action{acl.ActionList}}}); err != nil {
		e.t.Fatal(err)
	}
}

// hide sets a hidden rule on pattern through the live route.
func (e *changeEnv) hide(pattern string) {
	e.t.Helper()
	if code, r, body := e.call("ops", "POST", "/v1/policy/rules", map[string]any{"op": "set", "path": pattern, "rule": policy.Rule{Hidden: true}}); code != 200 || r.Status != "applied" {
		e.t.Fatalf("hide %s: %d %s", pattern, code, body)
	}
}

// Without an access list a new agent sees every name and description and
// reads nothing; with an empty one it sees nothing.
func TestNewAgentSeesNamesOnly(t *testing.T) {
	e := newNamesEnv(t)
	for _, path := range []string{"/v1/secrets/", "/v1/metadata/", "/v1/metadata/?tag=t", "/v1/metadata/app/db"} {
		code, _, body := e.call("fresh", "GET", path, nil)
		if code != 200 || !strings.Contains(body, "app/db") || strings.Contains(body, "-value") {
			t.Errorf("%s: %d, names %v, a value %v", path, code, strings.Contains(body, "app/db"), strings.Contains(body, "-value"))
		}
	}
	if _, _, body := e.call("fresh", "GET", "/v1/metadata/", nil); !strings.Contains(body, "about vault/root") {
		t.Error("no descriptions in the list")
	}
	if code, _, body := e.call("fresh", "GET", "/v1/secrets/app/db", nil); code != 403 || !strings.Contains(body, "you can see that this secret is there") || strings.Contains(body, plainValue) {
		t.Errorf("read: %d", code)
	}
	if _, _, body := e.call("fresh", "POST", "/v1/resolve", map[string]any{"refs": []string{"phoenix://app/db"}}); strings.Contains(body, plainValue) || !strings.Contains(body, CodeACLDenied) {
		t.Error("resolve gave a value")
	}
	// Names are all it gets: not the audit log, status, agents or rules.
	for _, path := range []string{"/v1/audit", "/v1/status", "/v1/agents", "/v1/policy/rules", "/v1/agents/ops/permissions"} {
		if code, _, _ := e.call("fresh", "GET", path, nil); code != 403 {
			t.Errorf("%s: %d, want 403", path, code)
		}
	}

	if code, _, body := e.call("admin", "POST", "/v1/agents", map[string]any{"name": "blind", "token": "blind-token", "permissions": []any{}}); code != 200 || !strings.Contains(body, `"permissions":[]`) {
		t.Fatalf("create blind: %d %s", code, body)
	}
	// null is what a client sends for "no list": no access, as it always was.
	if code, _, body := e.call("admin", "POST", "/v1/agents", map[string]any{"name": "nil", "token": "nil-token", "permissions": nil}); code != 200 || !strings.Contains(body, `"permissions":[]`) {
		t.Errorf("create with null: %d %s", code, body)
	}
	if _, _, body := e.call("blind", "GET", "/v1/secrets/", nil); !strings.Contains(body, `"paths":[]`) {
		t.Errorf("an agent made with an empty list sees %s", body)
	}
}

// Only making an agent uses the default: a file from before loads as it is,
// and replacing an agent without a list never widens it.
func TestExistingAccessListsStay(t *testing.T) {
	file := filepath.Join(t.TempDir(), "acl.json")
	old := `{"agents":{
	  "none":{"name":"none","token_hash":"sha256:a","permissions":null},
	  "left-out":{"name":"left-out","token_hash":"sha256:b"},
	  "some":{"name":"some","token_hash":"sha256:c","permissions":[{"path":"app/*","actions":["read_value"]}]}}}`
	if err := os.WriteFile(file, []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	a, err := acl.New(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.AddAgent("later", "later-token", nil); err != nil { // makes it save
		t.Fatal(err)
	}
	if a, err = acl.New(file); err != nil {
		t.Fatal(err)
	}
	want := map[string][]acl.Permission{"none": {}, "left-out": {}, "some": {{Path: "app/*", Actions: []acl.Action{acl.ActionReadValue}}}}
	for name, perms := range want {
		if got, _, err := a.Permissions(name); err != nil || !reflect.DeepEqual(got, perms) {
			t.Errorf("%s: %v (%v)", name, got, err)
		}
	}

	e := newNamesEnv(t)
	if code, _, body := e.call("admin", "POST", "/v1/agents?force=true", map[string]any{"name": "worker", "token": "worker-2-token"}); code != 200 {
		t.Fatalf("force: %d %s", code, body)
	}
	if e.can("worker", "vault/root", acl.ActionList) {
		t.Error("--force without a list widened an existing agent")
	}
}

// A hidden secret is in no list, search or count an agent gets, admin
// included, from the moment the rule is set and until it is taken off.
func TestHiddenIsInNoList(t *testing.T) {
	e := newNamesEnv(t)
	e.addAuditor()
	if err := e.srv.acl.AddAgent("reader", "reader-token", []acl.Permission{{Path: "*", Actions: []acl.Action{acl.ActionList, acl.ActionReadValue}}}); err != nil {
		t.Fatal(err)
	}
	// Rules and logs that name it, made before it was hidden too.
	e.perms("ops", "worker", "add", "vault/root", acl.ActionReadValue)
	e.call("fresh", "GET", "/v1/secrets/vault/root", nil)
	e.hide("vault/**")
	e.call("fresh", "GET", "/v1/secrets/vault/root", nil)

	health := func() string { _, _, b := e.call("fresh", "GET", "/v1/health", nil); return b }
	for _, c := range []struct{ who, path string }{
		{"fresh", "/v1/secrets/"}, {"fresh", "/v1/secrets/vault/"}, {"fresh", "/v1/metadata/"}, {"fresh", "/v1/metadata/vault/"}, {"fresh", "/v1/metadata/?tag=t"},
		{"admin", "/v1/secrets/"}, {"admin", "/v1/metadata/"}, {"reader", "/v1/secrets/vault/"},
		{"auditor", "/v1/audit"}, {"auditor", "/v1/status"},
		{"asker", "/v1/policy/rules"}, {"asker", "/v1/changes"}, {"asker", "/v1/agents/worker/permissions"},
	} {
		if code, _, body := e.call(c.who, "GET", c.path, nil); code != 200 || strings.Contains(body, "vault") {
			t.Errorf("%s as %s: %d, names it: %v", c.path, c.who, code, strings.Contains(body, "vault"))
		}
	}
	if !strings.Contains(health(), `"secrets":2`) {
		t.Errorf("count with 2 of 4 hidden: %s", health())
	}
	// Who runs an area sees its records whole.
	for who, path := range map[string]string{"ops": "/v1/policy/rules", "admin": "/v1/audit"} {
		if _, _, body := e.call(who, "GET", path, nil); !strings.Contains(body, "vault/") {
			t.Errorf("%s: %s does not show it", who, path)
		}
	}
	if code, _, _ := e.call("reader", "GET", "/v1/secrets/vault/root", nil); code != 200 {
		t.Errorf("hiding stopped a permitted read: %d", code)
	}

	if code, r, body := e.call("ops", "POST", "/v1/policy/rules", map[string]any{"op": "remove", "path": "vault/**"}); code != 200 || r.Status != "applied" {
		t.Fatalf("unhide: %d %s", code, body)
	}
	if _, _, body := e.call("fresh", "GET", "/v1/secrets/", nil); !strings.Contains(body, "vault/root") {
		t.Error("still hidden after the rule went")
	}
	raw, _ := os.ReadFile(filepath.Join(e.dir, "audit.log"))
	if !strings.Contains(string(raw), "rule vault/** added: source_ip any, hidden") {
		t.Error("the mark is not in the audit log")
	}
}

// Every answer about a hidden path is the one for a path with no secret.
func TestHiddenAnswersLikeMissing(t *testing.T) {
	e := newNamesEnv(t)
	e.hide("vault/**")
	// Siblings with one name apart, so only the name differs in the answers.
	if err := e.srv.backend.Set("app/hid", hiddenValue, "admin", "", nil); err != nil {
		t.Fatal(err)
	}
	e.hide("app/hid")
	for _, who := range []string{"fresh", "worker", "asker"} {
		for _, pair := range [][2]string{{"vault/root", "vault/none"}, {"app/hid", "app/non"}, {"vault/pin", "vault/nil"}} {
			for _, route := range []string{"/v1/secrets/", "/v1/metadata/", "/v1/metadata/X/", "/v1/policy/check?check=allow_unseal&path="} {
				at := func(p string) (int, string) {
					url := route + p
					if strings.Contains(route, "X") {
						url = strings.Replace(route, "X", p, 1)
					}
					code, _, body := e.call(who, "GET", url, nil)
					return code, strings.ReplaceAll(body, p, "P")
				}
				c1, b1 := at(pair[0])
				c2, b2 := at(pair[1])
				if c1 != c2 || b1 != b2 {
					t.Errorf("%s as %s: %s answers %d %s, a missing one %d %s", route, who, pair[0], c1, failBody(b1), c2, failBody(b2))
				}
			}
		}
	}
	at := func(p string) string {
		_, _, body := e.call("fresh", "POST", "/v1/resolve", map[string]any{"refs": []string{"phoenix://" + p}})
		return strings.ReplaceAll(body, p, "P")
	}
	if at("vault/root") != at("vault/none") {
		t.Error("resolve tells them apart")
	}
}

// An agent that knows a hidden path can ask for it, and use it once approved.
func TestHiddenCanBeRequested(t *testing.T) {
	e := newGrantEnv(t)
	pe, err := policy.Load([]byte(`{"attestation":{"infra/b2/app-key":{"hidden":true}}}`))
	if err != nil {
		t.Fatal(err)
	}
	e.srv.SetPolicy(pe)
	if d := expect(t, e.sealedGet("infra/b2/app-key", courierTok), http.StatusForbidden, CodeACLDenied); d["next_step"] != NextRequestUse {
		t.Fatalf("denial = %v", d)
	}
	e.approve(t, e.request(t, courierTok, "infra/b2/app-key"), "")
	expect(t, e.sealedGet("infra/b2/app-key", courierTok), http.StatusOK, "")
	if strings.Contains(e.do("GET", "/v1/secrets/", adminTok, "").Body.String(), "b2/app-key") {
		t.Fatal("approval listed it")
	}
}

// Someone with ask on policy can't pull a hidden name out of a change they
// did not make: not by undoing it, not by asking for a reload.
func TestHiddenStaysOutOfChangeReplies(t *testing.T) {
	e := newNamesEnv(t)
	e.hide("vault/root")
	id := e.srv.changes.store.Latest(change.Policy, "vault/root")
	code, r, body := e.call("asker", "POST", "/v1/changes/"+id+"/undo", map[string]any{})
	if code != 202 || strings.Contains(body, "vault") {
		t.Fatalf("undo: %d, names it: %v", code, strings.Contains(body, "vault"))
	}
	if _, _, body := e.call("asker", "GET", "/v1/changes/requests/"+r.Request.ID, nil); strings.Contains(body, "vault") {
		t.Error("request status names it")
	}
	if p := e.srv.PendingChanges(); len(p) != 1 || !strings.Contains(p[0].Summary, "vault/root") {
		t.Error("the person who answers does not see the name")
	}
	if err := os.WriteFile(filepath.Join(e.dir, "policy.json"), []byte(`{"attestation":{"vault/root":{"hidden":true},"app/db":{"hidden":true}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	code, r, body = e.call("asker", "POST", "/v1/reload", map[string]any{"file": "policy"})
	if code != 202 || strings.Contains(body, "app/db") || strings.Contains(body, "vault") {
		t.Fatalf("reload: %d names what the file hides", code)
	}
	// Nor in the log, though the file's rules are not in force yet, and still
	// not once a person said no.
	e.addAuditor()
	logged := func(when string) {
		for _, path := range []string{"/v1/audit", "/v1/status"} {
			if _, _, body := e.call("auditor", "GET", path, nil); strings.Contains(body, "app/db") || !strings.Contains(body, "policy.reload") {
				t.Errorf("%s names what the file hides (%s)", path, when)
			}
		}
	}
	logged("waiting")
	if _, err := e.srv.DenyChange(r.Request.ID, "dashboard@192.0.2.9", "192.0.2.9", ""); err != nil {
		t.Fatal(err)
	}
	logged("denied")

	// Approved, but the file does not load any more: the note is the reason.
	_, r, _ = e.call("asker", "POST", "/v1/reload", map[string]any{"file": "policy"})
	if err := os.WriteFile(filepath.Join(e.dir, "policy.json"), []byte(`{"attestation":{"app/db/*/x":{"hidden":true}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.srv.ApproveChange(r.Request.ID, "dashboard@192.0.2.9", "192.0.2.9"); err == nil {
		t.Fatal("a file that does not load was loaded")
	}
	if _, _, body := e.call("asker", "GET", "/v1/changes/requests/"+r.Request.ID, nil); !strings.Contains(body, `"failed"`) || strings.Contains(body, "app/db") {
		t.Error("the failed request names what the file holds")
	}
	logged("failed")
}

// A folder typed without its slash says how to list it, and only when there
// is something below it the caller can see.
func TestFolderWithoutSlash(t *testing.T) {
	e := newNamesEnv(t)
	for _, route := range []string{"/v1/secrets/", "/v1/metadata/"} {
		for _, who := range []string{"fresh", "worker", "admin"} {
			if code, _, body := e.call(who, "GET", route+"app", nil); code != 404 || !strings.Contains(body, "end the path with a slash") {
				t.Errorf("%sapp as %s: %d %s", route, who, code, failBody(body))
			}
		}
		if code, _, body := e.call("worker", "GET", route+"vault", nil); code != 403 || strings.Contains(body, "slash") {
			t.Errorf("%svault: told an agent that can't see into it: %d", route, code)
		}
	}
	// A rule covering the folder must not turn it into an address problem.
	e.srv.policy.SetRule("app/**", nil, &policy.Rule{AllowedIPs: []string{"192.0.2.9"}, RequestOnly: true})
	if code, _, body := e.call("admin", "GET", "/v1/secrets/app/mail", nil); code != 404 || !strings.Contains(body, "slash") {
		t.Errorf("folder under a rule: %d %s", code, failBody(body))
	}
}

// Address and sealing rules guard the value and leave the name listed.
func TestReadRulesDoNotHideNames(t *testing.T) {
	e := newNamesEnv(t)
	for pattern, r := range map[string]policy.Rule{"app/db": {AllowedIPs: []string{"192.0.2.9"}}, "vault/*": {RequireSealed: true}} {
		if err := e.srv.policy.SetRule(pattern, nil, &r); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{"/v1/secrets/", "/v1/metadata/"} {
		if _, _, body := e.call("fresh", "GET", path, nil); !strings.Contains(body, "app/db") || !strings.Contains(body, "vault/root") {
			t.Errorf("%s hides a name", path)
		}
	}
	if code, _, _ := e.call("fresh", "GET", "/v1/metadata/app/db", nil); code != 200 {
		t.Errorf("info: %d", code)
	}
	e.srv.acl.AddAgent("reader", "reader-token", []acl.Permission{{Path: "*", Actions: []acl.Action{acl.ActionReadValue}}})
	code, _, body := e.call("reader", "GET", "/v1/secrets/app/db", nil)
	var d map[string]string
	json.Unmarshal([]byte(body), &d)
	if code != 403 || d["rule"] != policy.KindSourceAddress || strings.Contains(body, plainValue) {
		t.Errorf("read from another address: %d %s", code, d["code"])
	}
}

// No refusal tells a caller that may only ask the name of a hidden secret:
// not a rule's conflict, a file that does not load, or an address denial.
func TestHiddenStaysOutOfErrors(t *testing.T) {
	e := newNamesEnv(t)
	e.srv.accessCfg.Store(&config.AccessRequestsSettings{DenyPaths: []string{"vault/root"}})
	e.srv.policy.SetRule("vault/root", nil, &policy.Rule{Hidden: true, AllowedIPs: []string{"192.0.2.9"}})
	e.srv.acl.UpdateAgent("asker", "asker-token", []acl.Permission{
		{Path: "policy", Actions: []acl.Action{acl.ActionAsk}}, {Path: "agents", Actions: []acl.Action{acl.ActionAsk}}, {Path: "vault/*", Actions: []acl.Action{acl.ActionReadValue}}})
	// The same words whether or not what conflicts is hidden.
	e.srv.accessCfg.Store(&config.AccessRequestsSettings{DenyPaths: []string{"vault/root", "app/db"}})
	var texts []string
	for _, p := range []string{"vault/root", "app/db"} {
		_, _, body := e.call("asker", "POST", "/v1/policy/rules", map[string]any{"op": "set", "path": p, "rule": map[string]any{"request_only": true}})
		texts = append(texts, body)
	}
	if texts[0] != texts[1] {
		t.Error("a conflict says which guess is hidden")
	}
	conflict := map[string]any{"op": "set", "path": "*", "rule": map[string]any{"request_only": true}}
	if code, _, body := e.call("asker", "POST", "/v1/policy/rules", conflict); code != 400 || strings.Contains(body, "vault") {
		t.Errorf("conflict: %d %s", code, failBody(body))
	}
	if _, _, body := e.call("ops", "POST", "/v1/policy/rules", conflict); !strings.Contains(body, "vault/root") {
		t.Error("an admin is not told what conflicts")
	}
	if code, _, body := e.call("asker", "GET", "/v1/secrets/vault/root", nil); code != 403 || strings.Contains(body, "rule_pattern") {
		t.Errorf("address denial: %d gives the pattern", code)
	}
	if _, _, body := e.call("asker", "POST", "/v1/resolve", map[string]any{"refs": []string{"phoenix://vault/root"}}); strings.Contains(body, "rule_pattern") {
		t.Error("resolve gives the pattern")
	}
	for file, content := range map[string]string{
		"policy.json": `{"attestation":{"new/*/name":{"hidden":true}}}`,
		"acl.json":    `{"agents":{"x":{"permissions":[{"path":"new/x/name","actions":["read"]}]}}}`,
	} {
		if err := os.WriteFile(filepath.Join(e.dir, file), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		if code, _, body := e.call("asker", "POST", "/v1/reload", map[string]any{"file": strings.TrimSuffix(file, ".json")}); code != 400 || strings.Contains(body, "new/") {
			t.Errorf("%s: %d %s", file, code, failBody(body))
		}
	}
}

// A log reader's own refused guess reads back as typed, right or wrong.
func TestOwnLogLinesConfirmNoGuess(t *testing.T) {
	e := newNamesEnv(t)
	e.addAuditor()
	e.hide("vault/root")
	for _, p := range []string{"vault/root", "vault/none"} {
		e.call("auditor", "GET", "/v1/secrets/"+p, nil)
		for _, path := range []string{"/v1/audit?agent=auditor", "/v1/status"} {
			if _, _, body := e.call("auditor", "GET", path, nil); !strings.Contains(body, `"path":"`+p+`"`) {
				t.Errorf("%s: the guess %s does not read back as typed", path, p)
			}
		}
	}
	// The same for a rule change it has no right to make, and for the hints a
	// client sends along.
	entries := func() string { _, _, body := e.call("auditor", "GET", "/v1/audit?agent=auditor", nil); return body }
	for _, p := range []string{"vault/root", "vault/none"} {
		before := strings.Count(entries(), p)
		body, _ := json.Marshal(map[string]any{"op": "remove", "path": p})
		req := httptest.NewRequest("POST", "/v1/policy/rules", strings.NewReader(string(body)))
		req.RemoteAddr = "127.0.0.1:1234"
		req.Header.Set("Authorization", "Bearer auditor-token")
		req.Header.Set(callerAuditHeaders[0].header, p)
		w := httptest.NewRecorder()
		if e.srv.ServeHTTP(w, req); w.Code != 403 {
			t.Fatalf("remove: %d", w.Code)
		}
		if got := strings.Count(entries(), p) - before; got != 2 { // path and hint
			t.Errorf("a refused change on %s reads back %d times, want 2", p, got)
		}
	}
	// An undo names a change, not a secret: its line must not add the name.
	n := strings.Count(entries(), "vault/root")
	id := e.srv.changes.store.Latest(change.Policy, "vault/root")
	if code, _, _ := e.call("auditor", "POST", "/v1/changes/"+id+"/undo", map[string]any{}); code != 403 {
		t.Fatalf("undo: %d", code)
	}
	if body := entries(); strings.Count(body, "vault/root") != n || !strings.Contains(body, `"path":"`+id+`"`) {
		t.Error("a refused undo names the secret")
	}
}

// What an agent was given by name it still sees: its own rules say what it
// may use. Another agent that may only ask sees them masked.
func TestOwnAccessNamesHidden(t *testing.T) {
	e := newNamesEnv(t)
	e.perms("ops", "worker", "add", "vault/root", acl.ActionReadValue)
	e.hide("vault/root")
	if _, _, body := e.call("worker", "GET", "/v1/agents/worker/permissions", nil); !strings.Contains(body, "vault/root") {
		t.Error("an agent no longer sees what it was given")
	}
	if _, _, body := e.call("asker", "GET", "/v1/agents/worker/permissions", nil); strings.Contains(body, "vault") {
		t.Error("another agent sees it")
	}
}

// The same for changes an asker may ask for, when they are refused before a
// person sees them, and for undos, whose path the asker never sent.
func TestRefusedAsksConfirmNoGuess(t *testing.T) {
	e := newNamesEnv(t)
	var perms []acl.Permission
	for path, act := range map[string]acl.Action{"policy": acl.ActionAsk, "audit": acl.ActionList, "status": acl.ActionList} {
		perms = append(perms, acl.Permission{Path: path, Actions: []acl.Action{act}})
	}
	if err := e.srv.acl.AddAgent("both", "both-token", perms); err != nil {
		t.Fatal(err)
	}
	e.hide("vault/root")
	first := e.srv.changes.store.Latest(change.Policy, "vault/root")
	last := func(status int, method, path string, body map[string]any, want string) {
		t.Helper()
		if code, _, b := e.call("both", method, path, body); code != status {
			t.Fatalf("%s: %d %s, want %d", path, code, failBody(b), status)
		}
		for _, log := range []string{"/v1/audit?agent=both&limit=1", "/v1/status"} {
			_, _, b := e.call("both", "GET", log, nil)
			if !strings.Contains(b, `"path":"`+want+`"`) || (want != "vault/root" && strings.Contains(b, "vault/root")) {
				t.Errorf("%s after %d on %s does not show just %s", log, status, path, want)
			}
		}
	}
	limit := func(p string) map[string]any {
		return map[string]any{"op": "set", "path": p, "rule": map[string]any{"require_sealed": true}}
	}
	file := filepath.Join(e.dir, "policy.json")
	saved, _ := os.ReadFile(file)
	if err := os.WriteFile(file, append(saved, ' '), 0600); err != nil { // a hand edit: 409
		t.Fatal(err)
	}
	last(409, "POST", "/v1/policy/rules", limit("vault/none"), "vault/none")
	last(409, "POST", "/v1/changes/"+first+"/undo", nil, first)
	last(409, "POST", "/v1/policy/rules", limit("vault/root"), "vault/root")
	if err := os.WriteFile(file, saved, 0600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < change.MaxPendingPerAgent; i++ {
		e.call("both", "POST", "/v1/policy/rules", limit("app/x"+string(rune('a'+i))))
	}
	last(429, "POST", "/v1/policy/rules", limit("vault/none"), "vault/none")
	last(429, "POST", "/v1/changes/"+first+"/undo", nil, first)
	last(429, "POST", "/v1/policy/rules", limit("vault/root"), "vault/root")

	// An undo of something changed since.
	if code, _, _ := e.call("ops", "POST", "/v1/policy/rules", map[string]any{"op": "set", "path": "vault/root", "rule": policy.Rule{Hidden: true, RequireSealed: true}}); code != 200 {
		t.Fatal(code)
	}
	for i := 0; i < 5; i++ { // out of the status page's last lines
		e.call("both", "GET", "/v1/secrets/", nil)
	}
	last(409, "POST", "/v1/changes/"+first+"/undo", nil, first)
}

// "Use it or ask" and the folder answer say the same about a hidden secret as
// about a missing one, also to an agent that may use everything.
func TestUseOrAskConfirmsNoGuess(t *testing.T) {
	e := newNamesEnv(t)
	e.srv.SetUseWithoutSeeing(true)
	gs, err := grant.Open(grant.Options{Path: filepath.Join(t.TempDir(), "grants.json")})
	if err != nil {
		t.Fatal(err)
	}
	e.srv.SetGrantStore(gs)
	e.srv.SetAccessRequests((&config.Config{AccessRequests: config.NewInstallAccessRequests()}).AccessRequestsSettings())
	if err := e.srv.acl.AddAgent("user", "user-token", []acl.Permission{{Path: "*", Actions: []acl.Action{acl.ActionList, acl.ActionReadValue}}}); err != nil {
		t.Fatal(err)
	}
	// app/hid is a secret of its own; app/box has a hidden secret below it;
	// app/mix is a hidden secret with a visible one below it.
	for _, p := range []string{"app/hid", "app/box/x", "app/mix", "app/mix/x", "app/not/x"} {
		if err := e.srv.backend.Set(p, hiddenValue, "admin", "", nil); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{"vault/**", "app/hid", "app/box/**", "app/mix"} {
		e.hide(p)
	}
	for _, pair := range [][2]string{{"vault/root", "vault/none"}, {"vault/pin", "vault/nil"}, {"app/hid", "app/non"}, {"app/box", "app/bin"}, {"app/mix", "app/not"}} {
		for _, r := range []struct{ method, path, body string }{
			{"GET", "/v1/secrets/P", ""},
			{"POST", "/v1/resolve", `{"refs":["phoenix://P"]}`},
			{"POST", "/v1/resolve?dry_run=true", `{"refs":["phoenix://P"],"purpose":"look"}`},
			{"POST", "/v1/resolve-look", `{"refs":["phoenix://P"]}`},
		} {
			at := func(p string) (int, string) {
				w := httptest.NewRecorder()
				req := httptest.NewRequest(r.method, strings.ReplaceAll(r.path, "P", p), strings.NewReader(strings.ReplaceAll(r.body, "P", p)))
				req.Header.Set("Authorization", "Bearer user-token")
				e.srv.ServeHTTP(w, req)
				return w.Code, strings.ReplaceAll(w.Body.String(), p, "P")
			}
			c1, b1 := at(pair[0])
			c2, b2 := at(pair[1])
			if c1 != c2 || b1 != b2 {
				t.Errorf("%s %s: %s answers %d %s, %s %d %s", r.method, r.path, pair[0], c1, failBody(b1), pair[1], c2, failBody(b2))
			}
		}
	}
	// Asking to use one is refused the same way, and says nothing either.
	ask := func(p string) (int, string) {
		code, _, body := e.call("user", "POST", "/v1/access-requests", map[string]any{"paths": []string{p}, "reason": "x"})
		return code, strings.ReplaceAll(body, p, "P")
	}
	c1, b1 := ask("vault/root")
	c2, b2 := ask("vault/none")
	if c1 != c2 || b1 != b2 {
		t.Errorf("request: %d %s, missing %d %s", c1, failBody(b1), c2, failBody(b2))
	}
	if _, _, body := e.call("user", "GET", "/v1/secrets/vault/root", nil); !strings.Contains(body, `"look_requestable":true`) {
		t.Error("the comparison ran without a look being requestable")
	}
	// A folder it can see into is still named as one; a secret is not.
	if code, _, body := e.call("user", "GET", "/v1/secrets/app", nil); code != 404 || !strings.Contains(body, "slash") {
		t.Errorf("folder: %d %s", code, failBody(body))
	}
	if code, _, body := e.call("user", "GET", "/v1/secrets/app/db", nil); code != 403 || !strings.Contains(body, CodeUseOrAsk) {
		t.Errorf("secret: %d %s", code, failBody(body))
	}
}
