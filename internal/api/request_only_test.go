package api

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/phoenixsec/phoenix/internal/acl"
	"github.com/phoenixsec/phoenix/internal/change"
	"github.com/phoenixsec/phoenix/internal/config"
	"github.com/phoenixsec/phoenix/internal/grant"
	"github.com/phoenixsec/phoenix/internal/policy"
)

// requestOnlyEnv is a grant env where courier may read everything standing
// (*:read_value) and infra/b2/app-key is request-only.
func requestOnlyEnv(t *testing.T, rules string) *grantEnv {
	t.Helper()
	e := newGrantEnv(t)
	if err := e.srv.acl.UpdateAgent("courier", courierTok, []acl.Permission{{Path: "*", Actions: []acl.Action{acl.ActionList, acl.ActionReadValue}}}); err != nil {
		t.Fatal(err)
	}
	pe, err := policy.Load([]byte(rules))
	if err != nil {
		t.Fatal(err)
	}
	e.srv.SetPolicy(pe)
	return e
}

const requestOnlyKey = `{"attestation":{"infra/b2/app-key":{"request_only":true}}}`

// Standing permission never reads a request-only secret, not even *:admin;
// the denial says why and points at a request. Other secrets read as before.
func TestRequestOnlyRefusesStandingRead(t *testing.T) {
	e := requestOnlyEnv(t, requestOnlyKey)
	for _, w := range []*httptest.ResponseRecorder{e.sealedGet("infra/b2/app-key", courierTok), e.do("GET", "/v1/secrets/infra/b2/app-key", adminTok, "")} {
		d := expect(t, w, http.StatusForbidden, CodeRequestOnly)
		if d["next_step"] != NextRequestUse || !strings.Contains(d["detail"].(string), "request-only") {
			t.Fatalf("denial = %v", d)
		}
	}
	rm := expect(t, e.do("POST", "/v1/resolve", courierTok, `{"refs":["phoenix://infra/b2/app-key","phoenix://infra/other"]}`, "X-Phoenix-Seal-Key: "+e.sealPub), http.StatusOK, "")
	ec := rm["error_codes"].(map[string]any)["phoenix://infra/b2/app-key"].(map[string]any)
	if ec["code"] != CodeRequestOnly || ec["next_step"] != NextRequestUse {
		t.Fatalf("resolve denial = %v", ec)
	}
	if _, ok := rm["sealed_values"].(map[string]any)["phoenix://infra/other"]; !ok {
		t.Fatal("a secret that is not request-only was refused")
	}
	// The name still lists, so an agent can find it and ask.
	l := expect(t, e.do("GET", "/v1/secrets/infra/b2/", courierTok, ""), http.StatusOK, "")
	if ps := l["paths"].([]any); len(ps) != 1 || ps[0] != "infra/b2/app-key" {
		t.Fatalf("list = %v", l)
	}
	// Write keeps following the ACL (an admin can rotate it).
	expect(t, e.do("PUT", "/v1/secrets/infra/b2/app-key", adminTok, `{"value":"rotated"}`), http.StatusOK, "")
}

// A narrower rule without the flag does not open it again: any matching rule
// that sets request_only counts.
func TestRequestOnlyNotUndoneByNarrowerRule(t *testing.T) {
	e := requestOnlyEnv(t, `{"attestation":{"infra/**":{"request_only":true},"infra/b2/app-key":{"require_sealed":true}}}`)
	expect(t, e.sealedGet("infra/b2/app-key", courierTok), http.StatusForbidden, CodeRequestOnly)
}

// Request, approve once, read once, refused after. The request is filed
// although the ACL allows read_value.
func TestRequestOnlyGrantReadsOnce(t *testing.T) {
	e := requestOnlyEnv(t, requestOnlyKey)
	id := e.request(t, courierTok, "infra/b2/app-key")
	e.approve(t, id, `{"uses":1}`)
	w := e.sealedGet("infra/b2/app-key", courierTok)
	expect(t, w, http.StatusOK, "")
	if got := e.openSealed(t, w); got != "b2-secret-value" {
		t.Fatalf("wrong value (%d bytes)", len(got))
	}
	expect(t, e.sealedGet("infra/b2/app-key", courierTok), http.StatusForbidden, CodeGrantExpired)
}

// A grant still has to pass the path's other rules, such as source_ip.
func TestRequestOnlyGrantStillChecksSourceIP(t *testing.T) {
	e := requestOnlyEnv(t, requestOnlyKey)
	e.approve(t, e.request(t, courierTok, "infra/b2/app-key"), "")
	pe, err := policy.Load([]byte(`{"attestation":{"infra/b2/app-key":{"request_only":true,"source_ip":["10.9.9.9"]}}}`))
	if err != nil {
		t.Fatal(err)
	}
	e.srv.SetPolicy(pe)
	expect(t, e.sealedGet("infra/b2/app-key", courierTok), http.StatusForbidden, CodeAttestationRequired)
}

// Always would be standing access: refused for a request-only path.
func TestRequestOnlyRefusesAlways(t *testing.T) {
	e := requestOnlyEnv(t, requestOnlyKey)
	id := e.request(t, courierTok, "infra/b2/app-key")
	_, _, err := e.srv.ApproveAccessRequestAs(id, "dashboard@192.0.2.9", "192.0.2.9", grant.Approval{Always: true})
	if err == nil || !strings.Contains(err.Error(), "request-only") {
		t.Fatalf("always on a request-only path: %v", err)
	}
}

// requestOnlyChangeEnv is a change env with live self-widening and a
// request-only rule on vault/*, set live by ops (policy:admin).
func requestOnlyChangeEnv(t *testing.T) *changeEnv {
	t.Helper()
	e := newChangeEnv(t, config.PermissionChangesConfig{SelfWiden: config.SelfWidenLive})
	if code, r, body := e.call("ops", "POST", "/v1/policy/rules", map[string]any{"op": "set", "path": "vault/*", "rule": map[string]any{"request_only": true}}); code != 200 || r.Status != "applied" {
		t.Fatalf("adding request_only should be live: %d %s", code, body)
	}
	return e
}

// Taking request_only off never applies live, whatever policy:admin and
// self_widen say: it waits for a person, who can approve it.
func TestRequestOnlyRemovalNeedsPerson(t *testing.T) {
	e := requestOnlyChangeEnv(t)
	for _, body := range []map[string]any{
		{"op": "remove", "path": "vault/*"},
		{"op": "set", "path": "vault/*", "rule": map[string]any{"require_sealed": true}},
	} {
		code, r, raw := e.call("ops", "POST", "/v1/policy/rules", body)
		if code != 202 || r.Status != "asked" || !strings.Contains(r.Message, "request_only") {
			t.Fatalf("%v: %d %s", body["op"], code, raw)
		}
		if _, ok := e.srv.policy.RequestOnly("vault/x"); !ok {
			t.Fatalf("%v took request_only off live", body["op"])
		}
	}
	if code, _, _ := e.call("worker", "POST", "/v1/policy/rules", map[string]any{"op": "remove", "path": "vault/*"}); code != 403 {
		t.Fatalf("no right: %d", code)
	}
	// Undoing the change that added it waits too.
	added := e.srv.changes.store.Latest(change.Policy, "vault/*")
	if code, r, raw := e.call("ops", "POST", "/v1/changes/"+added+"/undo", map[string]any{}); code != 202 || r.Status != "asked" {
		t.Fatalf("undo: %d %s", code, raw)
	}
	// A person approves the removal.
	pending := e.srv.PendingChanges()
	if _, _, err := e.srv.ApproveChange(pending[0].ID, "dashboard@192.0.2.9", "192.0.2.9"); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.srv.policy.RequestOnly("vault/x"); ok {
		t.Fatal("approved removal not applied")
	}
}

// A hand-edited file that drops request_only is not loaded live by phoenix
// reload policy; a person approves it.
func TestRequestOnlyReloadDropNeedsPerson(t *testing.T) {
	e := requestOnlyChangeEnv(t)
	if err := os.WriteFile(filepath.Join(e.dir, "policy.json"), []byte(`{"attestation": {}}`), 0600); err != nil {
		t.Fatal(err)
	}
	code, r, raw := e.call("ops", "POST", "/v1/reload", map[string]any{"file": "policy"})
	if code != 202 || r.Status != "asked" {
		t.Fatalf("reload: %d %s", code, raw)
	}
	if _, ok := e.srv.policy.RequestOnly("vault/x"); !ok {
		t.Fatal("reload dropped request_only live")
	}
	if _, _, err := e.srv.ApproveChange(r.Request.ID, "dashboard@192.0.2.9", "192.0.2.9"); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.srv.policy.RequestOnly("vault/x"); ok {
		t.Fatal("approved reload not loaded")
	}
}

// Request-only where deny_paths says nobody may ask is a dead end: refused
// when the rule is set and when a file holding it is reloaded.
func TestRequestOnlyDenyPathsConflict(t *testing.T) {
	e := newChangeEnv(t, config.PermissionChangesConfig{})
	e.srv.SetAccessRequests(config.AccessRequestsSettings{Enabled: true, DenyPaths: []string{"vault/**"}})
	code, _, raw := e.call("ops", "POST", "/v1/policy/rules", map[string]any{"op": "set", "path": "vault/root", "rule": map[string]any{"request_only": true}})
	if code != 400 || !strings.Contains(raw, "deny_paths") {
		t.Fatalf("set: %d %s", code, raw)
	}
	if err := os.WriteFile(filepath.Join(e.dir, "policy.json"), []byte(`{"attestation": {"vault/*": {"request_only": true}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if code, _, raw := e.call("ops", "POST", "/v1/reload", map[string]any{"file": "policy"}); code != 400 || !strings.Contains(raw, "deny_paths") {
		t.Fatalf("reload: %d %s", code, raw)
	}
	if _, ok := e.srv.policy.RequestOnly("vault/x"); ok {
		t.Fatal("dead end loaded")
	}
}

// Adding a request_only-only rule under an address-limited parent keeps the
// parent's limit: a request from a blocked address is refused, and a grant
// read from it too.
func TestRequestOnlyOverlayKeepsParentAddress(t *testing.T) {
	e := requestOnlyEnv(t, requestOnlyKey)
	e.approve(t, e.request(t, courierTok, "infra/b2/app-key"), "")
	pe, err := policy.Load([]byte(`{"attestation":{"infra/**":{"source_ip":["10.9.9.9"]},"infra/b2/app-key":{"request_only":true}}}`))
	if err != nil {
		t.Fatal(err)
	}
	e.srv.SetPolicy(pe)
	expect(t, e.sealedGet("infra/b2/app-key", courierTok), http.StatusForbidden, CodeAttestationRequired)
	expect(t, e.do("POST", "/v1/access-requests", courierTok, `{"paths":["infra/b2/app-key"],"reason":"r"}`), http.StatusForbidden, CodeAddressNotAllowed)
}

// An Always given before the path became request-only no longer reads it,
// and resolve-approved says why; approvers are not told "already allowed".
func TestRequestOnlyStopsOldAlways(t *testing.T) {
	e := newGrantEnv(t)
	anyAgent := func(acl.Agent) error { return nil }
	if err := errors.Join(e.srv.acl.StageAlways("courier", acl.AlwaysOrigin{RequestID: "req_x", By: "someone"}, []string{"infra/b2/app-key"}, "", anyAgent),
		e.srv.acl.FinishAlways("courier", "req_x", true, "", anyAgent)); err != nil {
		t.Fatal(err)
	}
	pe, err := policy.Load([]byte(requestOnlyKey))
	if err != nil {
		t.Fatal(err)
	}
	e.srv.SetPolicy(pe)
	rm := expect(t, e.do("POST", "/v1/resolve-approved", courierTok, `{"refs":["phoenix://infra/b2/app-key"]}`, "X-Phoenix-Seal-Key: "+e.sealPub), http.StatusOK, "")
	if c := rm["error_codes"].(map[string]any)["phoenix://infra/b2/app-key"].(map[string]any)["code"]; c != CodeRequestOnly {
		t.Fatalf("resolve-approved code = %v", c)
	}
	id := e.request(t, courierTok, "infra/b2/app-key")
	v := expect(t, e.do("GET", "/v1/access-requests/"+id, approverTok, ""), http.StatusOK, "")
	if a, _ := v["already_allowed_paths"].([]any); len(a) != 0 {
		t.Fatalf("already_allowed_paths = %v", a)
	}
}
