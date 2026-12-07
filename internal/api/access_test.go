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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/phoenixsec/phoenix/internal/acl"
	"github.com/phoenixsec/phoenix/internal/audit"
	"github.com/phoenixsec/phoenix/internal/config"
	"github.com/phoenixsec/phoenix/internal/crypto"
	"github.com/phoenixsec/phoenix/internal/grant"
	"github.com/phoenixsec/phoenix/internal/policy"
	"github.com/phoenixsec/phoenix/internal/session"
)

// --- fixture -----------------------------------------------------------------

// testClock is an adjustable clock shared by the grant store and the server.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// grantEnv is the API approver fixture: a server with access requests on,
// an agent "courier" (dev/** only, registered seal key), an approver agent
// "approver" listed in access_requests.approvers, and "admin" (ACL admin on
// everything but NOT an approver). Secrets infra/b2/app-key and
// infra/other exist.
type grantEnv struct {
	srv      *Server
	dir      string
	store    *grant.Store
	clock    *testClock
	sealKP   *crypto.SealKeyPair
	sealPub  string
	settings config.AccessRequestsSettings
}

const (
	courierTok  = "courier-token"
	approverTok = "approver-token"
	adminTok    = "admin-token"
)

func newGrantEnv(t *testing.T, opts ...func(*grant.Options)) *grantEnv {
	t.Helper()
	srv, _ := setupTestServer(t)
	e := &grantEnv{srv: srv, dir: t.TempDir(), clock: &testClock{t: time.Now().UTC()}}
	if err := srv.acl.AddAgent("courier", courierTok, []acl.Permission{{Path: "dev/**", Actions: []acl.Action{acl.ActionList, acl.ActionReadValue}}}); err != nil {
		t.Fatal(err)
	}
	if err := srv.acl.AddAgent("approver", approverTok, nil); err != nil {
		t.Fatal(err)
	}
	kp, _ := crypto.GenerateSealKeyPair()
	e.sealKP, e.sealPub = kp, crypto.EncodeSealKey(&kp.PublicKey)
	if err := srv.acl.SetAgentSealKey("courier", e.sealPub); err != nil {
		t.Fatal(err)
	}
	seedSecret(t, srv, adminTok, "infra/b2/app-key", "b2-secret-value")
	seedSecret(t, srv, adminTok, "infra/other", "other-secret-value")
	seedSecret(t, srv, adminTok, "dev/db", "dev-db-value")

	o := grant.Options{
		Path:         filepath.Join(e.dir, "grants.json"),
		Audit:        NewGrantAuditSink(srv.audit),
		Now:          e.clock.Now,
		AgentExists:  func(n string) bool { _, err := srv.acl.GetAgent(n); return err == nil },
		TokenCurrent: NewTokenCheck(srv.acl),
		Logf:         t.Logf,
	}
	for _, f := range opts {
		f(&o)
	}
	st, err := grant.Open(o)
	if err != nil {
		t.Fatal(err)
	}
	e.store = st
	srv.SetGrantStore(st)
	srv.now = e.clock.Now
	e.settings = (&config.Config{AccessRequests: config.NewInstallAccessRequests()}).AccessRequestsSettings()
	e.settings.Approvers = []string{"approver"}
	srv.SetAccessRequests(e.settings)
	return e
}

// set changes the live access_requests settings.
func (e *grantEnv) set(f func(*config.AccessRequestsSettings)) {
	s := e.settings
	s.Approvers = append([]string(nil), s.Approvers...)
	f(&s)
	e.settings = s
	e.srv.SetAccessRequests(s)
}

// do sends one request. hdr is "Name: value" pairs; "RemoteAddr: ip" sets the source.
func (e *grantEnv) do(method, path, tok, body string, hdr ...string) *httptest.ResponseRecorder {
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, path, strings.NewReader(body))
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	for _, h := range hdr {
		k, v, _ := strings.Cut(h, ": ")
		if k == "RemoteAddr" {
			req.RemoteAddr = v + ":1234"
			continue
		}
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	e.srv.ServeHTTP(w, req)
	return w
}

// failBody is what a failure message may show of a response: its error and
// code. A response that should have been a refusal can hold a token or value.
func failBody(body string) string {
	var m struct{ Error, Code string }
	if json.Unmarshal([]byte(body), &m) != nil || m.Error+m.Code == "" {
		return fmt.Sprintf("(%d bytes, no error)", len(body))
	}
	return fmt.Sprintf("%q %s", m.Error, m.Code)
}

func jsonBody(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatalf("decode (%d bytes): %v", w.Body.Len(), err)
	}
	return m
}

// expect checks status and, when code != "", the denial code.
func expect(t *testing.T, w *httptest.ResponseRecorder, status int, code string) map[string]any {
	t.Helper()
	if w.Code != status {
		t.Fatalf("status = %d, want %d; body %s", w.Code, status, failBody(w.Body.String()))
	}
	m := jsonBody(t, w)
	if code != "" && m["code"] != code {
		t.Fatalf("code = %v, want %s; body %s", m["code"], code, failBody(w.Body.String()))
	}
	return m
}

// request files a request for courier and returns its id.
func (e *grantEnv) request(t *testing.T, tok string, paths ...string) string {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"paths": paths, "action": "read_value", "reason": "backup job fails auth", "ttl": "30m"})
	m := expect(t, e.do("POST", "/v1/access-requests", tok, string(b)), http.StatusCreated, "")
	return m["id"].(string)
}

// approve approves id as "approver" and returns the grant id.
func (e *grantEnv) approve(t *testing.T, id, body string) string {
	t.Helper()
	op := "/approve"
	if strings.Contains(body, "uses") {
		op = "/approve-limited"
	}
	m := expect(t, e.do("POST", "/v1/access-requests/"+id+op, approverTok, body), http.StatusOK, "")
	return m["grant_id"].(string)
}

func (e *grantEnv) sealedGet(path, tok string) *httptest.ResponseRecorder {
	return e.do("GET", "/v1/secrets/"+path, tok, "", "X-Phoenix-Seal-Key: "+e.sealPub)
}

func (e *grantEnv) openSealed(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var resp struct {
		SealedValue *crypto.SealedEnvelope `json:"sealed_value"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || resp.SealedValue == nil {
		t.Fatalf("no sealed_value in %s", failBody(w.Body.String()))
	}
	p, err := crypto.OpenSealedEnvelope(resp.SealedValue, &e.sealKP.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	return p.Value
}

// --- happy path, enforcement, revoke and expiry ------------------------------

func TestRequestUseFullFlow(t *testing.T) {
	e := newGrantEnv(t)

	// Denied today, and told it may request use.
	d := expect(t, e.sealedGet("infra/b2/app-key", courierTok), http.StatusForbidden, CodeACLDenied)
	if d["next_step"] != NextRequestUse {
		t.Fatalf("next_step = %v, want request_use", d["next_step"])
	}

	id := e.request(t, courierTok, "infra/b2/app-key", "infra/other")
	st := expect(t, e.do("GET", "/v1/access-requests/"+id, courierTok, ""), http.StatusOK, "")
	if st["status"] != "pending" || st["next_step"] != NextWait {
		t.Fatalf("pending view = %v", st)
	}
	if _, leaked := st["source_ip"]; leaked {
		t.Fatal("agent view must not include approver-only fields")
	}
	// Identical pending request: 200, same id.
	dup := e.do("POST", "/v1/access-requests", courierTok, `{"paths":["infra/other","infra/b2/app-key"],"reason":"again"}`)
	if m := expect(t, dup, http.StatusOK, ""); m["id"] != id {
		t.Fatalf("duplicate got id %v, want %s", m["id"], id)
	}
	if cc := dup.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("Cache-Control = %q", cc)
	}

	// Approver narrows to one path and 15m.
	gid := e.approve(t, id, `{"paths":["infra/b2/app-key"],"ttl":"15m"}`)
	st = expect(t, e.do("GET", "/v1/access-requests/"+id, courierTok, ""), http.StatusOK, "")
	if st["status"] != "approved" || st["next_step"] != NextUseExec || st["grant_id"] != gid || st["sealed_only"] != true {
		t.Fatalf("approved view = %v", st)
	}

	// Sealed use to the registered key works and is audited with grant_id.
	w := e.sealedGet("infra/b2/app-key", courierTok)
	expect(t, w, http.StatusOK, "")
	if got := e.openSealed(t, w); got != "b2-secret-value" {
		t.Fatalf("wrong value (%d bytes)", len(got))
	}
	entries, _ := queryAPIAuditEntries(t, e.srv, adminTok)
	if a := findAPIAuditEntry(entries, "read_value", "infra/b2/app-key", "allowed", ""); a == nil || a.Metadata["grant_id"] != gid {
		t.Fatalf("allowed audit entry missing grant_id: %+v", a)
	}

	// Plaintext is refused for a sealed-only grant.
	d = expect(t, e.do("GET", "/v1/secrets/infra/b2/app-key", courierTok, ""), http.StatusForbidden, CodeSealedRequired)
	if d["next_step"] != NextUseExec {
		t.Fatalf("next_step = %v", d["next_step"])
	}
	// Resolve through the grant (sealed) works; the narrowed-out path does not.
	rw := e.do("POST", "/v1/resolve", courierTok, `{"refs":["phoenix://infra/b2/app-key","phoenix://infra/other"]}`, "X-Phoenix-Seal-Key: "+e.sealPub)
	rm := expect(t, rw, http.StatusOK, "")
	if _, ok := rm["sealed_values"].(map[string]any)["phoenix://infra/b2/app-key"]; !ok {
		t.Fatal("resolve did not return the granted value")
	}
	if c := rm["error_codes"].(map[string]any)["phoenix://infra/other"].(map[string]any)["code"]; c != CodeACLDenied {
		t.Fatalf("other path code = %v", c)
	}
	expect(t, e.sealedGet("infra/other", courierTok), http.StatusForbidden, CodeACLDenied)
	// Grants never cover write, delete or list.
	expect(t, e.do("PUT", "/v1/secrets/infra/b2/app-key", courierTok, `{"value":"x"}`), http.StatusForbidden, CodeACLDenied)
	expect(t, e.do("DELETE", "/v1/secrets/infra/b2/app-key", courierTok, ""), http.StatusForbidden, CodeACLDenied)
	if l := expect(t, e.do("GET", "/v1/secrets/infra/", courierTok, ""), http.StatusOK, ""); len(l["paths"].([]any)) != 0 {
		t.Fatalf("list exposed paths through a grant: %v", l)
	}
	// Bound to the source IP the request came from (httptest uses 192.0.2.1).
	other := e.do("GET", "/v1/secrets/infra/b2/app-key", courierTok, "", "X-Phoenix-Seal-Key: "+e.sealPub, "RemoteAddr: 192.0.2.99")
	expect(t, other, http.StatusForbidden, CodeACLDenied)

	// Revoke is immediate: the very next use fails with GRANT_REVOKED.
	rv := expect(t, e.do("POST", "/v1/grants/"+gid+"/revoke", approverTok, ""), http.StatusOK, "")
	if rv["state"] != "revoked" {
		t.Fatalf("revoke response = %v", rv)
	}
	d = expect(t, e.sealedGet("infra/b2/app-key", courierTok), http.StatusForbidden, CodeGrantRevoked)
	if d["next_step"] != NextAskUser {
		t.Fatalf("revoked next_step = %v", d["next_step"])
	}
	if st = expect(t, e.do("GET", "/v1/access-requests/"+id, courierTok, ""), http.StatusOK, ""); st["next_step"] != NextAskUser {
		t.Fatalf("revoked request next_step = %v", st["next_step"])
	}
	// Revoke is idempotent.
	expect(t, e.do("POST", "/v1/grants/"+gid+"/revoke", approverTok, ""), http.StatusOK, "")
}

func TestGrantExpiryIsImmediate(t *testing.T) {
	e := newGrantEnv(t)
	id := e.request(t, courierTok, "infra/b2/app-key")
	gid := e.approve(t, id, `{"ttl":"5m"}`)
	expect(t, e.sealedGet("infra/b2/app-key", courierTok), http.StatusOK, "")

	e.clock.Advance(5*time.Minute - time.Second)
	expect(t, e.sealedGet("infra/b2/app-key", courierTok), http.StatusOK, "")
	e.clock.Advance(time.Second) // exactly at expires_at: already expired
	d := expect(t, e.sealedGet("infra/b2/app-key", courierTok), http.StatusForbidden, CodeGrantExpired)
	if d["next_step"] != NextRequestUse {
		t.Fatalf("expired next_step = %v", d["next_step"])
	}
	st := expect(t, e.do("GET", "/v1/access-requests/"+id, courierTok, ""), http.StatusOK, "")
	if st["next_step"] != NextRequestUse || st["grant_state"] != "expired" {
		t.Fatalf("expired request view = %v", st)
	}
	// Agent may still list its own inactive grants.
	l := expect(t, e.do("GET", "/v1/grants?include=inactive", courierTok, ""), http.StatusOK, "")
	if gs := l["grants"].([]any); len(gs) != 1 || gs[0].(map[string]any)["id"] != gid {
		t.Fatalf("grants = %v", l)
	}
}

// A grant made before an address rule (or before requests were checked
// against it) is not widened by it: every read is still refused by the rule,
// and the grant simply runs out.
func TestAttestationStillAppliesToGrants(t *testing.T) {
	e := newGrantEnv(t)
	e.approve(t, e.request(t, courierTok, "infra/other"), "")
	e.srv.SetPolicy(blockOtherAddresses(t))
	d := expect(t, e.sealedGet("infra/other", courierTok), http.StatusForbidden, CodeAttestationRequired)
	if d["next_step"] != NextAskUser {
		t.Fatalf("next_step = %v", d["next_step"])
	}
}

// blockOtherAddresses is a policy that lets only 10.9.9.9 read infra/*; test
// requests come from 192.0.2.1.
func blockOtherAddresses(t *testing.T) *policy.Engine {
	t.Helper()
	pe, err := policy.Load([]byte(`{"attestation":{"infra/*":{"source_ip":["10.9.9.9"]}}}`))
	if err != nil {
		t.Fatal(err)
	}
	return pe
}

// The machine rule wins: a request from an address the path's rule blocks is
// refused before anyone is asked, and never suggested by a denial.
func TestRequestFromBlockedAddressRefused(t *testing.T) {
	e := newGrantEnv(t)
	e.srv.SetPolicy(blockOtherAddresses(t))
	body := `{"paths":["infra/other"],"reason":"r"}`
	d := expect(t, e.do("POST", "/v1/access-requests", courierTok, body), http.StatusForbidden, CodeAddressNotAllowed)
	if detail, _ := d["detail"].(string); !strings.Contains(detail, "192.0.2.1") || strings.Contains(detail, "10.9.9.9") {
		t.Fatalf("detail must name the caller's address and not the allowed ones: %q", detail)
	}
	if d["next_step"] != NextAskUser || d["rule"] != "source_address" || d["your_address"] != "192.0.2.1" {
		t.Fatalf("denial = %v", d)
	}
	// courier may not change rules, so it is not told which rule it was.
	if d["rule_pattern"] != nil || d["rule_change"] != nil {
		t.Fatalf("rule shown to a caller without policy rights: %v", d)
	}
	l := expect(t, e.do("GET", "/v1/access-requests", approverTok, ""), http.StatusOK, "")
	if rs := l["requests"].([]any); len(rs) != 0 {
		t.Fatalf("a refused request was filed: %v", rs)
	}
	// From an allowed address it is filed as before.
	expect(t, e.do("POST", "/v1/access-requests", courierTok, body, "RemoteAddr: 10.9.9.9"), http.StatusCreated, "")
	// A denial on a blocked path does not suggest a request.
	d = expect(t, e.sealedGet("infra/other", courierTok), http.StatusForbidden, CodeACLDenied)
	if d["next_step"] != NextAskUser {
		t.Fatalf("ACL denial from a blocked address: next_step = %v", d["next_step"])
	}
}

// A request from an address nobody knows is not let past an address rule.
func TestRequestFromUnknownAddressRefused(t *testing.T) {
	e := newGrantEnv(t)
	e.srv.SetPolicy(blockOtherAddresses(t))
	req := httptest.NewRequest("POST", "/v1/access-requests", strings.NewReader(`{"paths":["infra/other"],"reason":"r"}`))
	req.Header.Set("Authorization", "Bearer "+courierTok)
	req.RemoteAddr = ""
	w := httptest.NewRecorder()
	e.srv.ServeHTTP(w, req)
	expect(t, w, http.StatusForbidden, CodeAddressNotAllowed)
	l := expect(t, e.do("GET", "/v1/access-requests", approverTok, ""), http.StatusOK, "")
	if rs := l["requests"].([]any); len(rs) != 0 {
		t.Fatalf("a request was filed: %v", rs)
	}
}

// A request filed before the rule blocked its address cannot be approved. The
// check is on the address that asked, not the approver's, and the answer
// says so. An approval already given is not reported as failed.
func TestApproveRefusedWhenAddressNowBlocked(t *testing.T) {
	e := newGrantEnv(t)
	id := e.request(t, courierTok, "infra/other")
	done := e.request(t, courierTok, "infra/b2/app-key")
	gid := e.approve(t, done, "")
	e.srv.SetPolicy(blockOtherAddresses(t))
	// From the allowed address the approver itself would pass; the agent's would not.
	d := expect(t, e.do("POST", "/v1/access-requests/"+id+"/approve", approverTok, "", "RemoteAddr: 10.9.9.9"), http.StatusForbidden, CodeAddressNotAllowed)
	if detail, _ := d["detail"].(string); !strings.Contains(detail, "courier asked from 192.0.2.1") || strings.Contains(detail, "your address") {
		t.Fatalf("detail = %q", detail)
	}
	// infra/b2/app-key is under infra/**, not infra/*; block it too, then replay.
	pe, err := policy.Load([]byte(`{"attestation":{"infra/**":{"source_ip":["10.9.9.9"]}}}`))
	if err != nil {
		t.Fatal(err)
	}
	e.srv.SetPolicy(pe)
	m := expect(t, e.do("POST", "/v1/access-requests/"+done+"/approve", approverTok, ""), http.StatusOK, "")
	if m["grant_id"] != gid {
		t.Fatalf("replayed approval = %v, want grant %s", m, gid)
	}
}

// Sealed-only rules are about delivery, not place: requests for such a path
// are still filed, and the approved value is read sealed.
func TestRequestForSealedOnlyPathAllowed(t *testing.T) {
	e := newGrantEnv(t)
	pe, err := policy.Load([]byte(`{"attestation":{"infra/**":{"require_sealed":true}}}`))
	if err != nil {
		t.Fatal(err)
	}
	e.srv.SetPolicy(pe)
	e.approve(t, e.request(t, courierTok, "infra/b2/app-key"), "")
	expect(t, e.sealedGet("infra/b2/app-key", courierTok), http.StatusOK, "")
}

// --- create errors and limits ------------------------------------------------

func TestAccessRequestCreateErrors(t *testing.T) {
	e := newGrantEnv(t)
	e.set(func(s *config.AccessRequestsSettings) { s.DenyPaths = []string{"phoenix/**"} })
	if err := e.srv.acl.AddAgent("nokey", "nokey-token", nil); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, tok, body string
		status          int
		code            string
	}{
		{"write not grantable", courierTok, `{"paths":["infra/x"],"action":"write","reason":"r"}`, 400, CodeActionNotGrantable},
		{"glob path", courierTok, `{"paths":["infra/*"],"reason":"r"}`, 400, CodeInvalidRequest},
		{"bidi path", courierTok, `{"paths":["infra/\u202ex"],"reason":"r"}`, 400, CodeInvalidRequest},
		{"no paths", courierTok, `{"paths":[],"reason":"r"}`, 400, CodeInvalidRequest},
		{"no reason", courierTok, `{"paths":["infra/x"]}`, 400, CodeInvalidRequest},
		{"bad ttl", courierTok, `{"paths":["infra/x"],"reason":"r","ttl":"soon"}`, 400, CodeInvalidRequest},
		{"bad body", courierTok, `{`, 400, CodeInvalidRequest},
		{"deny_paths", courierTok, `{"paths":["infra/x","phoenix/admin-token"],"reason":"r"}`, 403, CodeNotRequestable},
		{"already allowed", courierTok, `{"paths":["dev/db","dev/other"],"reason":"r"}`, 409, CodeAlreadyAllowed},
		{"no seal key", "nokey-token", `{"paths":["infra/x"],"reason":"r"}`, 400, CodeSealKeyNotRegistered},
		{"unauthenticated", "", `{"paths":["infra/x"],"reason":"r"}`, 401, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := expect(t, e.do("POST", "/v1/access-requests", c.tok, c.body), c.status, c.code)
			if detail, _ := d["detail"].(string); c.code == CodeNotRequestable && !strings.Contains(detail, "never-ask list (access_requests.deny_paths") {
				t.Fatalf("deny_paths refusal does not say why: %q", detail)
			}
		})
	}

	// A mixed request (one path already allowed) is accepted, and so is a
	// path that does not exist: same 201 shape, no existence oracle.
	mixed := expect(t, e.do("POST", "/v1/access-requests", courierTok, `{"paths":["dev/db","infra/nope"],"reason":"r"}`), 201, "")
	missing := expect(t, e.do("POST", "/v1/access-requests", courierTok, `{"paths":["infra/b2/app-key"],"reason":"r"}`), 201, "")
	if len(mixed) != len(missing) {
		t.Fatalf("response shape differs for a missing path: %v vs %v", mixed, missing)
	}
	// Approver view flags the already-allowed path.
	full := expect(t, e.do("GET", "/v1/access-requests/"+mixed["id"].(string), approverTok, ""), 200, "")
	if aa := full["already_allowed_paths"].([]any); len(aa) != 1 || aa[0] != "dev/db" {
		t.Fatalf("already_allowed_paths = %v", full["already_allowed_paths"])
	}

	// Third pending is fine, fourth is TOO_MANY_PENDING with Retry-After.
	e.request(t, courierTok, "infra/third")
	w := e.do("POST", "/v1/access-requests", courierTok, `{"paths":["infra/fourth"],"reason":"r"}`)
	expect(t, w, http.StatusTooManyRequests, CodeTooManyPending)
	if w.Header().Get("Retry-After") == "" {
		t.Fatal("429 without Retry-After")
	}
	entries, _ := queryAPIAuditEntries(t, e.srv, adminTok)
	if findAPIAuditEntry(entries, "access_request.create", "infra/fourth", "denied", "too_many_pending") == nil {
		t.Fatal("429 was not audited")
	}
}

func TestAccessRequestCooldownAndRateLimit(t *testing.T) {
	e := newGrantEnv(t)
	id := e.request(t, courierTok, "infra/a", "infra/b")
	expect(t, e.do("POST", "/v1/access-requests/"+id+"/deny", approverTok, `{"note":"not now"}`), 200, "")
	// Any overlapping path is in cooldown; a different path is not.
	w := e.do("POST", "/v1/access-requests", courierTok, `{"paths":["infra/b"],"reason":"r"}`)
	expect(t, w, http.StatusTooManyRequests, CodeRequestCooldown)
	if w.Header().Get("Retry-After") == "" {
		t.Fatal("cooldown without Retry-After")
	}
	st := expect(t, e.do("GET", "/v1/access-requests/"+id, courierTok, ""), 200, "")
	if st["status"] != "denied" || st["next_step"] != NextAskUser || st["note"] != "not now" {
		t.Fatalf("denied view = %v", st)
	}
	// 10 creates per hour (the denied one counts): 9 more, then RATE_LIMITED.
	for i := range 9 {
		rid := e.request(t, courierTok, fmt.Sprintf("infra/r%d", i))
		expect(t, e.do("POST", "/v1/access-requests/"+rid+"/deny", approverTok, ""), 200, "")
	}
	expect(t, e.do("POST", "/v1/access-requests", courierTok, `{"paths":["infra/c"],"reason":"r"}`), http.StatusTooManyRequests, CodeRateLimited)
}

func TestAccessRequestStoreFailures(t *testing.T) {
	t.Run("degraded store", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "grants.json")
		if err := os.WriteFile(path, []byte("{not json"), 0600); err != nil {
			t.Fatal(err)
		}
		e := newGrantEnv(t, func(o *grant.Options) { o.Path = path })
		expect(t, e.do("POST", "/v1/access-requests", courierTok, `{"paths":["infra/x"],"reason":"r"}`), http.StatusServiceUnavailable, CodeRequestsDegraded)
		st := expect(t, e.do("GET", "/v1/status", adminTok, ""), 200, "")
		if ar := st["access_requests"].(map[string]any); ar["state"] != "degraded" || ar["quarantined_to"] == nil {
			t.Fatalf("status access_requests = %v", ar)
		}
	})
	t.Run("audit degraded", func(t *testing.T) {
		e := newGrantEnv(t, func(o *grant.Options) {
			// The committed line for a new request cannot be written.
			o.Audit = NewGrantAuditSink(audit.NewWriterLogger(failOn{`"access_request.created"`}))
		})
		e.request(t, courierTok, "infra/x")
		st := expect(t, e.do("GET", "/v1/status", adminTok, ""), 200, "")
		if a := st["audit"].(map[string]any); a["state"] != "degraded" {
			t.Fatalf("status audit = %v", a)
		}
	})
	t.Run("audit attempt fails", func(t *testing.T) {
		e := newGrantEnv(t, func(o *grant.Options) {
			o.Audit = NewGrantAuditSink(audit.NewWriterLogger(failOn{`"access_request.create.attempt"`}))
		})
		expect(t, e.do("POST", "/v1/access-requests", courierTok, `{"paths":["infra/x"],"reason":"r"}`), 500, string(grant.CodeAuditWriteFailed))
	})
}

// failOn is an audit writer that fails any line containing marker.
type failOn struct{ marker string }

func (f failOn) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte(f.marker)) {
		return 0, errors.New("disk full")
	}
	return len(p), nil
}

// --- approver rules ----------------------------------------------------------

func TestApproverRules(t *testing.T) {
	e := newGrantEnv(t)
	// The approver is also an agent that can file its own requests.
	if err := e.srv.acl.SetAgentSealKey("approver", e.sealPub); err != nil {
		t.Fatal(err)
	}
	id := e.request(t, courierTok, "infra/b2/app-key", "infra/other")
	own := e.request(t, approverTok, "infra/other")

	// Admin ACL alone is not enough; sessions never approve.
	expect(t, e.do("POST", "/v1/access-requests/"+id+"/approve", adminTok, ""), 403, CodeApproverRequired)
	expect(t, e.do("POST", "/v1/access-requests/"+id+"/deny", adminTok, ""), 403, CodeApproverRequired)
	expect(t, e.do("POST", "/v1/access-requests/"+id+"/approve", courierTok, ""), 403, CodeApproverRequired)
	// Unknown ids look the same to a non-approver.
	expect(t, e.do("POST", "/v1/access-requests/req_nope/approve", courierTok, ""), 403, CodeApproverRequired)
	// Self-approval is blocked even for a listed approver.
	expect(t, e.do("POST", "/v1/access-requests/"+own+"/approve", approverTok, ""), 403, CodeSelfApproval)
	expect(t, e.do("POST", "/v1/access-requests/"+own+"/deny", approverTok, ""), 403, CodeSelfApproval)

	// Agents see only their own requests; others are 404.
	expect(t, e.do("GET", "/v1/access-requests/"+own, courierTok, ""), 404, CodeNotFound)
	l := expect(t, e.do("GET", "/v1/access-requests", courierTok, ""), 200, "")
	if n := len(l["requests"].([]any)); n != 1 {
		t.Fatalf("courier sees %d requests, want 1", n)
	}
	expect(t, e.do("GET", "/v1/access-requests?agent=approver", courierTok, ""), 403, CodeApproverRequired)
	// Approvers see everything, with full detail.
	l = expect(t, e.do("GET", "/v1/access-requests?status=pending", approverTok, ""), 200, "")
	if n := len(l["requests"].([]any)); n != 2 {
		t.Fatalf("approver sees %d requests, want 2", n)
	}
	full := expect(t, e.do("GET", "/v1/access-requests/"+id, approverTok, ""), 200, "")
	if full["agent"] != "courier" || full["source_ip"] == nil || full["reason"] == nil {
		t.Fatalf("approver view = %v", full)
	}

	expect(t, e.do("POST", "/v1/access-requests/"+id+"/approve", approverTok, `{"paths":["infra/new"]}`), 400, CodeWideningNotAllowed)
	expect(t, e.do("POST", "/v1/access-requests/"+id+"/approve", approverTok, `{"paths":[]}`), 400, CodeEmptyGrant)
	expect(t, e.do("POST", "/v1/access-requests/"+id+"/approve", approverTok, `{"ttl":"2h"}`), 400, CodeWideningNotAllowed)
	expect(t, e.do("POST", "/v1/access-requests/req_nope/approve", approverTok, ""), 404, CodeNotFound)
	gid := e.approve(t, id, `{"paths":["infra/other"],"ttl":"10m"}`)
	// Same decision again returns the original grant; a different one is 409.
	if again := e.approve(t, id, `{"paths":["infra/other"],"ttl":"10m"}`); again != gid {
		t.Fatalf("repeat approve gave %s, want %s", again, gid)
	}
	expect(t, e.do("POST", "/v1/access-requests/"+id+"/approve", approverTok, ""), 409, CodeNotPending)
	expect(t, e.do("POST", "/v1/access-requests/"+id+"/deny", approverTok, ""), 409, CodeNotPending)

	// Revoke: other agents get 404; the owner may give it up; approvers may revoke any.
	if err := e.srv.acl.AddAgent("mallory", "mallory-token", nil); err != nil {
		t.Fatal(err)
	}
	expect(t, e.do("POST", "/v1/grants/"+gid+"/revoke", "mallory-token", ""), 404, CodeNotFound)
	g := expect(t, e.do("GET", "/v1/grants?agent=courier", approverTok, ""), 200, "")
	if n := len(g["grants"].([]any)); n != 1 {
		t.Fatalf("approver sees %d courier grants", n)
	}
	expect(t, e.do("GET", "/v1/grants?agent=courier", "mallory-token", ""), 403, CodeApproverRequired)
	expect(t, e.do("POST", "/v1/grants/"+gid+"/revoke", courierTok, ""), 200, "")
}

func TestApprovalRechecksCurrentConfig(t *testing.T) {
	e := newGrantEnv(t)
	id := e.request(t, courierTok, "infra/b2/app-key", "infra/other")

	e.set(func(s *config.AccessRequestsSettings) { s.DenyPaths = []string{"infra/other"} })
	expect(t, e.do("POST", "/v1/access-requests/"+id+"/approve", approverTok, ""), 403, CodeNotRequestable)

	e.set(func(s *config.AccessRequestsSettings) { s.Enabled = false })
	expect(t, e.do("POST", "/v1/access-requests/"+id+"/approve", approverTok, `{"paths":["infra/b2/app-key"]}`), 501, CodeRequestsDisabled)

	e.set(func(s *config.AccessRequestsSettings) { s.Approvers = nil; s.Enabled = true })
	expect(t, e.do("POST", "/v1/access-requests/"+id+"/approve", approverTok, `{"paths":["infra/b2/app-key"]}`), 403, CodeApproverRequired)

	// Narrowing out the deny-listed path is fine; current max TTL and
	// require_sealed apply, not the values at request time.
	e.set(func(s *config.AccessRequestsSettings) {
		s.Approvers = []string{"approver"}
		s.MaxGrantTTL = 10 * time.Minute
		s.RequireSealed = false
	})
	m := expect(t, e.do("POST", "/v1/access-requests/"+id+"/approve", approverTok, `{"paths":["infra/b2/app-key"]}`), 200, "")
	exp, _ := time.Parse(time.RFC3339, m["expires_at"].(string))
	if d := exp.Sub(e.clock.Now()); d > 10*time.Minute {
		t.Fatalf("grant lasts %s, want <= 10m (current max_grant_ttl)", d)
	}
	if m["sealed_only"] != false {
		t.Fatalf("sealed_only = %v, want false from current require_sealed", m["sealed_only"])
	}
	w := e.do("GET", "/v1/secrets/infra/b2/app-key", courierTok, "")
	if expect(t, w, 200, "")["value"] != "b2-secret-value" {
		t.Fatal("plaintext grant read returned another value")
	}

	// require_sealed turned on later: an agent without a seal key is refused
	// at approval, so a human never approves something unusable.
	// Re-create courier without a seal key before it asks.
	if err := e.srv.acl.RemoveAgent("courier"); err != nil {
		t.Fatal(err)
	}
	e.addCourier(t, courierTok)
	id2 := e.request(t, courierTok, "infra/other2")
	e.set(func(s *config.AccessRequestsSettings) { s.RequireSealed = true })
	expect(t, e.do("POST", "/v1/access-requests/"+id2+"/approve", approverTok, ""), 400, CodeSealKeyNotRegistered)
}

// --- disabled / upgrade ------------------------------------------------------

func TestMissingConfigBlockMeansDisabled(t *testing.T) {
	// An upgraded config without access_requests: feature off.
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"server":{"listen":"127.0.0.1:9090"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AccessRequests != nil || cfg.AccessRequestsSettings().Enabled {
		t.Fatal("missing access_requests block must mean disabled")
	}

	e := newGrantEnv(t)
	// A grant made while enabled ...
	gid := e.approve(t, e.request(t, courierTok, "infra/b2/app-key"), "")
	expect(t, e.sealedGet("infra/b2/app-key", courierTok), 200, "")
	// ... stops working when the feature is turned off.
	e.srv.SetAccessRequests(cfg.AccessRequestsSettings())
	d := expect(t, e.sealedGet("infra/b2/app-key", courierTok), 403, CodeACLDenied)
	if d["next_step"] != NextAskUser {
		t.Fatalf("disabled next_step = %v, want ask_user", d["next_step"])
	}
	expect(t, e.do("POST", "/v1/access-requests", courierTok, `{"paths":["infra/x"],"reason":"r"}`), 501, CodeRequestsDisabled)
	// Listing and revoking still work.
	expect(t, e.do("GET", "/v1/grants", courierTok, ""), 200, "")
	expect(t, e.do("POST", "/v1/grants/"+gid+"/revoke", courierTok, ""), 200, "")

	// No grant store at all: the API is 501 and nothing else changes.
	srv, admin := setupTestServer(t)
	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/v1/access-requests", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer "+admin)
	srv.ServeHTTP(w, req)
	expect(t, w, 501, CodeRequestsDisabled)
}

func TestRequestUseOnlyAdvertisedWhenRequestable(t *testing.T) {
	e := newGrantEnv(t)
	e.set(func(s *config.AccessRequestsSettings) { s.DenyPaths = []string{"infra/other"} })
	step := func(w *httptest.ResponseRecorder) any { return jsonBody(t, w)["next_step"] }
	if s := step(e.sealedGet("infra/b2/app-key", courierTok)); s != NextRequestUse {
		t.Fatalf("requestable path next_step = %v", s)
	}
	if s := step(e.sealedGet("infra/other", courierTok)); s != NextAskUser {
		t.Fatalf("deny_paths next_step = %v", s)
	}
	if s := step(e.do("PUT", "/v1/secrets/infra/b2/app-key", courierTok, `{"value":"x"}`)); s != NextAskUser {
		t.Fatalf("write next_step = %v", s)
	}
	rm := expect(t, e.do("POST", "/v1/resolve", courierTok, `{"refs":["phoenix://infra/b2/app-key","phoenix://infra/other"]}`), 200, "")
	codes := rm["error_codes"].(map[string]any)
	if codes["phoenix://infra/b2/app-key"].(map[string]any)["next_step"] != NextRequestUse ||
		codes["phoenix://infra/other"].(map[string]any)["next_step"] != NextAskUser {
		t.Fatalf("resolve error_codes = %v", codes)
	}
	e.set(func(s *config.AccessRequestsSettings) { s.Enabled = false })
	if s := step(e.sealedGet("infra/b2/app-key", courierTok)); s != NextAskUser {
		t.Fatalf("disabled next_step = %v", s)
	}
}

// --- sessions and unseal -----------------------------------------------------

// addSessions turns on sessions with a non-elevated role covering infra/** and dev/**.
func (e *grantEnv) addSessions(t *testing.T) {
	t.Helper()
	ss, err := session.NewStore(time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ss.Stop)
	e.srv.SetSessionStore(ss)
	e.srv.SetSessionRoles(map[string]config.RoleConfig{
		"wide": {Namespaces: []string{"infra/**", "dev/**"}, Actions: []string{"list", "read_value"}, BootstrapTrust: []string{"bearer"}},
	})
}

func (e *grantEnv) mintSession(t *testing.T, sealPub string) string {
	t.Helper()
	body := `{"role":"wide"}`
	if sealPub != "" {
		body = `{"role":"wide","seal_public_key":"` + sealPub + `"}`
	}
	m := expect(t, e.do("POST", "/v1/session/mint", courierTok, body), 200, "")
	return m["session_token"].(string)
}

func TestSessionCannotUseOrRequestGrant(t *testing.T) {
	e := newGrantEnv(t)
	e.addSessions(t)
	e.approve(t, e.request(t, courierTok, "infra/b2/app-key"), "")
	expect(t, e.sealedGet("infra/b2/app-key", courierTok), 200, "") // grant is active

	// An ordinary session of the same agent, in scope, with an attacker-chosen
	// seal key, must not reach the grant.
	evil, _ := crypto.GenerateSealKeyPair()
	evilPub := crypto.EncodeSealKey(&evil.PublicKey)
	sess := e.mintSession(t, evilPub)
	d := expect(t, e.do("GET", "/v1/secrets/infra/b2/app-key", sess, "", "X-Phoenix-Seal-Key: "+evilPub), 403, CodeACLDenied)
	if d["next_step"] != NextRequestUse {
		t.Fatalf("session denial on requestable path next_step = %v", d["next_step"])
	}
	rm := expect(t, e.do("POST", "/v1/resolve", sess, `{"refs":["phoenix://infra/b2/app-key"]}`, "X-Phoenix-Seal-Key: "+evilPub), 200, "")
	if _, ok := rm["sealed_values"].(map[string]any)["phoenix://infra/b2/app-key"]; ok {
		t.Fatal("session resolved a grant-only secret")
	}

	// Sessions cannot file requests or list grants; whoami says why.
	expect(t, e.do("POST", "/v1/access-requests", sess, `{"paths":["infra/x"],"reason":"r"}`), 403, CodeSessionCannotRequest)
	expect(t, e.do("GET", "/v1/grants", sess, ""), 403, CodeSessionCannotRequest)
	who := expect(t, e.do("GET", "/v1/whoami", sess, ""), 200, "")
	if who["auth_method"] != "session" || len(who["grants"].([]any)) != 0 || who["session"] == nil {
		t.Fatalf("session whoami = %v", who)
	}
}

func TestPolicyCheckUnsealTruthTable(t *testing.T) {
	e := newGrantEnv(t)
	e.addSessions(t)
	pe, err := policy.Load([]byte(`{"attestation":{"infra/*":{"allow_unseal":true},"dev/**":{"allow_unseal":true},"dev/locked":{"allow_unseal":false},"dev/vault":{"allow_unseal":true,"request_only":true}}}`))
	if err != nil {
		t.Fatal(err)
	}
	e.srv.SetPolicy(pe)
	gid := e.approve(t, e.request(t, courierTok, "infra/other"), "")
	w := e.sealedGet("infra/other", courierTok)
	expect(t, w, 200, "") // an envelope the agent could have cached

	check := func(tok, path string) any {
		t.Helper()
		m := expect(t, e.do("GET", "/v1/policy/check?check=allow_unseal&path="+path, tok, ""), 200, "")
		return m["allowed"]
	}
	sess := e.mintSession(t, "")
	cases := []struct {
		name, tok, path string
		want            bool
	}{
		{"ACL + allow_unseal", courierTok, "dev/db", true},
		{"ACL + allow_unseal false", courierTok, "dev/locked", false},
		{"ACL + allow_unseal, request-only", courierTok, "dev/vault", false},
		{"ACL + no rule", "admin-token", "elsewhere/x", false},
		{"active grant never unseals", courierTok, "infra/other", false},
		{"no access", courierTok, "prod/x", false},
		{"session in scope + ACL", sess, "dev/db", true},
		{"session in scope, ACL only via grant", sess, "infra/other", false},
		{"openclaw probe shape", courierTok, "openclaw/startup-preflight-auth-probe", false},
		{"hermes session probe shape", sess, "hermes/startup-preflight-auth-probe", false},
	}
	for _, c := range cases {
		if got := check(c.tok, c.path); got != c.want {
			t.Errorf("%s: allowed = %v, want %v", c.name, got, c.want)
		}
	}
	// Still false after revoke and after expiry: a cached envelope stays closed.
	expect(t, e.do("POST", "/v1/grants/"+gid+"/revoke", approverTok, ""), 200, "")
	if check(courierTok, "infra/other") != false {
		t.Fatal("unseal allowed after revoke")
	}
	gid2 := e.approve(t, e.request(t, courierTok, "infra/b2/app-key"), `{"ttl":"1m"}`)
	e.clock.Advance(2 * time.Minute)
	if check(courierTok, "infra/b2/app-key") != false {
		t.Fatalf("unseal allowed after expiry of %s", gid2)
	}
	expect(t, e.do("GET", "/v1/policy/check?check=allow_unseal&path=dev/db", "", ""), 401, "")
}

// --- agent delete and credential binding -------------------------------------

func TestAgentDeleteRevokesBeforeDelete(t *testing.T) {
	e := newGrantEnv(t)
	gid := e.approve(t, e.request(t, courierTok, "infra/b2/app-key"), "")
	pending := e.request(t, courierTok, "infra/other")

	expect(t, e.do("DELETE", "/v1/agents/courier", adminTok, ""), 200, "")
	g, _ := e.store.GetGrant(gid)
	if g.State(e.clock.Now()) != grant.GrantRevoked {
		t.Fatalf("grant state after delete = %s", g.State(e.clock.Now()))
	}
	if r, _ := e.store.GetRequest(pending); r.Status != grant.StatusExpired {
		t.Fatalf("pending request after delete = %s", r.Status)
	}
	expect(t, e.do("DELETE", "/v1/agents/courier", adminTok, ""), 404, "")

	// Recreated with a new token: the old token is gone, and the old grant
	// does not carry over.
	b, _ := json.Marshal(map[string]any{"name": "courier", "token": "courier-token-2", "permissions": []acl.Permission{}})
	expect(t, e.do("POST", "/v1/agents", adminTok, string(b)), 200, "")
	e.srv.acl.SetAgentSealKey("courier", e.sealPub)
	expect(t, e.sealedGet("infra/b2/app-key", courierTok), 401, "")
	expect(t, e.sealedGet("infra/b2/app-key", "courier-token-2"), 403, CodeGrantRevoked)
}

func (e *grantEnv) addCourier(t *testing.T, tok string) {
	t.Helper()
	if err := e.srv.acl.AddAgent("courier", tok, nil); err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentApproveDeleteCreate(t *testing.T) {
	for round := range 20 {
		e := newGrantEnv(t)
		e.set(func(s *config.AccessRequestsSettings) { s.RequireSealed = false })
		ids := []string{e.request(t, courierTok, "infra/a"), e.request(t, courierTok, "infra/b"), e.request(t, courierTok, "infra/c")}
		var wg sync.WaitGroup
		for _, id := range ids {
			wg.Add(1)
			go func() {
				defer wg.Done()
				e.do("POST", "/v1/access-requests/"+id+"/approve", approverTok, "")
			}()
		}
		for i := range 2 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				e.do("POST", "/v1/access-requests", courierTok, fmt.Sprintf(`{"paths":["infra/n%d"],"reason":"r"}`, i))
				e.do("GET", "/v1/secrets/infra/a", courierTok, "")
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			e.do("DELETE", "/v1/agents/courier", adminTok, "")
		}()
		wg.Wait()
		if _, err := e.srv.acl.GetAgent("courier"); err == nil {
			t.Fatalf("round %d: courier still in ACL", round)
		}
		if active := e.store.ListGrants("courier", false); len(active) != 0 {
			t.Fatalf("round %d: %d active grants survive agent delete", round, len(active))
		}
		if pend := e.store.ListRequests("courier", grant.StatusPending); len(pend) != 0 {
			t.Fatalf("round %d: %d pending requests survive agent delete", round, len(pend))
		}
	}
}

// --- whoami, docs ------------------------------------------------------------

func TestWhoami(t *testing.T) {
	e := newGrantEnv(t)
	gid := e.approve(t, e.request(t, courierTok, "infra/other"), "")
	pid := e.request(t, courierTok, "infra/b2/app-key")
	w := expect(t, e.do("GET", "/v1/whoami", courierTok, ""), 200, "")
	if w["agent"] != "courier" || w["auth_method"] != "bearer" {
		t.Fatalf("whoami = %v", w)
	}
	if rules := w["acl"].([]any); len(rules) != 1 || rules[0].(map[string]any)["path"] != "dev/**" {
		t.Fatalf("acl = %v", w["acl"])
	}
	if gs := w["grants"].([]any); len(gs) != 1 || gs[0].(map[string]any)["id"] != gid {
		t.Fatalf("grants = %v", w["grants"])
	}
	if ps := w["pending_requests"].([]any); len(ps) != 1 || ps[0].(map[string]any)["id"] != pid {
		t.Fatalf("pending = %v", w["pending_requests"])
	}
	ar := w["access_requests"].(map[string]any)
	if ar["enabled"] != true || ar["sealed_required"] != true || ar["seal_key_registered"] != true {
		t.Fatalf("access_requests = %v", ar)
	}
}

func TestEveryDenialCodeIsDocumented(t *testing.T) {
	doc, err := os.ReadFile("../../docs/denial-codes.md")
	if err != nil {
		t.Fatal(err)
	}
	for code := range denialNextStep {
		if !bytes.Contains(doc, []byte("`"+code+"`")) {
			t.Errorf("code %s is missing from docs/denial-codes.md", code)
		}
	}
}

// R1 M1: every request_use the server emits follows the CURRENT rule
// (feature on, action grantable, path not in deny_paths).
func TestRequestUseFollowsCurrentSettingsEverywhere(t *testing.T) {
	e := newGrantEnv(t)
	ss, err := session.NewStore(time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ss.Stop)
	e.srv.SetSessionStore(ss)
	// A narrow role: infra/** is out of scope for this session.
	e.srv.SetSessionRoles(map[string]config.RoleConfig{
		"narrow": {Namespaces: []string{"dev/**"}, Actions: []string{"read_value"}, BootstrapTrust: []string{"bearer"}},
	})
	sess := expect(t, e.do("POST", "/v1/session/mint", courierTok, `{"role":"narrow"}`), 200, "")["session_token"].(string)

	// An approved grant that has expired: its request view says request_use
	// only while the path is still requestable.
	expired := e.request(t, courierTok, "infra/b2/app-key")
	e.approve(t, expired, `{"ttl":"1m"}`)
	active := e.request(t, courierTok, "infra/other")
	e.approve(t, active, "")
	e.clock.Advance(2 * time.Minute)

	type steps struct{ getScope, resolveScope, sessCreate, sessList, expiredView, activeView string }
	observe := func() steps {
		t.Helper()
		get := jsonBody(t, e.do("GET", "/v1/secrets/infra/b2/app-key", sess, ""))
		if get["code"] != CodeScopeExceeded {
			t.Fatalf("GET out of scope = %v", get)
		}
		rm := expect(t, e.do("POST", "/v1/resolve", sess, `{"refs":["phoenix://infra/b2/app-key"]}`), 200, "")
		rc := rm["error_codes"].(map[string]any)["phoenix://infra/b2/app-key"].(map[string]any)
		if rc["code"] != CodeScopeExceeded {
			t.Fatalf("resolve out of scope = %v", rc)
		}
		create := expect(t, e.do("POST", "/v1/access-requests", sess, `{"paths":["infra/b2/app-key"],"reason":"r"}`), 403, CodeSessionCannotRequest)
		list := expect(t, e.do("GET", "/v1/grants", sess, ""), 403, CodeSessionCannotRequest)
		ev := expect(t, e.do("GET", "/v1/access-requests/"+expired, courierTok, ""), 200, "")
		av := expect(t, e.do("GET", "/v1/access-requests/"+active, courierTok, ""), 200, "")
		return steps{get["next_step"].(string), rc["next_step"].(string), create["next_step"].(string),
			list["next_step"].(string), ev["next_step"].(string), av["next_step"].(string)}
	}

	if got, want := observe(), (steps{NextRequestUse, NextRequestUse, NextRequestUse, NextRequestUse, NextRequestUse, NextUseExec}); got != want {
		t.Fatalf("enabled: got %+v, want %+v", got, want)
	}
	e.set(func(s *config.AccessRequestsSettings) { s.DenyPaths = []string{"infra/b2/**"} })
	if got, want := observe(), (steps{NextRemintSession, NextRemintSession, NextAskUser, NextRequestUse, NextAskUser, NextUseExec}); got != want {
		t.Fatalf("deny-listed: got %+v, want %+v", got, want)
	}
	e.set(func(s *config.AccessRequestsSettings) { s.DenyPaths = nil; s.Enabled = false })
	if got, want := observe(), (steps{NextRemintSession, NextRemintSession, NextAskUser, NextAskUser, NextAskUser, NextAskUser}); got != want {
		t.Fatalf("disabled: got %+v, want %+v", got, want)
	}
}

// R5-04: an approval that passed its token check before the token was
// replaced (set-token or create --force) does not commit a grant after.
func TestApprovalRecheckedAtCommit(t *testing.T) {
	for how, replace := range map[string]func(*acl.ACL) error{
		"set-token": func(a *acl.ACL) error { return a.SetToken("courier", "courier-token-2") },
		"force": func(a *acl.ACL) error {
			return a.UpdateAgent("courier", "courier-token-2", []acl.Permission{{Path: "dev/**", Actions: []acl.Action{acl.ActionList, acl.ActionReadValue}}})
		},
	} {
		e := newGrantEnv(t)
		id := e.request(t, courierTok, "infra/b2/app-key")
		if err := replace(e.srv.acl); err != nil {
			t.Fatal(err)
		}
		// The store's own commit, as the API reaches it after its earlier check.
		_, g, err := e.store.Approve(grant.ApproveInput{RequestID: id, Approver: "approver"})
		if grant.CodeOf(err) != grant.CodeCredentialChanged || g.ID != "" {
			t.Errorf("%s: grant %q, err %v", how, g.ID, err)
		}
		if rq, _ := e.store.GetRequest(id); rq.Status != grant.StatusPending {
			t.Errorf("%s: request is %s", how, rq.Status)
		}
	}
}

// R5-04: a token replaced while the approval's attempt line is being written
// (the audit log may wait on the disk) gets no grant either.
func TestApprovalRecheckedAfterAuditAttempt(t *testing.T) {
	var e *grantEnv
	replaced := false
	e = newGrantEnv(t, func(o *grant.Options) {
		inner := o.Audit
		o.Audit = sinkFunc(func(ev grant.Event) error {
			if ev.Phase == grant.PhaseAttempt && ev.GrantID != "" && !replaced { // the approval's attempt line
				replaced = true
				if err := e.srv.acl.SetToken("courier", "courier-token-2"); err != nil {
					t.Error(err)
				}
			}
			return inner.Append(ev)
		})
	})
	id := e.request(t, courierTok, "infra/b2/app-key")
	_, g, err := e.store.Approve(grant.ApproveInput{RequestID: id, Approver: "approver"})
	if !replaced || grant.CodeOf(err) != grant.CodeCredentialChanged || g.ID != "" {
		t.Errorf("replaced %v: grant %q, err %v", replaced, g.ID, err)
	}
	if rq, _ := e.store.GetRequest(id); rq.Status != grant.StatusPending {
		t.Errorf("request is %s", rq.Status)
	}
}
