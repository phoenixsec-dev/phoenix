package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/phoenixsec/phoenix/internal/acl"
	"github.com/phoenixsec/phoenix/internal/config"
	"github.com/phoenixsec/phoenix/internal/crypto"
	"github.com/phoenixsec/phoenix/internal/grant"
	"github.com/phoenixsec/phoenix/internal/policy"
	"github.com/phoenixsec/phoenix/internal/session"
)

const freshTok = "fresh-token"

// newKeyEnv is newGrantEnv with answers wired to the access list and an agent
// "fresh" that has a token and nothing else. Its key pair is e.sealKP.
func newKeyEnv(t *testing.T) *grantEnv {
	t.Helper()
	var rules lateRules
	e := newGrantEnv(t, func(o *grant.Options) { o.Always = &rules })
	rules.AlwaysRules = NewAlwaysRules(e.srv.acl)
	if err := e.srv.acl.AddAgent("fresh", freshTok, nil); err != nil {
		t.Fatal(err)
	}
	kp, _ := crypto.GenerateSealKeyPair()
	e.sealKP, e.sealPub = kp, crypto.EncodeSealKey(&kp.PublicKey)
	return e
}

// lateRules is filled in after the server it needs exists.
type lateRules struct{ grant.AlwaysRules }

func (l *lateRules) Staged() []string {
	if l.AlwaysRules == nil {
		return nil
	}
	return l.AlwaysRules.Staged()
}

func otherKey() string {
	kp, _ := crypto.GenerateSealKeyPair()
	return crypto.EncodeSealKey(&kp.PublicKey)
}

// askBody is a request body for paths bringing key.
func askBody(key string, paths ...string) string {
	b, _ := json.Marshal(map[string]any{"paths": paths, "reason": "first use", "ttl": "30m", "seal_public_key": key})
	return string(b)
}

// ask files a request from fresh that brings key and returns its id.
func (e *grantEnv) ask(t *testing.T, key string, paths ...string) string {
	t.Helper()
	m := expect(t, e.do("POST", "/v1/access-requests", freshTok, askBody(key, paths...)), http.StatusCreated, "")
	return m["id"].(string)
}

func (e *grantEnv) keyOf(t *testing.T, agent string) string {
	t.Helper()
	k, err := e.srv.acl.GetAgentSealKey(agent)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// One yes, any kind, is all it takes: the agent reads sealed to the key it
// brought, and nobody ran an admin command.
func TestFirstRequestRegistersItsKey(t *testing.T) {
	for name, how := range map[string]grant.Approval{
		"once": {Uses: 1}, "15 minutes": {TTL: 15 * time.Minute}, "always": {Always: true},
	} {
		t.Run(name, func(t *testing.T) {
			e := newKeyEnv(t)
			expect(t, e.do("POST", "/v1/access-requests", freshTok, askBody("", "infra/other")), http.StatusBadRequest, CodeSealKeyNotRegistered)
			id := e.ask(t, e.sealPub, "infra/other")
			view := expect(t, e.do("GET", "/v1/access-requests/"+id, approverTok, ""), http.StatusOK, "")
			if view["new_seal_key"] != e.sealPub || view["new_seal_key_fingerprint"] == "" || e.keyOf(t, "fresh") != "" {
				t.Fatal("waiting: wrong view, or the key counts already")
			}
			// The answer must be about the key that was shown.
			for _, shown := range []string{"", otherKey()} {
				how.SealKey = shown
				if _, _, err := e.srv.ApproveAccessRequestAs(id, "dashboard@x", "10.0.0.9", how); err == nil || !strings.Contains(err.Error(), CodeSealKeyNotShown) {
					t.Fatalf("answered about another key: %v", err)
				}
			}
			how.SealKey = e.sealPub
			if _, _, err := e.srv.ApproveAccessRequestAs(id, "dashboard@x", "10.0.0.9", how); err != nil {
				t.Fatal(err)
			}
			if got := e.openSealed(t, e.sealedGet("infra/other", freshTok)); got != "other-secret-value" {
				t.Fatalf("read the wrong value (%d bytes)", len(got))
			}
			// A repeat (double tap) is the same answer.
			if _, _, err := e.srv.ApproveAccessRequestAs(id, "dashboard@x", "10.0.0.9", how); err != nil {
				t.Fatalf("repeat: %v", err)
			}
			// The next request needs to bring nothing.
			who := expect(t, e.do("GET", "/v1/whoami", freshTok, ""), http.StatusOK, "")
			if who["access_requests"].(map[string]any)["seal_key_fingerprint"] != session.SealKeyFingerprint(e.sealKP.PublicKey[:]) {
				t.Fatal("whoami does not name the registered key")
			}
			e.request(t, freshTok, "infra/b2/app-key")
		})
	}
}

// The API approver has to send back the key it was shown, so a CLI from before
// this refuses instead of registering a key nobody saw.
func TestAPIApprovalNamesTheKey(t *testing.T) {
	e := newKeyEnv(t)
	id := e.ask(t, e.sealPub, "infra/other")
	expect(t, e.do("POST", "/v1/access-requests/"+id+"/approve", approverTok, `{}`), http.StatusConflict, CodeSealKeyNotShown)
	if e.keyOf(t, "fresh") != "" {
		t.Fatal("registered a key nobody was shown")
	}
	e.approve(t, id, `{"seal_public_key":"`+e.sealPub+`"}`)
	if e.keyOf(t, "fresh") != e.sealPub {
		t.Fatal("not registered")
	}
}

func TestBroughtKeyRefusals(t *testing.T) {
	e := newKeyEnv(t)
	post := func(tok, body string, status int, code string) map[string]any {
		t.Helper()
		return expect(t, e.do("POST", "/v1/access-requests", tok, body), status, code)
	}
	for _, bad := range []string{"x", "AAAA", strings.Repeat("A", 80)} {
		post(freshTok, askBody(bad, "infra/other"), http.StatusBadRequest, CodeInvalidRequest)
	}
	// courier has a key. Its own is fine and nothing new; another is refused,
	// and the refusal says whose job it is.
	have := e.keyOf(t, "courier")
	m := post(courierTok, askBody(have, "infra/other"), http.StatusCreated, "")
	if m["new_seal_key_fingerprint"] != nil {
		t.Fatalf("a key the agent has is not new: %v", m)
	}
	m = post(courierTok, askBody(e.sealPub, "infra/b2/app-key"), http.StatusConflict, CodeSealKeyExists)
	if !strings.Contains(m["detail"].(string), "admin") || e.keyOf(t, "courier") != have {
		t.Fatalf("%v", m)
	}
	// An admin registers a key while a request with another one waits.
	id := e.ask(t, e.sealPub, "infra/other")
	admins := otherKey()
	if err := e.srv.acl.SetAgentSealKey("fresh", admins); err != nil {
		t.Fatal(err)
	}
	expect(t, e.do("POST", "/v1/access-requests/"+id+"/approve", approverTok, `{"seal_public_key":"`+e.sealPub+`"}`), http.StatusConflict, CodeSealKeyExists)
	if e.keyOf(t, "fresh") != admins {
		t.Fatal("a request replaced an admin's key")
	}
}

// While a request waits, another key from the same token is refused and noted,
// on the same paths and on others.
func TestOtherKeyOnAWaitingRequest(t *testing.T) {
	e := newKeyEnv(t)
	id := e.ask(t, e.sealPub, "infra/other")
	same := expect(t, e.do("POST", "/v1/access-requests", freshTok, askBody(e.sealPub, "infra/other")), http.StatusOK, "")
	if same["id"] != id {
		t.Fatal("the same request twice")
	}
	if v := expect(t, e.do("GET", "/v1/access-requests/"+id, approverTok, ""), http.StatusOK, ""); v["other_key_refused_at"] != nil {
		t.Fatalf("noted without reason: %v", v)
	}
	for _, path := range []string{"infra/other", "infra/b2/app-key"} {
		expect(t, e.do("POST", "/v1/access-requests", freshTok, askBody(otherKey(), path), "RemoteAddr: 10.0.0.66"), http.StatusConflict, CodeSealKeyConflict)
	}
	v := expect(t, e.do("GET", "/v1/access-requests/"+id, approverTok, ""), http.StatusOK, "")
	if v["other_key_refused_from"] != "10.0.0.66" || v["new_seal_key"] != e.sealPub {
		t.Fatalf("approver sees %v", v)
	}
	if got := len(e.store.ListRequests("fresh", grant.StatusPending)); got != 1 {
		t.Fatalf("%d pending", got)
	}
	// What a yes registers is still the key that was shown.
	confirm := `{"seal_public_key":"` + e.sealPub + `"}`
	expect(t, e.do("POST", "/v1/access-requests/"+id+"/approve", approverTok, confirm), http.StatusConflict, CodeSealKeyNotShown)
	e.approve(t, id, `{"other_key_seen":true,`+confirm[1:])
	if e.keyOf(t, "fresh") != e.sealPub {
		t.Fatal("registered another key")
	}
}

// Two requests bring a key, one is answered, then another key is offered for the
// one still waiting: refused because the agent has a key, and shown.
func TestOtherKeyOnceOneIsRegistered(t *testing.T) {
	e := newKeyEnv(t)
	first, second := e.ask(t, e.sealPub, "infra/other"), e.ask(t, e.sealPub, "infra/b2/app-key")
	e.approve(t, first, `{"seal_public_key":"`+e.sealPub+`"}`)
	expect(t, e.do("POST", "/v1/access-requests", freshTok, askBody(otherKey(), "infra/b2/app-key")), http.StatusConflict, CodeSealKeyExists)
	if v := expect(t, e.do("GET", "/v1/access-requests/"+second, approverTok, ""), http.StatusOK, ""); v["other_key_refused_at"] == nil {
		t.Fatalf("not shown: %v", v)
	}
}

// Presenting a registered public key is what require_sealed asks for, so nothing
// tells it to whoever holds only the token.
func TestAgentIsNotToldItsKey(t *testing.T) {
	e := newKeyEnv(t)
	created := e.do("POST", "/v1/access-requests", freshTok, askBody(e.sealPub, "infra/other"))
	id := jsonBody(t, created)["id"].(string)
	look := func(when string) {
		t.Helper()
		for _, path := range []string{"/v1/whoami", "/v1/access-requests", "/v1/access-requests/" + id} {
			if body := e.do("GET", path, freshTok, "").Body.String(); strings.Contains(body, e.sealPub) {
				t.Errorf("%s: GET %s gives the key", when, path)
			}
		}
	}
	if strings.Contains(created.Body.String(), e.sealPub) {
		t.Error("the answer to the request gives the key")
	}
	look("waiting")
	// An approver sees other agents' keys, but not on its own request.
	e.set(func(c *config.AccessRequestsSettings) { c.Approvers = append(c.Approvers, "fresh") })
	look("as an approver")
	e.approve(t, id, `{"seal_public_key":"`+e.sealPub+`"}`)
	look("registered")
}

// A session is not told its agent's key, not even by fingerprint.
func TestSessionIsNotToldTheKey(t *testing.T) {
	e := newKeyEnv(t)
	e.addSessions(t)
	tok := e.mintSession(t, "")
	before := expect(t, e.do("GET", "/v1/whoami", tok, ""), http.StatusOK, "")
	if _, told := before["access_requests"].(map[string]any)["seal_key_fingerprint"]; told {
		t.Error("a session is told its agent's key")
	}
}

// A different key is shown also when the request is refused for another reason.
func TestOtherKeyOnAnEarlyRefusal(t *testing.T) {
	plain := func(path string) string { return askBody(otherKey(), path) }
	for code, body := range map[string]func(*grantEnv) string{
		CodeAlreadyAllowed: func(e *grantEnv) string {
			if err := e.srv.acl.UpdateAgent("fresh", freshTok, []acl.Permission{{Path: "dev/**", Actions: []acl.Action{acl.ActionReadValue}}}); err != nil {
				t.Fatal(err)
			}
			return plain("dev/db")
		},
		CodeNotRequestable: func(e *grantEnv) string {
			e.set(func(c *config.AccessRequestsSettings) { c.DenyPaths = []string{"phoenix/**"} })
			return plain("phoenix/x")
		},
		// Both are INVALID_REQUEST, at different steps.
		CodeInvalidRequest:        func(*grantEnv) string { return strings.Replace(plain("infra/x"), `"30m"`, `"soon"`, 1) },
		CodeInvalidRequest + " 2": func(*grantEnv) string { return strings.Replace(plain("infra/x"), `"first use"`, `""`, 1) },
	} {
		name, _, _ := strings.Cut(code, " ")
		e := newKeyEnv(t)
		send := body(e)
		id := e.ask(t, e.sealPub, "infra/other")
		if m := jsonBody(t, e.do("POST", "/v1/access-requests", freshTok, send)); m["code"] != name {
			t.Errorf("%s: got %v", name, m["code"])
		}
		if v := expect(t, e.do("GET", "/v1/access-requests/"+id, approverTok, ""), http.StatusOK, ""); v["other_key_refused_at"] == nil {
			t.Errorf("%s: not shown", code)
		}
	}
}

// expireOnNote lets the waiting requests expire the moment a refused key is
// noted, which is when an answer could come in between too.
type expireOnNote struct {
	grant.AuditSink
	e     *grantEnv
	noted bool
}

func (x *expireOnNote) Append(ev grant.Event) error {
	if ev.Name == grant.EventOtherKeyRefused && !x.noted {
		x.noted = true
		x.e.clock.Advance(time.Hour)
	}
	return x.AuditSink.Append(ev)
}

// A request is refused or accepted, and the record says which: an accepted one
// is never noted as refused, even when what it conflicted with ended meanwhile.
func TestAcceptedKeyIsNotRecordedAsRefused(t *testing.T) {
	sink := &expireOnNote{}
	var rules lateRules
	e := newGrantEnv(t, func(o *grant.Options) {
		o.Always = &rules
		sink.AuditSink, o.Audit = o.Audit, sink
	})
	sink.e, rules.AlwaysRules = e, NewAlwaysRules(e.srv.acl)
	if err := e.srv.acl.AddAgent("fresh", freshTok, nil); err != nil {
		t.Fatal(err)
	}
	e.ask(t, otherKey(), "infra/other")
	w := e.do("POST", "/v1/access-requests", freshTok, askBody(otherKey(), "infra/b2/app-key"))
	if !sink.noted || w.Code != http.StatusConflict {
		t.Fatalf("noted as refused: %v, answered %d", sink.noted, w.Code)
	}
}

// A weak key an older server stored, or one sent by a session, does not count as
// sealed delivery where nothing is sealed to it.
func TestWeakKeyInTheHeader(t *testing.T) {
	e := newKeyEnv(t)
	e.addSessions(t)
	pe, err := policy.Load([]byte(`{"attestation": {"dev/**": {"require_sealed": true}}}`))
	if err != nil {
		t.Fatal(err)
	}
	e.srv.SetPolicy(pe)
	hdr := "X-Phoenix-Seal-Key: " + strings.Repeat("A", 43) + "="
	for _, tok := range []string{courierTok, e.mintSession(t, "")} {
		for _, path := range []string{"/v1/metadata/dev/", "/v1/metadata/dev/db", "/v1/secrets/dev/"} {
			if w := e.do("GET", path, tok, "", hdr); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "protect nothing") {
				t.Errorf("GET %s: %d %s", path, w.Code, failBody(w.Body.String()))
			}
		}
		if w := e.do("POST", "/v1/resolve?dry_run=true", tok, `{"refs":["phoenix://dev/db"]}`, hdr); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "protect nothing") {
			t.Errorf("dry run: %d %s", w.Code, failBody(w.Body.String()))
		}
	}
}

// A key that protects nothing is refused, from a request and from an admin.
func TestWeakKeysAreRefused(t *testing.T) {
	e := newKeyEnv(t)
	zero := strings.Repeat("A", 43) + "="
	expect(t, e.do("POST", "/v1/access-requests", freshTok, askBody(zero, "infra/other")), http.StatusBadRequest, CodeInvalidRequest)
	if w := e.do("POST", "/v1/keypair", adminTok, `{"agent_name":"fresh","seal_public_key":"`+zero+`"}`); w.Code != http.StatusBadRequest {
		t.Errorf("admin: %d", w.Code)
	}
	if e.keyOf(t, "fresh") != "" {
		t.Error("registered")
	}
}

// A request whose key an older server dropped: asking again brings the key, and
// the yes registers it.
func TestAskAgainAfterAnOlderServer(t *testing.T) {
	e := newKeyEnv(t)
	e.set(func(c *config.AccessRequestsSettings) { c.RequireSealed = false })
	old := e.request(t, freshTok, "infra/other") // keyless, as that server left it
	e.set(func(c *config.AccessRequestsSettings) { c.RequireSealed = true })
	id := e.ask(t, e.sealPub, "infra/other")
	if id == old {
		t.Fatal("got the old request, which cannot be answered")
	}
	e.approve(t, id, `{"seal_public_key":"`+e.sealPub+`"}`)
	if got := e.openSealed(t, e.sealedGet("infra/other", freshTok)); got != "other-secret-value" {
		t.Fatal("not usable")
	}
}

// No, time running out and a replaced token leave no key behind.
func TestNoKeyLeftBehind(t *testing.T) {
	answer := func(e *grantEnv, id string) error {
		_, _, err := e.srv.ApproveAccessRequestAs(id, "dashboard@x", "10.0.0.9", grant.Approval{SealKey: e.sealPub})
		return err
	}
	for name, end := range map[string]func(*grantEnv, string) error{
		"no": func(e *grantEnv, id string) error {
			_, err := e.store.Deny(grant.DenyInput{RequestID: id, Denier: "dashboard@x"})
			return err
		},
		"expired":        func(e *grantEnv, id string) error { e.clock.Advance(time.Hour); return nil },
		"token replaced": func(e *grantEnv, id string) error { return e.srv.acl.UpdateAgent("fresh", "fresh-2", nil) },
		"agent deleted":  func(e *grantEnv, id string) error { return e.srv.acl.RemoveAgent("fresh") },
	} {
		t.Run(name, func(t *testing.T) {
			e := newKeyEnv(t)
			id := e.ask(t, e.sealPub, "infra/other")
			if err := end(e, id); err != nil {
				t.Fatal(err)
			}
			if answer(e, id) == nil {
				t.Fatal("a late yes was taken")
			}
			if k, _ := e.srv.acl.GetAgentSealKey("fresh"); k != "" || len(e.srv.acl.StagedRequests()) != 0 {
				t.Fatalf("left behind: %q %v", k, e.srv.acl.StagedRequests())
			}
		})
	}
	// Replaced after a yes: the key goes too, and the new token asks anew.
	e := newKeyEnv(t)
	if err := answer(e, e.ask(t, e.sealPub, "infra/other")); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.acl.UpdateAgent("fresh", "fresh-2", nil); err != nil {
		t.Fatal(err)
	}
	if w := e.sealedGet("infra/other", "fresh-2"); w.Code == http.StatusOK || e.keyOf(t, "fresh") != "" {
		t.Fatalf("the key outlived its token: %d", w.Code)
	}
	expect(t, e.do("POST", "/v1/access-requests", "fresh-2", askBody(otherKey(), "infra/other")), http.StatusCreated, "")
}

// A path its access list allows but policy wants sealed: the only thing missing
// is a key, so the agent can ask.
func TestKeyForAnAllowedSealedPath(t *testing.T) {
	e := newKeyEnv(t)
	if err := e.srv.acl.UpdateAgent("fresh", freshTok, []acl.Permission{{Path: "infra/**", Actions: []acl.Action{acl.ActionReadValue}}}); err != nil {
		t.Fatal(err)
	}
	expect(t, e.do("POST", "/v1/access-requests", freshTok, askBody(e.sealPub, "infra/other")), http.StatusConflict, CodeAlreadyAllowed)
	pe, err := policy.Load([]byte(`{"attestation": {"infra/**": {"require_sealed": true}}}`))
	if err != nil {
		t.Fatal(err)
	}
	e.srv.SetPolicy(pe)
	expect(t, e.do("POST", "/v1/access-requests", freshTok, askBody("", "infra/other")), http.StatusConflict, CodeAlreadyAllowed)
	// From an address the policy refuses, a key would not help: the machine
	// rule wins, and the answer must not say that the path is sealed.
	both, err := policy.Load([]byte(`{"attestation": {"infra/**": {"require_sealed": true, "source_ip": ["10.9.9.9"]}}}`))
	if err != nil {
		t.Fatal(err)
	}
	e.srv.SetPolicy(both)
	d := expect(t, e.do("POST", "/v1/access-requests", freshTok, askBody(e.sealPub, "infra/other")), http.StatusForbidden, CodeAddressNotAllowed)
	if detail, _ := d["detail"].(string); strings.Contains(detail, "seal") {
		t.Fatalf("detail mentions sealing: %q", detail)
	}
	e.srv.SetPolicy(pe)
	e.approve(t, e.ask(t, e.sealPub, "infra/other"), `{"seal_public_key":"`+e.sealPub+`"}`)
	if got := e.openSealed(t, e.sealedGet("infra/other", freshTok)); got != "other-secret-value" {
		t.Fatalf("read the wrong value (%d bytes)", len(got))
	}
}

// onRead runs f before the body's first byte is read.
type onRead struct {
	io.Reader
	f func()
}

func (o *onRead) Read(p []byte) (int, error) {
	if o.f != nil {
		o.f()
		o.f = nil
	}
	return o.Reader.Read(p)
}

// The token is replaced while the body is still coming in. The old login gets
// 401: it learns nothing about the new token's key and leaves no request.
func TestKeyFromAReplacedToken(t *testing.T) {
	for name, newKey := range map[string]string{"no key now": "", "another key now": otherKey()} {
		t.Run(name, func(t *testing.T) {
			e := newKeyEnv(t)
			req := httptest.NewRequest("POST", "/v1/access-requests", &onRead{strings.NewReader(askBody(e.sealPub, "infra/other")), func() {
				if err := e.srv.acl.UpdateAgent("fresh", "fresh-2", nil); err != nil {
					t.Error(err)
				}
				if newKey != "" {
					if err := e.srv.acl.SetAgentSealKey("fresh", newKey); err != nil {
						t.Error(err)
					}
				}
			}})
			req.Header.Set("Authorization", "Bearer "+freshTok)
			w := httptest.NewRecorder()
			e.srv.ServeHTTP(w, req)
			if w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), "SEAL_KEY") || len(e.store.ListRequests("fresh", "")) != 0 {
				t.Fatalf("%d %s", w.Code, failBody(w.Body.String()))
			}
		})
	}
}

// Two answers at once and a token change: at most one answer, and never a key
// for a token that did not ask.
func TestKeyAnswersAtOnce(t *testing.T) {
	for range 20 {
		e := newKeyEnv(t)
		id := e.ask(t, e.sealPub, "infra/other")
		var wg sync.WaitGroup
		for _, how := range []grant.Approval{{Uses: 1}, {Always: true}} {
			how.SealKey = e.sealPub
			wg.Add(1)
			go func() {
				defer wg.Done()
				e.srv.ApproveAccessRequestAs(id, "dashboard@x", "10.0.0.9", how)
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := e.srv.acl.UpdateAgent("fresh", "fresh-2", nil); err != nil {
				t.Error(err)
			}
		}()
		wg.Wait()
		if e.keyOf(t, "fresh") != "" || len(e.srv.acl.StagedRequests()) != 0 {
			t.Fatalf("key %q staged %v", e.keyOf(t, "fresh"), e.srv.acl.StagedRequests())
		}
	}
}

// --- crashes -----------------------------------------------------------------

// snapRules copies both files at each point a crash can come between steps.
type snapRules struct {
	grant.AlwaysRules
	snap func(step string)
}

func (s snapRules) Stage(r grant.Request, by string, at time.Time, paths []string) error {
	s.snap("before stage")
	err := s.AlwaysRules.Stage(r, by, at, paths)
	s.snap("staged")
	return err
}

func (s snapRules) Finish(r grant.Request) error {
	s.snap("answer saved")
	err := s.AlwaysRules.Finish(r)
	s.snap("finished")
	return err
}

// The server dies between any two steps of a yes. After a restart the key is
// registered exactly when the answer was saved, and an older server reading
// those files never has the key before that.
func TestCrashAtEachStep(t *testing.T) {
	type answer func(*grant.Store, string) error
	answers := map[string]answer{
		"once": func(s *grant.Store, id string) error {
			_, _, err := s.Approve(grant.ApproveInput{RequestID: id, Approver: "dashboard@x", MaxUses: 1, SealedOnly: true})
			return err
		},
		"time": func(s *grant.Store, id string) error {
			_, _, err := s.Approve(grant.ApproveInput{RequestID: id, Approver: "dashboard@x", SealedOnly: true})
			return err
		},
		"always": func(s *grant.Store, id string) error {
			_, err := s.ApproveAlways(grant.AlwaysInput{RequestID: id, Approver: "dashboard@x"})
			return err
		},
	}
	key := otherKey()
	for name, yes := range answers {
		t.Run(name, func(t *testing.T) {
			dir, snaps := t.TempDir(), map[string]string{}
			snap := func(step string) {
				d := t.TempDir()
				copyFiles(t, dir, d)
				snaps[step] = d
			}
			a, s := openPair(t, dir, snap)
			if err := a.AddAgent("fresh", freshTok, nil); err != nil {
				t.Fatal(err)
			}
			ag, _ := a.GetAgent("fresh")
			rq, _, err := s.Create(grant.CreateInput{
				Agent: "fresh", Paths: []string{"infra/other"}, Action: grant.ActionReadValue, Reason: "x", SourceIP: "10.0.0.5",
				AuthMethod: grant.AuthBearer, CredentialFP: grant.BearerFingerprint(ag.TokenHash), IssueFP: sessionCredentialFP(ag), SealKey: key,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := yes(s, rq.ID); err != nil {
				t.Fatal(err)
			}
			for step, saved := range map[string]bool{"before stage": false, "staged": false, "answer saved": true, "finished": true} {
				d, ok := snaps[step]
				if !ok {
					t.Fatalf("no snapshot %q", step)
				}
				old := t.TempDir()
				copyFiles(t, d, old)
				// A server from before this sees no key at any point.
				if got := oldSealKey(t, d); got != "" {
					t.Errorf("%s: an older server has key %q", step, got)
				}
				a2, s2 := openPair(t, d, nil)
				got, _ := a2.GetAgentSealKey("fresh")
				r2, _ := s2.GetRequest(rq.ID)
				if (got == key) != saved || (r2.Status == grant.StatusApproved) != saved || len(a2.StagedRequests()) != 0 {
					t.Errorf("%s: after a restart key %q, request %s, staged %v", step, got, r2.Status, a2.StagedRequests())
				}
				if can := a2.Authorize("fresh", "infra/other", acl.ActionReadValue) == nil; can != (saved && name == "always") {
					t.Errorf("%s: always rule live = %v", step, can)
				}
				// A second restart changes nothing.
				a3, _ := openPair(t, d, nil)
				if again, _ := a3.GetAgentSealKey("fresh"); again != got {
					t.Errorf("%s: key %q after a second restart", step, again)
				}
				// An older server ran in between and saved grants.json without
				// the key: a key that is still waiting is not registered.
				dropKeyFromGrants(t, old)
				a4, _ := openPair(t, old, nil)
				if got, _ := a4.GetAgentSealKey("fresh"); (got == key) != (step == "finished") || len(a4.StagedRequests()) != 0 {
					t.Errorf("%s: key %q staged %v after an older server", step, got, a4.StagedRequests())
				}
			}
		})
	}
}

// openPair opens the access list and grant store kept in dir, as a start does.
func openPair(t *testing.T, dir string, snap func(string)) (*acl.ACL, *grant.Store) {
	t.Helper()
	a, err := acl.New(filepath.Join(dir, "acl.json"))
	if err != nil {
		t.Fatal(err)
	}
	rules := NewAlwaysRules(a)
	if snap != nil {
		rules = snapRules{rules, snap}
	}
	s, err := grant.Open(grant.Options{Path: filepath.Join(dir, "grants.json"), Always: rules, Logf: t.Logf,
		AgentExists: func(n string) bool { _, err := a.GetAgent(n); return err == nil }})
	if err != nil {
		t.Fatal(err)
	}
	return a, s
}

func copyFiles(t *testing.T, from, to string) {
	t.Helper()
	for _, f := range []string{"acl.json", "grants.json"} {
		raw, err := os.ReadFile(filepath.Join(from, f))
		if err == nil {
			err = os.WriteFile(filepath.Join(to, f), raw, 0o600)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
}

// oldSealKey reads acl.json the way a server without brought keys does.
func oldSealKey(t *testing.T, dir string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "acl.json"))
	var old struct {
		Agents map[string]struct {
			SealPublicKey string `json:"seal_public_key"`
		} `json:"agents"`
	}
	if err != nil || json.Unmarshal(raw, &old) != nil {
		t.Fatal("old server cannot read acl.json")
	}
	return old.Agents["fresh"].SealPublicKey
}

// dropKeyFromGrants rewrites grants.json the way an older server's save does.
func dropKeyFromGrants(t *testing.T, dir string) {
	t.Helper()
	path := filepath.Join(dir, "grants.json")
	raw, _ := os.ReadFile(path)
	var f map[string]any
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	for _, r := range f["requests"].(map[string]any) {
		for _, k := range []string{"seal_key", "other_key_at", "other_key_ip"} {
			delete(r.(map[string]any), k)
		}
	}
	raw, _ = json.Marshal(f)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

// With require_sealed off a request needs no key, but may bring one.
func TestKeyWhenSealingIsNotRequired(t *testing.T) {
	e := newKeyEnv(t)
	e.set(func(c *config.AccessRequestsSettings) { c.RequireSealed = false })
	e.approve(t, e.request(t, freshTok, "infra/b2/app-key"), `{}`)
	if e.keyOf(t, "fresh") != "" {
		t.Fatal("a key out of nowhere")
	}
	e.approve(t, e.ask(t, e.sealPub, "infra/other"), `{"seal_public_key":"`+e.sealPub+`"}`)
	if e.keyOf(t, "fresh") != e.sealPub {
		t.Fatal("not registered")
	}
}

// A reader with only audit:list or status:list never sees a seal public key in
// the log: a token alone must not be able to look its key up. Admin there does.
func TestAuditReaderSeesNoSealKey(t *testing.T) {
	e := newKeyEnv(t)
	e.ask(t, e.sealPub, "infra/other") // the request line carries the key it brings
	if err := e.srv.acl.AddAgent("auditor", "auditor-token", []acl.Permission{
		{Path: "audit", Actions: []acl.Action{acl.ActionList}}, {Path: "status", Actions: []acl.Action{acl.ActionList}}}); err != nil {
		t.Fatal(err)
	}
	fp := sealKeyFingerprint(e.sealPub)
	for _, path := range []string{"/v1/audit", "/v1/status"} {
		body := expect200Body(t, e.do("GET", path, "auditor-token", ""))
		if strings.Contains(body, e.sealPub) || !strings.Contains(body, fp) {
			t.Fatalf("%s as audit/status:list: key shown or fingerprint missing", path)
		}
	}
	if body := expect200Body(t, e.do("GET", "/v1/audit", adminTok, "")); !strings.Contains(body, e.sealPub) {
		t.Fatal("admin no longer sees the log as it is")
	}
}

// expect200Body checks for 200 and returns the body.
func expect200Body(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, failBody(w.Body.String()))
	}
	return w.Body.String()
}
