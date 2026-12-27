package api

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/phoenixsec/phoenix/internal/acl"
	"github.com/phoenixsec/phoenix/internal/grant"
	"github.com/phoenixsec/phoenix/internal/policy"
	"github.com/phoenixsec/phoenix/internal/settings"
	"github.com/phoenixsec/phoenix/internal/store"
)

// lookEnv is a grant env with use_without_seeing switched to on. Approved
// values need no seal key, so a test sees at once whether one got out.
func lookEnv(t *testing.T, on bool) (*grantEnv, *settings.Store) {
	t.Helper()
	e := newGrantEnv(t)
	e.settings.RequireSealed = false
	e.srv.SetAccessRequests(e.settings)
	sw := settings.Open(filepath.Join(t.TempDir(), "s.json"))
	e.srv.SetSettings(sw, nil)
	if on {
		if err := sw.Set(settings.UseWithoutSeeing, true); err != nil {
			t.Fatal(err)
		}
	}
	return e, sw
}

// kind records courier as kind.
func (e *grantEnv) kind(t *testing.T, kind string) {
	t.Helper()
	if _, err := e.srv.acl.SetLabels("courier", acl.LabelChange{Kind: &kind}); err != nil {
		t.Fatal(err)
	}
}

// askLook files a look request for courier.
func (e *grantEnv) askLook(t *testing.T, path string) string {
	t.Helper()
	m := expect(t, e.do("POST", "/v1/access-requests", courierTok, `{"paths":["`+path+`"],"action":"look","reason":"why"}`), http.StatusCreated, "")
	return m["id"].(string)
}

const (
	devGet  = "/v1/secrets/dev/db"
	devRefs = `{"refs":["phoenix://dev/db"]`
)

// While it is on, an agent gets no value, plain or sealed, from any route that
// reads one, whatever it calls itself or its request. phoenix exec still works.
func TestAgentIsShownNoValue(t *testing.T) {
	e, _ := lookEnv(t, true)
	e.addSessions(t)
	pe, err := policy.Load([]byte(`{"attestation":{"dev/db":{"allow_unseal":true}}}`))
	if err != nil {
		t.Fatal(err)
	}
	e.srv.SetPolicy(pe)
	seal := "X-Phoenix-Seal-Key: " + e.sealPub
	for _, kind := range []string{"", "agent", "Coding Agent", "persons"} {
		e.kind(t, kind)
		for _, tok := range []string{courierTok, e.mintSession(t, "")} {
			for _, hdr := range [][]string{nil, {"X-Phoenix-Kind: person"}, {seal}} {
				if tok != courierTok && len(hdr) > 0 && hdr[0] == seal {
					continue // this session is bound to no key
				}
				d := expect(t, e.do("GET", devGet, tok, "", hdr...), http.StatusForbidden, CodeUseOrAsk)
				if d["next_step"] != NextUseExec || d["look_requestable"] != true {
					t.Fatalf("%q: denial %v", kind, d)
				}
				for _, r := range []struct{ path, body string }{
					{"/v1/resolve", devRefs + `}`},
					{"/v1/resolve", devRefs + `,"purpose":"look"}`},
					{"/v1/resolve", devRefs + `,"purpose":"look","all_or_nothing":true}`},
					{"/v1/resolve", devRefs + `,"purpose":"something","all_or_nothing":true}`},
					{"/v1/resolve-look", devRefs + `}`},
					{"/v1/resolve-look", devRefs + `,"purpose":"exec","all_or_nothing":true}`},
				} {
					w := e.do("POST", r.path, tok, r.body, hdr...)
					m := expect(t, w, http.StatusOK, "")
					if strings.Contains(w.Body.String(), "dev-db-value") || len(handedOut(m)) != 0 {
						t.Fatalf("%q %s %s: a value came out", kind, r.path, r.body)
					}
					if c := m["error_codes"].(map[string]any)["phoenix://dev/db"].(map[string]any); c["code"] != CodeUseOrAsk {
						t.Fatalf("%q %s %s: %v", kind, r.path, r.body, c)
					}
				}
			}
			// Nor may it open a sealed value it already has.
			if m := expect(t, e.do("GET", "/v1/policy/check?path=dev/db&check=allow_unseal", tok, ""), 200, ""); m["allowed"] != false {
				t.Fatalf("%q may unseal", kind)
			}
			// exec, today's and the one from before purpose existed.
			for _, how := range []string{`"purpose":"exec"`, `"all_or_nothing":true`, `"purpose":"verify"`, `"purpose":"openclaw"`} {
				if m := expect(t, e.do("POST", "/v1/resolve", tok, devRefs+`,`+how+`}`), 200, ""); handedOut(m)["phoenix://dev/db"] != "dev-db-value" {
					t.Fatalf("%q: %s does not deliver", kind, how)
				}
			}
			if m := expect(t, e.do("POST", "/v1/resolve?dry_run=true", tok, devRefs+`}`), 200, ""); handedOut(m)["phoenix://dev/db"] != "ok" {
				t.Fatal("a dry run was refused")
			}
		}
	}
	// A person and a service read as before.
	for _, kind := range []string{"person", " Service "} {
		e.kind(t, kind)
		if m := expect(t, e.do("GET", devGet, courierTok, ""), 200, ""); m["value"] != "dev-db-value" {
			t.Fatalf("%q was refused", kind)
		}
		if m := expect(t, e.do("POST", "/v1/resolve", courierTok, devRefs+`}`), 200, ""); handedOut(m)["phoenix://dev/db"] != "dev-db-value" {
			t.Fatalf("%q was refused", kind)
		}
	}
}

// handedOut is whatever values a resolve answer holds, plain or sealed.
func handedOut(m map[string]any) map[string]any {
	out := map[string]any{}
	for _, k := range []string{"values", "sealed_values"} {
		vs, _ := m[k].(map[string]any)
		for r, v := range vs {
			out[r] = v
		}
	}
	return out
}

// An approved look shows the value once, at its own address only. Approval to
// use a secret does not show it, and a look is not a use.
func TestApprovedLookWorksOnce(t *testing.T) {
	e, _ := lookEnv(t, true)
	look := func(path string) any {
		return handedOut(expect(t, e.do("POST", "/v1/resolve-look", courierTok, `{"refs":["phoenix://`+path+`"]}`), 200, ""))["phoenix://"+path]
	}
	// Its own permission reads dev/db, so only a look is worth asking for.
	expect(t, e.do("POST", "/v1/access-requests", courierTok, `{"paths":["dev/db"],"reason":"why"}`), http.StatusConflict, CodeAlreadyAllowed)
	id := e.askLook(t, "dev/db")
	if look("dev/db") != nil {
		t.Fatal("shown before anybody approved")
	}
	// Only once: not for a number of uses, not always.
	expect(t, e.do("POST", "/v1/access-requests/"+id+"/approve-limited", approverTok, `{"uses":2}`), http.StatusBadRequest, CodeAlwaysNotAllowed)
	if _, _, err := e.srv.ApproveAccessRequestAs(id, "dashboard@192.0.2.9", "192.0.2.9", grant.Approval{Always: true}); err == nil {
		t.Fatal("a look was allowed always")
	}
	if m := expect(t, e.do("POST", "/v1/access-requests/"+id+"/approve", approverTok, `{}`), 200, ""); m["max_uses"] != float64(1) {
		t.Fatalf("approval = %v", m)
	}
	// The ordinary routes still refuse, spend nothing, and say one is waiting.
	if d := expect(t, e.do("GET", devGet, courierTok, ""), http.StatusForbidden, CodeUseOrAsk); d["look_approved"] != true {
		t.Fatalf("denial = %v", d)
	}
	if look("dev/db") != "dev-db-value" {
		t.Fatal("the approved look was not shown")
	}
	if look("dev/db") != nil {
		t.Fatal("shown twice")
	}
	if d := expect(t, e.do("GET", devGet, courierTok, ""), http.StatusForbidden, CodeUseOrAsk); d["look_approved"] == true {
		t.Fatal("a spent look is still offered")
	}

	// A yes to using a secret it has no permission for.
	e.approve(t, e.request(t, courierTok, "infra/other"), "")
	expect(t, e.do("GET", "/v1/secrets/infra/other", courierTok, ""), http.StatusForbidden, CodeUseOrAsk)
	if look("infra/other") != nil {
		t.Fatal("approval to use it showed it")
	}
	if m := expect(t, e.do("POST", "/v1/resolve-approved", courierTok, `{"refs":["phoenix://infra/other"]}`), 200, ""); len(handedOut(m)) != 0 {
		t.Fatal("resolve-approved showed it")
	}
	if m := expect(t, e.do("POST", "/v1/resolve", courierTok, `{"refs":["phoenix://infra/other"],"purpose":"exec"}`), 200, ""); len(handedOut(m)) != 1 {
		t.Fatal("approval to use it does not work for exec")
	}
	// A yes to seeing one is not a yes to using it.
	expect(t, e.do("POST", "/v1/access-requests/"+e.askLook(t, "infra/b2/app-key")+"/approve", approverTok, `{}`), 200, "")
	if m := expect(t, e.do("POST", "/v1/resolve", courierTok, `{"refs":["phoenix://infra/b2/app-key"],"purpose":"exec"}`), 200, ""); len(handedOut(m)) != 0 {
		t.Fatal("a look was used by exec")
	}
	if look("infra/b2/app-key") != "b2-secret-value" {
		t.Fatal("a look at a secret outside its permissions was not shown")
	}
}

// Off (an upgraded install) changes nothing but the audit line, which names who
// would be refused; switching it on and off works at once.
func TestOffShowsWhoWouldBeRefused(t *testing.T) {
	e, sw := lookEnv(t, false)
	expect(t, e.do("GET", devGet, courierTok, ""), 200, "")
	expect(t, e.do("POST", "/v1/resolve", courierTok, devRefs+`}`), 200, "")
	expect(t, e.do("POST", "/v1/resolve", courierTok, devRefs+`,"purpose":"exec"}`), 200, "") // would go on working
	e.kind(t, "service")
	expect(t, e.do("GET", devGet, courierTok, ""), 200, "")
	m := expect(t, e.do("GET", "/v1/audit?would_refuse=true", adminTok, ""), 200, "")
	es := m["entries"].([]any)
	if len(es) != 2 || m["would_refuse_filter"] != true {
		t.Fatalf("%d entries, want the get and the plain resolve", len(es))
	}
	for _, en := range es {
		if en.(map[string]any)["agent"] != "courier" {
			t.Fatalf("entry %v", en)
		}
	}
	e.kind(t, "agent")
	for _, on := range []bool{true, false} {
		sw.Set(settings.UseWithoutSeeing, on)
		if got := e.do("GET", devGet, courierTok, "").Code == http.StatusForbidden; got != on {
			t.Fatalf("switched to %v, refused %v", on, got)
		}
	}
	e.srv.SetUseWithoutSeeing(true) // the config file asks for it
	expect(t, e.do("GET", devGet, courierTok, ""), http.StatusForbidden, CodeUseOrAsk)
}

// flipBackend runs flip while a value is being read.
type flipBackend struct {
	store.SecretBackend
	flip func()
}

// Get reads after flip ran.
func (b flipBackend) Get(path string) (*store.Secret, error) {
	b.flip()
	return b.SecretBackend.Get(path)
}

// List lists after flip ran.
func (b flipBackend) List(prefix string) ([]string, error) {
	b.flip()
	return b.SecretBackend.List(prefix)
}

// Switched on, or the reader recorded as an agent, while a value is being read:
// it is not handed out any more.
func TestChangedDuringARead(t *testing.T) {
	e, sw := lookEnv(t, false)
	e.addSessions(t)
	real := e.srv.backend
	for name, c := range map[string]struct{ before, during func() }{
		"switched on": {func() { sw.Set(settings.UseWithoutSeeing, false) }, func() { sw.Set(settings.UseWithoutSeeing, true) }},
		"relabelled":  {func() { sw.Set(settings.UseWithoutSeeing, true); e.kind(t, "person") }, func() { e.kind(t, "agent") }},
	} {
		c.before()
		tok := e.mintSession(t, "")
		for _, tok := range []string{courierTok, tok} {
			c.before()
			e.srv.backend = flipBackend{real, c.during}
			expect(t, e.do("GET", devGet, tok, ""), http.StatusForbidden, CodeUseOrAsk)
			c.before()
			if m := expect(t, e.do("POST", "/v1/resolve", tok, devRefs+`}`), 200, ""); len(handedOut(m)) != 0 {
				t.Fatalf("%s: resolve handed it out", name)
			}
			e.srv.backend = real
		}
	}
}

// An identity recorded as an agent can't make itself a person.
func TestAgentCannotChangeItsOwnKind(t *testing.T) {
	e, sw := lookEnv(t, true)
	if err := e.srv.acl.UpdateAgent("courier", courierTok, []acl.Permission{{Path: "*", Actions: []acl.Action{acl.ActionAdmin}}}); err != nil {
		t.Fatal(err)
	}
	e.kind(t, "agent")
	expect(t, e.do("PATCH", "/v1/agents/courier/identity", courierTok, `{"kind":"person"}`), http.StatusForbidden, "")
	expect(t, e.do("POST", "/v1/agents?force=true", courierTok, `{"name":"courier","token":"`+courierTok+`","kind":"service","permissions":[{"path":"*","actions":["admin"]}]}`), http.StatusForbidden, "")
	expect(t, e.do("GET", devGet, courierTok, ""), http.StatusForbidden, CodeUseOrAsk)
	// Nor by clearing it first, on either route, nor starting from none.
	for _, blank := range []string{"", "  "} {
		expect(t, e.do("PATCH", "/v1/agents/courier/identity", courierTok, `{"kind":"`+blank+`"}`), http.StatusForbidden, "")
		expect(t, e.do("POST", "/v1/agents?force=true", courierTok, `{"name":"courier","token":"`+courierTok+`","kind":"`+blank+`","permissions":[{"path":"*","actions":["admin"]}]}`), http.StatusForbidden, "")
	}
	e.kind(t, "")
	expect(t, e.do("PATCH", "/v1/agents/courier/identity", courierTok, `{"kind":"person"}`), http.StatusForbidden, "")
	expect(t, e.do("PATCH", "/v1/agents/courier/identity", courierTok, `{"who":"robin","kind":"build agent"}`), 200, "")
	expect(t, e.do("PATCH", "/v1/agents/courier/identity", adminTok, `{"kind":"person"}`), 200, "") // somebody else can
	expect(t, e.do("GET", devGet, courierTok, ""), 200, "")
	// Before it is switched on, an administrator nobody described yet can say
	// that it is a person: how an upgraded install gets ready.
	sw.Set(settings.UseWithoutSeeing, false)
	e.kind(t, "")
	expect(t, e.do("PATCH", "/v1/agents/courier/identity", courierTok, `{"kind":"person"}`), 200, "")
	e.kind(t, "agent")
	expect(t, e.do("PATCH", "/v1/agents/courier/identity", courierTok, `{"kind":"person"}`), http.StatusForbidden, "")
}

// Somebody else records an identity as an agent while its own update is under
// way: the update doesn't put "person" back over it.
func TestOwnKindCheckedWhenWritten(t *testing.T) {
	e, _ := lookEnv(t, true)
	if err := e.srv.acl.UpdateAgent("courier", courierTok, []acl.Permission{{Path: "*", Actions: []acl.Action{acl.ActionAdmin}}}); err != nil {
		t.Fatal(err)
	}
	e.kind(t, "person")
	e.srv.changes.mu.Lock() // a forced update waits here, logged in as a person
	done := make(chan *httptest.ResponseRecorder)
	go func() {
		done <- e.do("POST", "/v1/agents?force=true", courierTok, `{"name":"courier","token":"`+courierTok+`","kind":"person","permissions":[{"path":"*","actions":["admin"]}]}`)
	}()
	time.Sleep(100 * time.Millisecond)
	e.kind(t, "agent")
	e.srv.changes.mu.Unlock()
	expect(t, <-done, http.StatusForbidden, "")
	expect(t, e.do("GET", devGet, courierTok, ""), http.StatusForbidden, CodeUseOrAsk)

	// The label route: relabelled while the body is on its way.
	e.kind(t, "person")
	req := httptest.NewRequest("PATCH", "/v1/agents/courier/identity", &flipReader{Reader: strings.NewReader(`{"kind":"person"}`), flip: func() { e.kind(t, "agent") }})
	req.Header.Set("Authorization", "Bearer "+courierTok)
	w := httptest.NewRecorder()
	e.srv.ServeHTTP(w, req)
	expect(t, w, http.StatusForbidden, "")
	expect(t, e.do("GET", devGet, courierTok, ""), http.StatusForbidden, CodeUseOrAsk)
}

// flipReader runs flip before the first read.
type flipReader struct {
	*strings.Reader
	flip func()
}

// Read reads after flip ran once.
func (f *flipReader) Read(b []byte) (int, error) {
	if f.flip != nil {
		f.flip()
		f.flip = nil
	}
	return f.Reader.Read(b)
}
