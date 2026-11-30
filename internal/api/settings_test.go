package api

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/phoenixsec/phoenix/internal/audit"
	"github.com/phoenixsec/phoenix/internal/config"
	"github.com/phoenixsec/phoenix/internal/crypto"
	"github.com/phoenixsec/phoenix/internal/grant"
	"github.com/phoenixsec/phoenix/internal/machine"
	"github.com/phoenixsec/phoenix/internal/settings"
	"github.com/phoenixsec/phoenix/internal/store"
)

// switches gives the fixture a settings file.
func (e *grantEnv) switches(t *testing.T) *settings.Store {
	t.Helper()
	sw := settings.Open(filepath.Join(t.TempDir(), "dashboard-settings.json"))
	e.srv.SetSettings(sw, func() settings.List {
		return settings.Features(config.DefaultConfig(), sw, "/etc/phoenix/config.json")
	})
	return sw
}

// Access requests switched off works like enabled: false, at once, and undoes
// as quickly.
func TestRequestsSwitchedOff(t *testing.T) {
	e := newSSHEnv(t)
	e.set(func(s *config.AccessRequestsSettings) { s.DenyPaths = nil })
	sw := e.switches(t)
	e.approve(t, e.request(t, courierTok, "infra/b2/app-key"), "")
	waiting := e.request(t, courierTok, "infra/other")
	login := e.loginGrant(t, deployerTok, "build-1", "192.0.2.30")
	expect(t, e.sealedGet("infra/b2/app-key", courierTok), http.StatusOK, "")

	if err := sw.Set(settings.Requests, false); err != nil {
		t.Fatal(err)
	}
	expect(t, e.do("POST", "/v1/access-requests", courierTok, `{"paths":["infra/other"],"reason":"x"}`), http.StatusNotImplemented, CodeRequestsDisabled)
	expect(t, e.sealedGet("infra/b2/app-key", courierTok), http.StatusForbidden, CodeACLDenied)
	expect(t, e.do("POST", "/v1/access-requests/"+waiting+"/approve", approverTok, ""), http.StatusNotImplemented, CodeRequestsDisabled)
	if code, _ := e.sign(t, deployerTok, "build-1", "192.0.2.30"); code != http.StatusNotImplemented || e.windowOpen(t, "build-1", login) {
		t.Errorf("SSH: sign %d, window still open: %v", code, e.windowOpen(t, "build-1", login))
	}
	if w := e.do("GET", "/v1/whoami", courierTok, ""); !strings.Contains(w.Body.String(), `"enabled":false`) {
		t.Error("whoami says requests are on")
	}

	if err := sw.Set(settings.Requests, true); err != nil {
		t.Fatal(err)
	}
	expect(t, e.sealedGet("infra/b2/app-key", courierTok), http.StatusOK, "")
	// The switch never turns on what the config has off.
	e.set(func(s *config.AccessRequestsSettings) { s.Enabled = false })
	expect(t, e.sealedGet("infra/b2/app-key", courierTok), http.StatusForbidden, CodeACLDenied)
}

// switchingBackend runs during every Get, like a slow read that someone's
// change overtakes.
type switchingBackend struct {
	store.SecretBackend
	during func()
}

func (b switchingBackend) Get(path string) (*store.Secret, error) {
	s, err := b.SecretBackend.Get(path)
	b.during()
	return s, err
}

// missingBackend has no secrets.
type missingBackend struct{ store.SecretBackend }

func (missingBackend) Get(string) (*store.Secret, error) { return nil, store.ErrSecretNotFound }

// Requests already under way when access requests are switched off get nothing,
// spend nothing and file nothing.
func TestSwitchedOffDuringARequest(t *testing.T) {
	const path = "infra/b2/app-key"
	for name, body := range map[string]string{"time": "", "uses": `{"uses":2}`} {
		t.Run(name, func(t *testing.T) {
			e := newGrantEnv(t)
			sw := e.switches(t)
			gid := e.approve(t, e.request(t, courierTok, path), body)
			e.srv.backend = switchingBackend{e.srv.backend, func() { sw.Set(settings.Requests, false) }}
			expect(t, e.sealedGet(path, courierTok), http.StatusForbidden, CodeACLDenied)
			sw.Set(settings.Requests, true)
			for _, query := range []string{"", "-approved"} {
				w := e.do("POST", "/v1/resolve"+query, courierTok, `{"refs":["phoenix://`+path+`","phoenix://dev/db"]}`, "X-Phoenix-Seal-Key: "+e.sealPub)
				if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"error_codes":{`) || strings.Count(w.Body.String(), `"ciphertext"`) > 1 {
					t.Errorf("resolve%s: %d", query, w.Code)
				}
				sw.Set(settings.Requests, true)
			}
			// Nor does a dry run tell whether the secret is there.
			off := func() { sw.Set(settings.Requests, false) }
			for _, backend := range []store.SecretBackend{e.srv.backend, switchingBackend{missingBackend{e.srv.backend}, off}} {
				e.srv.backend = backend
				for _, query := range []string{"", "-approved"} {
					w := e.do("POST", "/v1/resolve"+query+"?dry_run=true", courierTok, `{"refs":["phoenix://`+path+`"]}`, "X-Phoenix-Seal-Key: "+e.sealPub)
					if !strings.Contains(w.Body.String(), CodeACLDenied) || strings.Contains(w.Body.String(), `"ok"`) {
						t.Errorf("dry run%s: %d", query, w.Code)
					}
					sw.Set(settings.Requests, true)
				}
			}
			if body != "" && e.left(t, gid, path) != 2 {
				t.Error("a use was spent")
			}
		})
	}

	e := newGrantEnv(t)
	sw := e.switches(t)
	info := &authInfo{Agent: "courier"}
	g := &grant.Grant{ID: "gnt_x"}
	sw.Set(settings.Requests, false)
	if got := e.srv.useGrants(info, "ip", "read_value", []string{"a", "b"}, []*grant.Grant{g, nil}, false); got[0] != reasonRequestsOff || got[1] != "" {
		t.Errorf("useGrants: %v; a path the ACL allows must not be touched", got)
	}
	if _, _, _, off, _ := e.srv.createRequest(grant.CreateInput{}); off == "" {
		t.Error("a request was filed")
	}
}

// Always switched off: the answer is refused, what is on Always still works.
func TestAlwaysSwitchedOff(t *testing.T) {
	e := newGrantEnv(t)
	sw := e.switches(t)
	id := e.request(t, courierTok, "infra/b2/app-key")
	sw.Set(settings.Always, false)
	_, _, err := e.srv.ApproveAccessRequestAs(id, "dashboard@x", "x", grant.Approval{Always: true})
	var ae *ApprovalError
	if !errors.As(err, &ae) || ae.Code != CodeAlwaysNotAllowed {
		t.Errorf("err = %v", err)
	}
	if rq, _ := e.store.GetRequest(id); rq.Status != grant.StatusPending {
		t.Errorf("request is %s", rq.Status)
	}
	if _, _, err := e.srv.ApproveAccessRequestAs(id, "dashboard@x", "x", grant.Approval{Uses: 1}); err != nil {
		t.Errorf("once: %v", err)
	}
}

// Request alerts have a switch; the server sends an alert about a settings
// change whenever the dashboard asks (which honours their own switch).
func TestAlertSwitches(t *testing.T) {
	e := newGrantEnv(t)
	sw := e.switches(t)
	ts, hits := fakeNtfy(t, http.StatusOK)
	e.set(func(s *config.AccessRequestsSettings) {
		s.NotifyURL, s.NotifyDashboardURL = ts.URL+"/fake", "https://phoenix.example.net/"
	})
	e.request(t, courierTok, "infra/other")
	waitHit(t, hits)
	for _, x := range []settings.Switch{settings.RequestAlerts, settings.RevealAlerts, settings.Requests} {
		sw.Set(x, false)
	}
	sw.Set(settings.Requests, true)
	e.request(t, courierTok, "infra/b2/app-key")
	expectNoHit(t, hits)

	sw.Set(settings.Requests, false)
	c := settings.Change{Text: "Always as an answer was turned off in the dashboard.", Login: "login1", Device: "Chrome\non Android", IP: "192.0.2.7"}
	if err := e.srv.NotifySetting(c); err != nil {
		t.Fatal(err)
	}
	h := waitHit(t, hits)
	for _, want := range []string{c.Text, "Device: Chromeon Android\n", "Address: 192.0.2.7\n", "Login: login1\n", "https://phoenix.example.net/dashboard/settings"} {
		if !strings.Contains(h.body, want) {
			t.Errorf("body lacks %q", want)
		}
	}
	if p := h.header.Get("Priority"); p != "" {
		t.Errorf("a setting change waits for nobody, so Priority = %q", p)
	}
	bad, _ := fakeNtfy(t, http.StatusInternalServerError)
	e.set(func(s *config.AccessRequestsSettings) { s.NotifyURL = bad.URL })
	if e.srv.NotifySetting(c) == nil {
		t.Error("a failed alert looks sent")
	}
}

// Admins get the list from /v1/status; nobody else does.
func TestStatusListsSettings(t *testing.T) {
	e := newGrantEnv(t)
	sw := e.switches(t)
	sw.Set(settings.LocalService, false)
	if w := e.do("GET", "/v1/status", adminTok, ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"name":"Local service"`) || !strings.Contains(w.Body.String(), settings.FromPage) {
		t.Errorf("admin: %d", w.Code)
	}
	if w := e.do("GET", "/v1/status", courierTok, ""); w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), "Local service") {
		t.Errorf("agent: %d", w.Code)
	}
}

// The switches that only make things safer, and the ones for what agents use
// besides access requests, act at once and undo.
func TestMoreSwitches(t *testing.T) {
	e := newSSHEnv(t)
	e.set(func(s *config.AccessRequestsSettings) {
		s.DenyPaths, s.RequireSealed, s.BindSourceIP = nil, false, false
	})
	sw := e.switches(t)

	// Protections the config leaves off apply to answers given from then on.
	sw.Set(settings.SealedOnly, true)
	sw.Set(settings.SameMachine, true)
	gid := e.approve(t, e.request(t, courierTok, "infra/b2/app-key"), "")
	if g, _ := e.store.GetGrant(gid); !g.SealedOnly || g.BoundSourceIP == "" {
		t.Errorf("sealed %v, bound %q", g.SealedOnly, g.BoundSourceIP)
	}
	sw.Set(settings.SealedOnly, false)
	sw.Set(settings.SameMachine, false)
	gid = e.approve(t, e.request(t, courierTok, "infra/other"), "")
	if g, _ := e.store.GetGrant(gid); g.SealedOnly || g.BoundSourceIP != "" {
		t.Error("the protection stayed after it was switched off")
	}

	// Answering from the command line.
	sw.Set(settings.CLIApprovers, false)
	waiting := e.request(t, courierTok, "infra/b2/app-key")
	expect(t, e.do("POST", "/v1/access-requests/"+waiting+"/approve", approverTok, ""), http.StatusForbidden, CodeApproverRequired)
	sw.Set(settings.CLIApprovers, true)
	e.approve(t, waiting, "")

	// SSH logins: nothing signed, every open login told no, the machine list empty.
	const ip = "192.0.2.30"
	login := e.loginGrant(t, deployerTok, "build-1", ip)
	sw.Set(settings.SSHLogins, false)
	if code, _ := e.sign(t, deployerTok, "build-1", ip); code == http.StatusOK || e.windowOpen(t, "build-1", login) || e.machines(t, deployerTok, ip)["enabled"] != false {
		t.Errorf("SSH switched off: sign %d", code)
	}
	sw.Set(settings.SSHLogins, true)
	if code, _ := e.sign(t, deployerTok, "build-1", ip); code != http.StatusOK || !e.windowOpen(t, "build-1", login) {
		t.Errorf("SSH on again: sign %d", code)
	}

	// Agent sessions: no new ones, and the ones out there stop until switched on.
	e.addSessions(t)
	tok := e.mintSession(t, "")
	sw.Set(settings.Sessions, false)
	expect(t, e.do("GET", "/v1/whoami", tok, ""), http.StatusUnauthorized, CodeSessionsOff)
	if w := e.do("POST", "/v1/session/mint", courierTok, `{"role":"wide"}`); w.Code != http.StatusNotImplemented {
		t.Errorf("mint while off: %d", w.Code)
	}
	sw.Set(settings.Sessions, true)
	expect(t, e.do("GET", "/v1/whoami", tok, ""), http.StatusOK, "")
}

// The secret names and the link can be taken out of request alerts.
func TestAlertContentSwitches(t *testing.T) {
	e := newGrantEnv(t)
	sw := e.switches(t)
	ts, hits := fakeNtfy(t, http.StatusOK)
	e.set(func(s *config.AccessRequestsSettings) {
		s.NotifyURL, s.NotifyIncludePaths, s.NotifyDashboardURL = ts.URL+"/fake", true, "https://phoenix.example.net"
	})
	e.request(t, courierTok, "infra/other")
	if h := waitHit(t, hits); !strings.Contains(h.body, "infra/other") || h.header.Get("Click") == "" {
		t.Error("names and link missing while on")
	}
	sw.Set(settings.AlertNames, false)
	sw.Set(settings.AlertLink, false)
	e.request(t, courierTok, "infra/b2/app-key")
	if h := waitHit(t, hits); strings.Contains(h.body, "infra/b2") || h.header.Get("Click") != "" || strings.Contains(h.body, "phoenix.example.net") {
		t.Error("names or link sent while switched off")
	}
}

// Switched off, the local service gets nothing, from any machine.
func TestLocalServiceSwitchedOff(t *testing.T) {
	e := newMachineEnv(t, false)
	sw := settings.Open(filepath.Join(t.TempDir(), "s.json"))
	e.srv.SetSettings(sw, nil)
	e.want(e.resolve("test/a"), 200, "")
	sw.Set(settings.LocalService, false)
	e.want(e.resolve("test/a"), http.StatusServiceUnavailable, CodeLocalServiceOff)
	sw.Set(settings.LocalService, true)
	e.want(e.resolve("test/a"), 200, "")
}

// Switched off before a machine asks, the refusal still has one audit line,
// naming the machine: the switch is checked after the key and address.
func TestLocalServiceSwitchedOffIsAudited(t *testing.T) {
	e := newMachineEnv(t, false)
	sw := settings.Open(filepath.Join(t.TempDir(), "s.json"))
	e.srv.SetSettings(sw, nil)
	sw.Set(settings.LocalService, false)
	before := e.auditCount()
	a := e.resolve("test/a")
	e.want(a, http.StatusServiceUnavailable, CodeLocalServiceOff)
	ref, _ := a.json()["ref"].(string)
	if ref == "" {
		t.Fatal("the answer names no audit line")
	}
	var found []audit.Entry
	for _, l := range e.lines(audit.QueryOptions{})[before:] {
		if l.Reason == CodeLocalServiceOff {
			found = append(found, l)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d lines", len(found))
	}
	if l := found[0]; l.Metadata["ref"] != ref || l.Metadata["machine"] != e.id || l.Caller.Host != "nas" {
		t.Errorf("line %+v", l)
	}
}

// Switched off, a key or address that fails is answered as when on; a machine
// whose key and address check out gets LOCAL_SERVICE_OFF and one audit line,
// a pending one on its config from its enrolment address too.
func TestLocalServiceOffAfterKeyAndAddress(t *testing.T) {
	e := newMachineEnv(t, false)
	sw := settings.Open(filepath.Join(t.TempDir(), "s.json"))
	e.srv.SetSettings(sw, nil)
	add, err := e.store.Add("box", false)
	if err != nil {
		t.Fatal(err)
	}
	pending := machine.NewKey()
	if _, err := e.store.Enroll(add.Code, crypto.HashToken(pending), "box", localAddr); err != nil {
		t.Fatal(err)
	}
	sw.Set(settings.LocalService, false)
	as := func(id, key string) http.Header {
		h := e.headers("")
		h.Set("Authorization", "PhoenixMachine "+id+":"+key)
		return h
	}
	for _, c := range []struct {
		name   string
		h      http.Header
		code   int
		denial string
	}{
		{"wrong key", as(e.id, machine.NewKey()), http.StatusUnauthorized, CodeMachineUnknown},
		{"active", as(e.id, e.key), http.StatusServiceUnavailable, CodeLocalServiceOff},
		{"pending from its enrolment address", as(add.ID, pending), http.StatusServiceUnavailable, CodeLocalServiceOff},
	} {
		e.srv.machineRL = newRateLimiter()
		n := e.auditCount()
		a := e.send("GET", "/v1/machine/config", c.h, "")
		e.want(a, c.code, c.denial)
		lines := e.lines(audit.QueryOptions{})
		if got := e.auditCount() - n; got != 1 || lines[len(lines)-1].Metadata["ref"] != a.json()["ref"] {
			t.Errorf("%s: %d audit lines, last %+v", c.name, got, lines[len(lines)-1])
		}
	}
}

// A request already under way meets the switch at its last step.
func TestSwitchesReachRequestsUnderWay(t *testing.T) {
	e := newSSHEnv(t)
	e.set(func(s *config.AccessRequestsSettings) { s.DenyPaths = nil })
	sw := e.switches(t)

	// An API approver taken off the list between logging in and the answer.
	id := e.request(t, courierTok, "infra/b2/app-key")
	sw.Set(settings.CLIApprovers, false)
	_, _, err := e.srv.approveRequest(id, "approver", "192.0.2.1", true, grant.Labels{}, grant.Approval{}, func([]string, string) {})
	var ae *ApprovalError
	if !errors.As(err, &ae) || ae.Code != CodeApproverRequired {
		t.Errorf("approve: %v", err)
	}
	if err := e.srv.asApprover(&authInfo{Agent: "approver"}, func() error { return nil }); !errors.Is(err, errNoLongerApprover) {
		t.Errorf("deny or revoke: %v", err)
	}
	if rq, _ := e.store.GetRequest(id); rq.Status != grant.StatusPending {
		t.Errorf("request %s", rq.Status)
	}
	sw.Set(settings.CLIApprovers, true)

	// A session read, and a grant-backed read of a missing secret, during the switch.
	e.addSessions(t)
	tok := e.mintSession(t, "")
	plain := e.srv.backend
	e.srv.backend = switchingBackend{plain, func() { sw.Set(settings.Sessions, false) }}
	if w := e.do("GET", "/v1/secrets/dev/db", tok, ""); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), CodeSessionsOff) || strings.Contains(w.Body.String(), "dev-db-value") {
		t.Errorf("session read: %d %s", w.Code, failBody(w.Body.String()))
	}
	sw.Set(settings.Sessions, true)
	e.approve(t, e.request(t, courierTok, "infra/gone"), "")
	e.srv.backend = switchingBackend{missingBackend{plain}, func() { sw.Set(settings.Requests, false) }}
	expect(t, e.sealedGet("infra/gone", courierTok), http.StatusForbidden, CodeACLDenied)
	sw.Set(settings.Requests, true)
	e.srv.backend = plain

	// Alerts go out as the switches stood when the request was filed.
	sw.Set(settings.AlertNames, false)
	_, created, alert, off, err := e.srv.createRequest(grant.CreateInput{Agent: "courier", Paths: []string{"infra/other"}, Action: grant.ActionReadValue, Reason: "x",
		SourceIP: "10.0.0.5", AuthMethod: grant.AuthBearer, CredentialFP: grant.BearerFingerprint(crypto.HashToken(courierTok))})
	if err != nil || !created || off != "" || alert.NotifyIncludePaths {
		t.Errorf("create: %v %v %q names %v", err, created, off, alert.NotifyIncludePaths)
	}

	// SSH switched off: no login request, and no certificate use.
	sw.Set(settings.SSHLogins, false)
	if _, _, _, off, _ := e.srv.createRequest(grant.CreateInput{Action: grant.ActionSSHLogin, Paths: []string{"ssh/build-1"}}); off != reasonSSHOff {
		t.Error("an SSH request was filed")
	}
	g := &grant.Grant{ID: "gnt_x", MaxUses: 1}
	if r := e.srv.useGrants(&authInfo{Agent: "deployer"}, "ip", grant.ActionSSHLogin, []string{"ssh/build-1"}, []*grant.Grant{g}, false); r[0] != reasonSSHOff {
		t.Errorf("use: %v", r)
	}
}

// Any read by a session or a local service that is switched off while it runs
// gets the refusal in place of its answer; a write already made is answered.
func TestLastCheckBeforeTheAnswer(t *testing.T) {
	e := newGrantEnv(t)
	sw := e.switches(t)
	e.addSessions(t)
	tok := e.mintSession(t, "")
	e.srv.backend = switchingBackend{e.srv.backend, func() { sw.Set(settings.Sessions, false) }}
	for _, c := range [][3]string{{"GET", "/v1/secrets/dev/db", ""}, {"POST", "/v1/resolve", `{"refs":["phoenix://dev/db"]}`}, {"POST", "/v1/resolve?dry_run=true", `{"refs":["phoenix://dev/db"]}`}} {
		sw.Set(settings.Sessions, true)
		w := e.do(c[0], c[1], tok, c[2])
		if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), CodeSessionsOff) || strings.Contains(w.Body.String(), "dev-db-value") || strings.Contains(w.Body.String(), `"ok"`) {
			t.Errorf("%s %s: %d %s", c[0], c[1], w.Code, failBody(w.Body.String()))
		}
	}
	// A read that never touches the backend: the answer is still checked.
	sw.Set(settings.Sessions, true)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/v1/whoami", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	req = withRequestCaller(req)
	cw := e.srv.lastCheck(rec, req)
	if _, err := e.srv.authenticateInfo(req); err != nil {
		t.Fatal(err)
	}
	sw.Set(settings.Sessions, false)
	cw.WriteHeader(http.StatusOK)
	cw.Write([]byte(`{"role":"wide"}`))
	if rec.Code != http.StatusUnauthorized || strings.Contains(rec.Body.String(), "wide") {
		t.Errorf("whoami: %d %s", rec.Code, rec.Body.String())
	}
}

// A machine's read switched off after the gate let it in gets the gate's own
// refusal, which the local service recognizes.
func TestLocalServiceSwitchedOffAfterTheGate(t *testing.T) {
	e := newMachineEnv(t, false)
	sw := settings.Open(filepath.Join(t.TempDir(), "s.json"))
	e.srv.SetSettings(sw, nil)
	e.srv.afterMachineAuth = func() { sw.Set(settings.LocalService, false) }
	a := e.resolve("test/a")
	e.want(a, http.StatusServiceUnavailable, CodeLocalServiceOff)
	if a.hdr.Get(machineDenialHeader) == "" || strings.Contains(a.body, "synthetic-value") {
		t.Error("not the gate's refusal, or the value went out")
	}
}

// An error answer is replaced too: "no such session" and "not yours" differ.
func TestLastCheckCoversErrors(t *testing.T) {
	e := newGrantEnv(t)
	sw := e.switches(t)
	e.addSessions(t)
	tok := e.mintSession(t, "")
	rec := httptest.NewRecorder()
	req := withRequestCaller(httptest.NewRequest("GET", "/v1/sessions/sess_nope", nil))
	req.Header.Set("Authorization", "Bearer "+tok)
	cw := e.srv.lastCheck(rec, req)
	if _, err := e.srv.authenticateInfo(req); err != nil {
		t.Fatal(err)
	}
	sw.Set(settings.Sessions, false)
	jsonError(cw, "session not found", http.StatusNotFound)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), CodeSessionsOff) {
		t.Errorf("%d %s", rec.Code, rec.Body.String())
	}
}

// The refusal looks the same whatever the swallowed answer was, and a refusal
// already written goes out once, with the session's own id in the audit line.
func TestRefusalIsAlwaysTheSame(t *testing.T) {
	e := newGrantEnv(t)
	sw := e.switches(t)
	e.addSessions(t)
	tok := e.mintSession(t, "")
	answer := func(status int, hdr map[string]string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := withRequestCaller(httptest.NewRequest("GET", "/v1/secrets/dev/db", nil))
		req.Header.Set("Authorization", "Bearer "+tok)
		cw := e.srv.lastCheck(rec, req)
		if _, err := e.srv.authenticateInfo(req); err != nil {
			t.Fatal(err)
		}
		sw.Set(settings.Sessions, false)
		for k, v := range hdr {
			cw.Header().Set(k, v)
		}
		cw.WriteHeader(status)
		sw.Set(settings.Sessions, true)
		return rec
	}
	a, b := answer(200, map[string]string{"Cache-Control": "no-store", "Allow": "GET"}), answer(404, nil)
	// ... and the refusal written straight away looks the same too.
	c := httptest.NewRecorder()
	c.Header().Set("Allow", "GET")
	handleAuthError(c, &sessionAuthError{code: CodeSessionsOff, err: errSessionsOff})
	if a.Code != b.Code || a.Body.String() != b.Body.String() || fmt.Sprint(a.Header()) != fmt.Sprint(b.Header()) || fmt.Sprint(c.Header()) != fmt.Sprint(a.Header()) {
		t.Errorf("%d %v\n%d %v\n%v", a.Code, a.Header(), b.Code, b.Header(), c.Header())
	}

	// Switched off during the read: one denial line, with this session's id.
	sid := ""
	for _, ss := range e.srv.sessions.List() {
		sid = ss.ID
	}
	e.srv.backend = switchingBackend{e.srv.backend, func() { sw.Set(settings.Sessions, false) }}
	before := len(readAudit(t, e))
	e.do("GET", "/v1/secrets/dev/db", tok, "")
	added := readAudit(t, e)[before:]
	if n := strings.Count(added, `"reason":"SESSIONS_OFF"`); n != 1 || sid == "" || !strings.Contains(added, `"session_id":"`+sid+`"`) {
		t.Errorf("%d denial lines: %s", n, added)
	}
}

// readAudit is the server's audit log so far.
func readAudit(t *testing.T, e *grantEnv) string {
	t.Helper()
	b, err := os.ReadFile(e.srv.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Paused on the Settings page, a request with another seal key is still noted
// on the one that waits, so the approver sees it once requests are back.
func TestPausedRequestsStillNoteAKey(t *testing.T) {
	e := newKeyEnv(t)
	sw := e.switches(t)
	id := e.ask(t, e.sealPub, "infra/other")
	sw.Set(settings.Requests, false)
	expect(t, e.do("POST", "/v1/access-requests", freshTok, askBody(otherKey(), "infra/other"), "RemoteAddr: 10.0.0.66"), http.StatusNotImplemented, CodeRequestsDisabled)
	// The answer is the pause, whatever else is wrong with the request.
	expect(t, e.do("POST", "/v1/access-requests", freshTok, `{"paths":["infra/b2/app-key"],"reason":"x"}`), http.StatusNotImplemented, CodeRequestsDisabled)
	expect(t, e.do("POST", "/v1/access-requests", freshTok, `{"paths":["bad path*"],"reason":"x"}`), http.StatusNotImplemented, CodeRequestsDisabled)
	sw.Set(settings.Requests, true)
	if v := expect(t, e.do("GET", "/v1/access-requests/"+id, approverTok, ""), http.StatusOK, ""); v["other_key_refused_from"] != "10.0.0.66" {
		t.Errorf("not noted: %v", v)
	}

	// With a key registered: another key is noted on a waiting request that
	// brought none; the registered key itself is noted on nothing.
	e = newKeyEnv(t)
	sw = e.switches(t)
	registered := otherKey()
	if err := e.srv.acl.SetAgentSealKey("fresh", registered); err != nil {
		t.Fatal(err)
	}
	keyless := expect(t, e.do("POST", "/v1/access-requests", freshTok, `{"paths":["infra/other"],"reason":"x"}`), http.StatusCreated, "")["id"].(string)
	sw.Set(settings.Requests, false)
	expect(t, e.do("POST", "/v1/access-requests", freshTok, askBody(registered, "infra/b2/app-key"), "RemoteAddr: 10.0.0.77"), http.StatusNotImplemented, CodeRequestsDisabled)
	if v := expect(t, e.do("GET", "/v1/access-requests/"+keyless, approverTok, ""), http.StatusOK, ""); v["other_key_refused_from"] != nil {
		t.Errorf("the registered key was noted: %v", v)
	}
	expect(t, e.do("POST", "/v1/access-requests", freshTok, askBody(e.sealPub, "infra/b2/app-key"), "RemoteAddr: 10.0.0.66"), http.StatusNotImplemented, CodeRequestsDisabled)
	sw.Set(settings.Requests, true)
	if v := expect(t, e.do("GET", "/v1/access-requests/"+keyless, approverTok, ""), http.StatusOK, ""); v["other_key_refused_from"] != "10.0.0.66" {
		t.Errorf("another key not noted: %v", v)
	}

	// A request that brought key A waits; then B is registered. B itself, sent
	// during a pause for another path, is not a competing key.
	e = newKeyEnv(t)
	sw = e.switches(t)
	waiting := e.ask(t, e.sealPub, "infra/other")
	b := otherKey()
	if err := e.srv.acl.SetAgentSealKey("fresh", b); err != nil {
		t.Fatal(err)
	}
	sw.Set(settings.Requests, false)
	expect(t, e.do("POST", "/v1/access-requests", freshTok, askBody(b, "infra/b2/app-key"), "RemoteAddr: 10.0.0.88"), http.StatusNotImplemented, CodeRequestsDisabled)
	sw.Set(settings.Requests, true)
	if v := expect(t, e.do("GET", "/v1/access-requests/"+waiting, approverTok, ""), http.StatusOK, ""); v["other_key_refused_from"] != nil {
		t.Errorf("the registered key was noted: %v", v)
	}
}

// A machine refused after the gate: one audit line, the one the answer names.
func TestOneLineForALateMachineRefusal(t *testing.T) {
	e := newMachineEnv(t, false)
	sw := settings.Open(filepath.Join(t.TempDir(), "s.json"))
	e.srv.SetSettings(sw, nil)
	before := e.auditCount()
	e.srv.afterMachineAuth = func() { sw.Set(settings.LocalService, false) }
	a := e.resolve("test/a")
	ref, _ := a.json()["ref"].(string)
	if ref == "" {
		t.Fatal("the answer names no audit line")
	}
	lines := 0
	for _, l := range e.lines(audit.QueryOptions{})[before:] {
		if l.Reason == CodeLocalServiceOff {
			lines++
			if l.Metadata["ref"] != ref {
				t.Errorf("ref %q, answer %q", l.Metadata["ref"], ref)
			}
		}
	}
	if lines != 1 {
		t.Errorf("%d lines", lines)
	}
}
