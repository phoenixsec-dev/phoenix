package api

import (
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/phoenixsec/phoenix/internal/config"
	"github.com/phoenixsec/phoenix/internal/grant"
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
	if _, _, on, _ := e.srv.createRequest(grant.CreateInput{}); on {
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

// Request alerts have a switch; alerts about a settings change have none.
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
	sw.Set(settings.Always, false)
	if w := e.do("GET", "/v1/status", adminTok, ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"name":"Always as an answer"`) || !strings.Contains(w.Body.String(), settings.FromPage) {
		t.Errorf("admin: %d", w.Code)
	}
	if w := e.do("GET", "/v1/status", courierTok, ""); w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), "Always") {
		t.Errorf("agent: %d", w.Code)
	}
}
