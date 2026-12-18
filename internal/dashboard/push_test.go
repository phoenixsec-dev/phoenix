package dashboard

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/phoenixsec/phoenix/internal/change"
	"github.com/phoenixsec/phoenix/internal/config"
	"github.com/phoenixsec/phoenix/internal/webpush"
)

// pushEnv adds an isolated sender without any real subscription or provider.
func pushEnv(t *testing.T) *settingsEnv {
	t.Helper()
	e := newSettingsEnv(t, nil)
	s, err := webpush.Open(filepath.Join(t.TempDir(), "push.json"))
	if err != nil {
		t.Fatal(err)
	}
	s.Close() // No worker can make network calls.
	e.h.deps.Push = s
	return e
}

// TestPushGuards tests the dashboard boundary including a spoofed proxy header.
func TestPushGuards(t *testing.T) {
	e := pushEnv(t)
	const path = "/dashboard/push/setup"
	const host = "https://example.org"
	form := url.Values{"_csrf": {e.csrf}, "contact": {"ops@example.org"}}
	for _, r := range []*httptest.ResponseRecorder{
		e.do("POST", path, form, "Origin", host, "X-Forwarded-Proto", "https"),
		e.do("POST", host+path, form, "Origin", "https://other.example.org", "Sec-Fetch-Site", "same-origin"),
		e.do("POST", host+path, nil, "Origin", host),
	} {
		if r.Code != 403 {
			t.Fatal("untrusted setup accepted")
		}
	}
	e.age(10 * time.Minute)
	if w := e.do("POST", host+path, form, "Origin", host); w.Code != 401 {
		t.Fatal("missing recent password")
	}
	e.h.deps.PushDisabled = true
	if w := e.do("POST", host+path, form, "Origin", host); w.Code != 403 {
		t.Fatal("operator disable bypassed")
	}
}

// TestPushLifecycle runs setup, enrollment and remote removal without exposing capabilities.
func TestPushLifecycle(t *testing.T) {
	e := pushEnv(t)
	const host = "https://example.org"
	post := func(op string, v url.Values) string {
		v.Set("_csrf", e.csrf)
		w := e.do("POST", host+"/dashboard/push/"+op, v, "Origin", host)
		if w.Code != 200 {
			t.Fatalf("%s returned %d", op, w.Code)
		}
		return w.Body.String()
	}
	post("setup", url.Values{"contact": {"ops@example.org"}})
	var view webpush.View
	if json.Unmarshal([]byte(post("status", url.Values{})), &view) != nil || view.Public == "" {
		t.Fatal("no public key")
	}
	key, _ := ecdh.P256().GenerateKey(rand.Reader)
	auth := make([]byte, 16)
	rand.Read(auth)
	fields := url.Values{"name": {"Phone"}, "requests": {"true"}, "revision": {view.Revision}, "endpoint": {"https://web.push.apple.com/" + rand.Text()}, "auth": {base64.RawURLEncoding.EncodeToString(auth)}, "p256dh": {base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())}}
	post("enroll", fields)
	result := post("status", fields)
	if json.Unmarshal([]byte(result), &view) != nil || view.Current == "" || len(view.Devices) != 1 || view.Devices[0].Details || view.Devices[0].Security {
		t.Fatal("unexpected preferences")
	}
	post("remove", url.Values{"id": {view.Current}, "revision": {view.Revision}})
	if !strings.Contains(e.audit.String(), "dashboard.push.remove") || e.h.deps.Push.Enabled(true) {
		t.Fatal("removal failed")
	}
	for _, k := range []string{"endpoint", "auth", "p256dh"} {
		if strings.Contains(result+e.audit.String(), fields.Get(k)) {
			t.Fatal("subscription leaked")
		}
	}
}

// TestPushTapBound proves changing the contact invalidates even a good tap.
func TestPushTapBound(t *testing.T) {
	e := pushEnv(t)
	p := withPasskeys(t, e.secretsEnv)
	k := p.firstPasskey(t)
	const host = "https://example.com"
	k.Origin = host
	p.h.pk.rp.Origin = host
	setup := func(v url.Values) *httptest.ResponseRecorder {
		v.Set("_csrf", p.csrf)
		return p.do("POST", host+"/dashboard/push/setup", v, "Origin", host)
	}
	for _, changeContact := range []bool{true, false} {
		v := url.Values{"contact": {"ops@example.org"}, "pk_options": {"1"}}
		ch := challenge(t, setup(v))
		v.Del("pk_options")
		for name, value := range k.Get(ch, "pk_") {
			v.Set(name, value)
		}
		if changeContact {
			v.Set("contact", "other@example.org")
		}
		if w := setup(v); (w.Code == 200) == changeContact {
			t.Fatalf("wrong tap outcome: %d", w.Code)
		}
	}
}

// TestPushChangeLanding checks a real permission request, sign-in, separate
// verification and a stale alert while a second request is still pending.
func TestPushChangeLanding(t *testing.T) {
	e := newAccessEnv(t)
	st, err := change.Open(filepath.Join(t.TempDir(), "changes.json"))
	if err != nil {
		t.Fatal(err)
	}
	e.srv.SetChanges(st, config.PermissionChangesConfig{})
	e.h.deps.Changes = e.srv
	var target string
	for _, name := range []string{"first", "second"} {
		rq, err := st.Ask(change.Proposal{Kind: change.Permissions, Target: name, Before: json.RawMessage("[]"), After: json.RawMessage("[]")}, "courier", "", "", "", "")
		if err != nil {
			t.Fatal(err)
		}
		if target == "" {
			target = rq.ID
		}
	}
	path := requestsPage + "/" + target
	if safeNext(path) != path || safeNext(path+"/answer") != "" {
		t.Fatal("bad change destination")
	}
	p := withPasskeys(t, &secretsEnv{h: e.h, cookie: e.cookie, csrf: e.csrf})
	k := p.firstPasskey(t)
	p.cookie = nil
	w := p.do("GET", path, nil)
	if !strings.Contains(w.Header().Get("Location"), url.QueryEscape(path)) {
		t.Fatal("lost target")
	}
	ch := challenge(t, p.do("POST", "/dashboard/login/passkey/options", nil))
	w = p.form("/dashboard/login/passkey", k.Get(ch, ""), "next", path)
	if w.Code != 200 || !strings.Contains(w.Body.String(), path) {
		t.Fatal("lost destination on sign in")
	}
	p.newCookie(t, w)
	p.csrf = csrfFromCookie(t, p.h, p.cookie)
	page := p.do("GET", path, nil).Body.String()
	if !strings.Contains(page, `data-focus="`+target+`"`) || !strings.Contains(page, `data-request="`+target+`"`) || strings.Contains(page, "data-focus-missing") {
		t.Fatal("missing focus")
	}
	if w := p.post(requestsPage+"/changes/"+target+"/answer", "choice", "yes"); w.Code != 401 {
		t.Fatal("unlock allowed approval")
	}
	if _, err = st.Decide(target, change.Decision{Status: change.Denied, By: "owner"}); err != nil {
		t.Fatal(err)
	}
	page = p.do("GET", path, nil).Body.String()
	if !strings.Contains(page, "rq-ended-focus") || strings.Contains(page, `data-request="`+target+`"`) {
		t.Fatal("stale alert actionable")
	}
}
