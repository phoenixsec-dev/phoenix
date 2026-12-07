package dashboard

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/phoenixsec/phoenix/internal/audit"
	"github.com/phoenixsec/phoenix/internal/config"
	"github.com/phoenixsec/phoenix/internal/passkey"
	"github.com/phoenixsec/phoenix/internal/passkey/passkeytest"
	"github.com/phoenixsec/phoenix/internal/settings"
)

// The tests run the dashboard at http://example.com, the address httptest
// uses, as if passkey_origin said so.

// pkEnv is a test dashboard with passkeys set up and its pings recorded.
type pkEnv struct {
	*secretsEnv
	dir    string
	notify *fakeNotifier
}

// withPasskeys turns passkeys on for e, with no passkey added yet.
func withPasskeys(t *testing.T, e *secretsEnv) *pkEnv {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil { // the data folder is the server's own
		t.Fatal(err)
	}
	p := &pkEnv{secretsEnv: e, dir: dir, notify: &fakeNotifier{}}
	e.h.deps.Notify = p.notify
	e.h.deps.Settings = settings.Open(filepath.Join(dir, "dashboard-settings.json"))
	e.h.deps.PasskeyPath = filepath.Join(dir, "dashboard-passkeys.json")
	e.h.deps.PasskeyCodePath = filepath.Join(dir, "dashboard-passkey-code.json")
	st, err := passkey.OpenStore(e.h.deps.PasskeyPath)
	if err != nil {
		t.Fatal(err)
	}
	e.h.pk.rp = &passkey.RP{ID: "example.com", Origin: "http://example.com", UserID: passkeyUserID}
	e.h.pk.store, e.h.pk.codePath = st, e.h.deps.PasskeyCodePath
	e.h.pkFallback = true
	return p
}

// form posts fields, an object of extra fields after them.
func (p *pkEnv) form(path string, extra map[string]string, fields ...string) *httptest.ResponseRecorder {
	form := url.Values{"_csrf": {p.csrf}}
	for i := 0; i+1 < len(fields); i += 2 {
		form.Set(fields[i], fields[i+1])
	}
	for k, v := range extra {
		form.Set(k, v)
	}
	return p.do("POST", path, form)
}

// challenge reads the challenge out of an options answer.
func challenge(t *testing.T, w *httptest.ResponseRecorder) []byte {
	t.Helper()
	var o struct{ Challenge string }
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &o) != nil || o.Challenge == "" {
		t.Fatalf("options: %d %s", w.Code, w.Body)
	}
	ch, _ := b64.DecodeString(o.Challenge)
	return ch
}

// code makes a one-time code as phoenix-server --passkey-code would.
func (p *pkEnv) code(t *testing.T) string {
	t.Helper()
	c, err := passkey.MakeCode(p.h.pk.codePath, "root", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// add adds a passkey: with the code when code is set, else with a tap of by.
func (p *pkEnv) add(t *testing.T, name, code string, by *passkeytest.Key) (*passkeytest.Key, *httptest.ResponseRecorder) {
	t.Helper()
	k := passkeytest.New("example.com", "http://example.com", []byte("cred-"+name))
	var opts *httptest.ResponseRecorder
	if code != "" {
		opts = p.form("/dashboard/passkeys/options", nil, "code", code)
	} else {
		ch := challenge(t, p.form("/dashboard/passkeys/options", nil, "pk_options", "1"))
		opts = p.form("/dashboard/passkeys/options", by.Get(ch, "pk_"))
	}
	if opts.Code != http.StatusOK {
		return k, opts
	}
	var o struct{ Tapped string }
	json.Unmarshal(opts.Body.Bytes(), &o)
	cd, ao := k.Create(challenge(t, opts))
	return k, p.form("/dashboard/passkeys/add", nil, "name", name, "code", code, "tapped", o.Tapped, "clientDataJSON", cd, "attestationObject", ao)
}

// firstPasskey adds one with a code and checks it worked.
func (p *pkEnv) firstPasskey(t *testing.T) *passkeytest.Key {
	t.Helper()
	k, w := p.add(t, "Phone", p.code(t), nil)
	if w.Code != http.StatusOK {
		t.Fatalf("adding the first passkey: %d %s", w.Code, w.Body)
	}
	return k
}

// tapShow shows the test secret with a tap of k.
func (p *pkEnv) tapShow(t *testing.T, k *passkeytest.Key, path string) *httptest.ResponseRecorder {
	t.Helper()
	ch := challenge(t, p.form("/dashboard/secrets/value", nil, "path", "shop/petstore", "use", "show", "pk_options", "1"))
	return p.form("/dashboard/secrets/value", k.Get(ch, "pk_"), "path", path, "use", "show")
}

// Before any passkey nothing changes: the recent password shows a value, and
// a page that never had passkeys is not closed by a missing file.
func TestBeforeTheFirstPasskeyNothingChanges(t *testing.T) {
	p := withPasskeys(t, newSecretsEnv(t, revealOn, ""))
	if w := p.showValue(); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), fakeValue) {
		t.Fatalf("show with the password: %d %s", w.Code, w.Body)
	}
	if strings.Contains(p.audit.String(), "password_fallback") || len(p.notify.passkeyPings) > 0 {
		t.Fatal("the password before any passkey counted as a fallback")
	}
	// Adding the first one is never just being signed in.
	if w := p.form("/dashboard/passkeys/options", nil); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "one-time code") {
		t.Fatalf("first passkey without a code: %d %s", w.Code, w.Body)
	}
}

// One tap shows one value, and is audited. The same answer twice, or a tap
// asked for one secret spent on another, gets nothing.
func TestTapShowsOneValue(t *testing.T) {
	p := withPasskeys(t, newSecretsEnv(t, revealOn, ""))
	k := p.firstPasskey(t)
	p.age(time.Hour)

	w := p.showValue()
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), `"passkey":true`) {
		t.Fatalf("no tap: %d %s", w.Code, w.Body)
	}
	ch := challenge(t, p.form("/dashboard/secrets/value", nil, "path", "shop/petstore", "use", "show", "pk_options", "1"))
	answer := k.Get(ch, "pk_")
	if w := p.form("/dashboard/secrets/value", answer, "path", "shop/petstore", "use", "show"); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), fakeValue) {
		t.Fatalf("show with a tap: %d %s", w.Code, w.Body)
	}
	log := p.audit.String()
	if !strings.Contains(log, `"action":"dashboard.passkey"`) || !strings.Contains(log, `"dashboard.auth":"passkey"`) {
		t.Fatalf("audit: %s", log)
	}
	if w := p.form("/dashboard/secrets/value", answer, "path", "shop/petstore", "use", "show"); w.Code != http.StatusForbidden {
		t.Fatalf("replayed answer: %d", w.Code)
	}
	if w := p.tapShow(t, k, "shop/other"); w.Code != http.StatusForbidden {
		t.Fatalf("a tap for one secret opened another: %d", w.Code)
	}
	// Asked to show, it can't copy.
	ch = challenge(t, p.form("/dashboard/secrets/value", nil, "path", "shop/petstore", "use", "show", "pk_options", "1"))
	if w := p.form("/dashboard/secrets/value", k.Get(ch, "pk_"), "path", "shop/petstore", "use", "copy"); w.Code != http.StatusForbidden {
		t.Fatalf("a tap to show was used to copy: %d", w.Code)
	}
}

// The password still works instead of a tap, but says so in the audit line
// and pings the owner; it still needs to be typed lately. Switched off on the
// Settings page or in the config, it does not work at all.
func TestPasswordFallback(t *testing.T) {
	p := withPasskeys(t, newSecretsEnv(t, revealOn, ""))
	p.firstPasskey(t)
	fallback := func() *httptest.ResponseRecorder {
		return p.post("/dashboard/secrets/value", "path", "shop/petstore", "use", "show", "pk_password", "1")
	}
	w := fallback()
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), fakeValue) {
		t.Fatalf("the password instead of a passkey: %d %s", w.Code, w.Body)
	}
	log := p.audit.String()
	if !strings.Contains(log, `"action":"dashboard.passkey_fallback"`) || !strings.Contains(log, `"dashboard.auth":"password_fallback"`) {
		t.Fatalf("audit: %s", log)
	}
	if len(p.notify.passkeyPings) == 0 || !strings.Contains(p.notify.passkeyPings[len(p.notify.passkeyPings)-1], "password was used instead of a passkey") {
		t.Fatalf("pings: %q", p.notify.passkeyPings)
	}
	p.age(time.Hour)
	if w := fallback(); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), `"reauth":true`) {
		t.Fatalf("an old password as fallback: %d %s", w.Code, w.Body)
	}
	p.age(0)
	if err := p.h.deps.Settings.Set(settings.PasskeyFallback, false); err != nil {
		t.Fatal(err)
	}
	if w := fallback(); w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), fakeValue) {
		t.Fatalf("fallback switched off: %d %s", w.Code, w.Body)
	}
	if err := p.h.deps.Settings.Set(settings.PasskeyFallback, true); err != nil {
		t.Fatal(err)
	}
	p.h.pkFallback = false // "passkey_password_fallback": false
	if w := fallback(); w.Code != http.StatusForbidden {
		t.Fatalf("fallback off in the config: %d", w.Code)
	}
}

// Approving needs a tap; saying No never does. A tap for one answer can't be
// spent on a wider one.
func TestApprovalsNeedATapButNoDoesNot(t *testing.T) {
	p := withPasskeys(t, newSecretsEnv(t, revealOn, ""))
	k := p.firstPasskey(t)
	p.age(time.Hour)
	if w := p.post("/dashboard/requests/changes/chg_0123456789abcdef/answer", "choice", "yes"); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), `"passkey":true`) {
		t.Fatalf("yes without a tap: %d %s", w.Code, w.Body)
	}
	if w := p.post("/dashboard/requests/changes/chg_0123456789abcdef/answer", "choice", "no"); w.Code == http.StatusUnauthorized {
		t.Fatalf("no asked for a tap: %d %s", w.Code, w.Body)
	}
	if w := p.post("/dashboard/requests/req_1/answer", "choice", "once", "path", "shop/petstore"); w.Code != http.StatusUnauthorized {
		t.Fatalf("once without a tap: %d %s", w.Code, w.Body)
	}
	ch := challenge(t, p.form("/dashboard/requests/req_1/answer", nil, "choice", "once", "path", "shop/petstore", "pk_options", "1"))
	if w := p.form("/dashboard/requests/req_1/answer", k.Get(ch, "pk_"), "choice", "always", "path", "shop/petstore"); w.Code != http.StatusForbidden {
		t.Fatalf("a tap for once answered always: %d %s", w.Code, w.Body)
	}
}

// The Settings page needs a tap, and a tap alone is enough there.
func TestSettingsSwitchWithATap(t *testing.T) {
	p := withPasskeys(t, newSecretsEnv(t, revealOn, ""))
	p.h.deps.Features = func() settings.List {
		return settings.List{Groups: []settings.Group{{Name: "Passkeys", Features: []settings.Feature{
			{Name: "Password instead of a passkey", On: true, Switch: settings.PasskeyFallback, SwitchOn: !p.h.deps.Settings.Off(settings.PasskeyFallback)}}}}}
	}
	k := p.firstPasskey(t)
	p.age(time.Hour)
	if w := p.post("/dashboard/settings/switch", "switch", "passkey_fallback", "to", "off"); w.Code != http.StatusUnauthorized {
		t.Fatalf("switch without a tap: %d %s", w.Code, w.Body)
	}
	ch := challenge(t, p.form("/dashboard/settings/switch", nil, "switch", "passkey_fallback", "to", "off", "pk_options", "1"))
	if w := p.form("/dashboard/settings/switch", k.Get(ch, "pk_"), "switch", "passkey_fallback", "to", "off"); w.Code != http.StatusOK || !p.h.deps.Settings.Off(settings.PasskeyFallback) {
		t.Fatalf("switch with a tap: %d %s", w.Code, w.Body)
	}
	if !strings.Contains(p.audit.String(), `"action":"settings.change","path":"passkey_fallback"`) {
		t.Fatalf("audit: %s", p.audit.String())
	}
}

// Adding a passkey needs the one-time code or a tap of one already added,
// never the password alone. The code works once; a wrong one is refused.
func TestAddingNeedsTheCodeOrATap(t *testing.T) {
	p := withPasskeys(t, newSecretsEnv(t, revealOn, ""))
	code := p.code(t)
	if w := p.form("/dashboard/passkeys/options", nil, "code", "AAAA-BBBB-CCCC"); w.Code != http.StatusForbidden {
		t.Fatalf("wrong code: %d", w.Code)
	}
	first, w := p.add(t, "Phone", code, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("add with the code: %d %s", w.Code, w.Body)
	}
	if _, err := os.Stat(p.h.pk.codePath); !os.IsNotExist(err) {
		t.Fatal("the code was not used up")
	}
	if !p.h.deps.Settings.On(settings.PasskeysRequired) {
		t.Fatal("passkeys_required not saved")
	}
	if _, w := p.add(t, "Again", code, nil); w.Code != http.StatusForbidden {
		t.Fatalf("the code twice: %d", w.Code)
	}
	// The password never adds one, not even with the fallback on.
	if w := p.form("/dashboard/passkeys/options", nil, "pk_password", "1"); w.Code != http.StatusForbidden {
		t.Fatalf("password for adding: %d %s", w.Code, w.Body)
	}
	if _, w := p.add(t, "Laptop", "", first); w.Code != http.StatusOK {
		t.Fatalf("add with a tap: %d %s", w.Code, w.Body)
	}
	if n := len(p.h.pk.store.List()); n != 2 {
		t.Fatalf("%d passkeys", n)
	}
	log := p.audit.String()
	for _, want := range []string{`"action":"dashboard.passkey_code","path":"made"`, `"action":"dashboard.passkey_code","path":"used"`, `"dashboard.auth":"one_time_code"`} {
		if !strings.Contains(log, want) {
			t.Errorf("audit lacks %s", want)
		}
	}
	if len(p.notify.passkeyPings) < 3 {
		t.Errorf("pings: %q", p.notify.passkeyPings)
	}
}

// The last passkey stays; another goes with a tap and stops working at once.
func TestRemovePasskeys(t *testing.T) {
	p := withPasskeys(t, newSecretsEnv(t, revealOn, ""))
	first := p.firstPasskey(t)
	ch := challenge(t, p.form("/dashboard/passkeys/remove", nil, "id", hex.EncodeToString(first.ID), "pk_options", "1"))
	if w := p.form("/dashboard/passkeys/remove", first.Get(ch, "pk_"), "id", hex.EncodeToString(first.ID)); w.Code != http.StatusConflict {
		t.Fatalf("removing the last one: %d %s", w.Code, w.Body)
	}
	second, _ := p.add(t, "Laptop", "", first)
	ch = challenge(t, p.form("/dashboard/passkeys/remove", nil, "id", hex.EncodeToString(first.ID), "pk_options", "1"))
	if w := p.form("/dashboard/passkeys/remove", second.Get(ch, "pk_"), "id", hex.EncodeToString(first.ID)); w.Code != http.StatusOK {
		t.Fatalf("remove: %d %s", w.Code, w.Body)
	}
	if w := p.tapShow(t, first, "shop/petstore"); w.Code != http.StatusForbidden {
		t.Fatalf("a removed passkey still works: %d", w.Code)
	}
}

// Changes to passkeys are logged first; without a log line nothing changes.
func TestPasskeyChangesNeedTheAuditLog(t *testing.T) {
	p := withPasskeys(t, newSecretsEnv(t, revealOn, ""))
	first := p.firstPasskey(t)
	second, _ := p.add(t, "Laptop", "", first)
	p.h.deps.Audit = audit.NewWriterLogger(failingWriter{})
	ch := challenge(t, p.form("/dashboard/passkeys/remove", nil, "id", hex.EncodeToString(first.ID), "pk_options", "1"))
	if w := p.form("/dashboard/passkeys/remove", second.Get(ch, "pk_"), "id", hex.EncodeToString(first.ID)); w.Code != http.StatusInternalServerError {
		t.Fatalf("remove with a failing log: %d %s", w.Code, w.Body)
	}
	if _, ok := p.h.pk.store.Find(first.ID); !ok {
		t.Fatal("passkey removed without an audit line")
	}
}

// Signing in with a passkey starts a login the password was not typed for:
// the password fallback still asks for it.
func TestSignInWithAPasskey(t *testing.T) {
	p := withPasskeys(t, newSecretsEnv(t, revealOn, ""))
	if strings.Contains(p.do("GET", "/dashboard/login", nil).Body.String(), "passkey-signin") {
		t.Fatal("sign-in offers a passkey before there is one")
	}
	k := p.firstPasskey(t)
	if !strings.Contains(p.do("GET", "/dashboard/login", nil).Body.String(), "passkey-signin") {
		t.Fatal("sign-in does not offer the passkey")
	}
	p.cookie = nil
	ch := challenge(t, p.do("POST", "/dashboard/login/passkey/options", url.Values{}))
	form := url.Values{"next": {"/dashboard/requests"}}
	for f, v := range k.Get(ch, "") {
		form.Set(f, v)
	}
	w := p.do("POST", "/dashboard/login/passkey", form)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"next":"/dashboard/requests"`) {
		t.Fatalf("sign-in: %d %s", w.Code, w.Body)
	}
	p.newCookie(t, w)
	p.csrf = csrfFromCookie(t, p.h, p.cookie)
	if !strings.Contains(p.audit.String(), `"action":"dashboard.login","path":"login"`) || !strings.Contains(p.audit.String(), `"dashboard.auth":"passkey"`) {
		t.Fatalf("audit: %s", p.audit.String())
	}
	if w := p.post("/dashboard/secrets/value", "path", "shop/petstore", "use", "show", "pk_password", "1"); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), `"reauth":true`) {
		t.Fatalf("fallback right after a passkey sign-in: %d %s", w.Code, w.Body)
	}
	// The same answer twice signs nobody in.
	if w := p.do("POST", "/dashboard/login/passkey", form); w.Code != http.StatusForbidden {
		t.Fatalf("replayed sign-in: %d", w.Code)
	}
}

// A passkey file that can't be read keeps passkeys in force: the password
// works only as the logged fallback, and the code starts a new file, keeping
// the old one aside.
func TestBrokenPasskeyFile(t *testing.T) {
	p := withPasskeys(t, newSecretsEnv(t, revealOn, ""))
	if err := os.WriteFile(p.h.deps.PasskeyPath, []byte("{not json"), 0600); err != nil {
		t.Fatal(err)
	}
	p.h.pk.store, p.h.pk.problem = nil, "damaged"
	// The page hears why and offers the password; it never just goes ahead.
	if w := p.showValue(); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "can't be read") {
		t.Fatalf("broken file, no choice made: %d %s", w.Code, w.Body)
	}
	fallback := func() *httptest.ResponseRecorder {
		return p.post("/dashboard/secrets/value", "path", "shop/petstore", "use", "show", "pk_password", "1")
	}
	if w := fallback(); w.Code != http.StatusOK || !strings.Contains(p.audit.String(), "password_fallback") {
		t.Fatalf("broken file, fallback on: %d %s", w.Code, w.Body)
	}
	p.h.pkFallback = false
	if w := fallback(); w.Code != http.StatusForbidden {
		t.Fatalf("broken file, fallback off: %d", w.Code)
	}
	if _, w := p.add(t, "Phone", p.code(t), nil); w.Code != http.StatusOK {
		t.Fatalf("add with the code over a broken file: %d %s", w.Code, w.Body)
	}
	aside, _ := filepath.Glob(p.h.deps.PasskeyPath + ".corrupt-*")
	if len(aside) != 1 || p.h.pk.store == nil || len(p.h.pk.store.List()) != 1 {
		t.Fatalf("aside %v, store %v", aside, p.h.pk.store)
	}
	if b, _ := os.ReadFile(aside[0]); string(b) != "{not json" {
		t.Fatal("the copy kept aside is not the old file")
	}
	// Something that is not a file at the path is never moved: the code
	// can't start over there.
	p.h.pk.store, p.h.pk.problem = nil, "not a passkey file"
	os.Remove(p.h.deps.PasskeyPath)
	if err := os.Mkdir(p.h.deps.PasskeyPath, 0700); err != nil {
		t.Fatal(err)
	}
	if _, w := p.add(t, "Laptop", p.code(t), nil); w.Code == http.StatusOK {
		t.Fatal("started over on top of a folder")
	}
	if fi, err := os.Stat(p.h.deps.PasskeyPath); err != nil || !fi.IsDir() {
		t.Fatal("the folder at the passkey path was moved")
	}
}

// A proxy that forwards "host:443" is at the same origin as the browser's
// "https://host"; another port is not.
func TestPasskeyOriginOfARequest(t *testing.T) {
	h := &Handler{}
	h.pk.rp = &passkey.RP{ID: "phoenix.example.com", Origin: "https://phoenix.example.com"}
	for host, want := range map[string]bool{
		"phoenix.example.com": true, "phoenix.example.com:443": true, "PHOENIX.example.com": true,
		"phoenix.example.com:8443": false, "phoenix.example.com:80": false, "other.example.com": false,
		"[phoenix.example.com]:443": false,
	} {
		// Set Host directly: newer Go refuses to parse a URL with a bracketed
		// host name, and a malformed Host header is exactly what this checks.
		r := httptest.NewRequest("GET", "https://x/dashboard/passkeys", nil)
		r.Host = host
		if got := h.atPasskeyOrigin(r); got != want {
			t.Errorf("%s: %v", host, got)
		}
	}
	// With a port of its own: only that port, and never a malformed host.
	h.pk.rp.Origin = "https://phoenix.example.com:8443"
	for host, want := range map[string]bool{"phoenix.example.com:8443": true, "phoenix.example.com:8443:443": false, "phoenix.example.com": false} {
		r := httptest.NewRequest("GET", "https://x/dashboard/passkeys", nil)
		r.Host = host
		if got := h.atPasskeyOrigin(r); got != want {
			t.Errorf("port 8443, %s: %v", host, got)
		}
	}
}

// The same-site check on every POST agrees: a proxy forwarding host:443
// with the browser's Origin https://host and no Sec-Fetch-Site is the same
// site; another port is not.
func TestSameOriginDefaultPort(t *testing.T) {
	for _, tc := range []struct {
		tls          bool
		host, origin string
		want         bool
	}{
		{true, "phoenix.example.com:443", "https://phoenix.example.com", true},
		{true, "phoenix.example.com", "https://phoenix.example.com:443", true},
		{false, "localhost:80", "http://localhost", true},
		// A TLS proxy that doesn't say so: same host as written, as before.
		{false, "phoenix.example.com", "https://phoenix.example.com", true},
		// Plain http with an https page: :443 is not dropped.
		{false, "phoenix.example.com:443", "https://phoenix.example.com", false},
		{true, "phoenix.example.com:8443", "https://phoenix.example.com", false},
		{true, "phoenix.example.com:443", "https://phoenix.example.com:8443", false},
		{true, "phoenix.example.com:8443:443", "https://phoenix.example.com:8443", false},
		{true, "[phoenix.example.com]:443", "https://phoenix.example.com", false},
		{true, "[::1]:443", "https://[::1]", true},
	} {
		target := "http://x/dashboard/login"
		if tc.tls {
			target = "https://x/dashboard/login"
		}
		r := httptest.NewRequest("POST", target, nil)
		r.Host = tc.host
		r.Header.Set("Origin", tc.origin)
		if got := sameOrigin(r); got != tc.want {
			t.Errorf("Host %s, Origin %s: %v", tc.host, tc.origin, got)
		}
	}
}

// A tap covers the whole form it was asked for: the same tap with another
// value, link or field is refused (R1 H7).
func TestTapCoversTheWholeForm(t *testing.T) {
	p := withPasskeys(t, newSecretsEnv(t, revealOn, ""))
	k := p.firstPasskey(t)
	ch := challenge(t, p.form("/dashboard/secrets/replace", nil, "path", "shop/petstore", "value", "synthetic-new-a", "pk_options", "1"))
	if w := p.form("/dashboard/secrets/replace", k.Get(ch, "pk_"), "path", "shop/petstore", "value", "synthetic-new-b"); w.Code != http.StatusForbidden {
		t.Fatalf("a tap for one value saved another: %d %s", w.Code, w.Body)
	}
	ch = challenge(t, p.form("/dashboard/secrets/details", nil, "path", "shop/petstore", "description", "x", "pk_options", "1"))
	if w := p.form("/dashboard/secrets/details", k.Get(ch, "pk_"), "path", "shop/petstore", "description", "x", "url", "https://elsewhere.example.com"); w.Code != http.StatusForbidden {
		t.Fatalf("a tap for a description changed the link: %d %s", w.Code, w.Body)
	}
}

// One code adds one passkey, also when two adds finish at once (R1 B1).
func TestOneCodeOnePasskey(t *testing.T) {
	p := withPasskeys(t, newSecretsEnv(t, revealOn, ""))
	code := p.code(t)
	type pending struct{ cd, ao, name string }
	var ready []pending
	for _, name := range []string{"A", "B"} {
		k := passkeytest.New("example.com", "http://example.com", []byte("cred-"+name))
		cd, ao := k.Create(challenge(t, p.form("/dashboard/passkeys/options", nil, "code", code)))
		ready = append(ready, pending{cd, ao, name})
	}
	codes := make(chan int, 2)
	var wg sync.WaitGroup
	for _, r := range ready {
		wg.Add(1)
		go func(r pending) {
			defer wg.Done()
			codes <- p.form("/dashboard/passkeys/add", nil, "name", r.name, "code", code, "clientDataJSON", r.cd, "attestationObject", r.ao).Code
		}(r)
	}
	wg.Wait()
	close(codes)
	ok := 0
	for c := range codes {
		if c == http.StatusOK {
			ok++
		}
	}
	if ok != 1 || len(p.h.pk.store.List()) != 1 {
		t.Fatalf("%d adds worked, %d passkeys", ok, len(p.h.pk.store.List()))
	}
}

// An add allowed by a tap stops working once that passkey is removed (R1 H6).
func TestAddNeedsTheTappedPasskeyStill(t *testing.T) {
	p := withPasskeys(t, newSecretsEnv(t, revealOn, ""))
	first := p.firstPasskey(t)
	second, _ := p.add(t, "Laptop", "", first)
	// Options allowed by a tap of first...
	ch := challenge(t, p.form("/dashboard/passkeys/options", nil, "pk_options", "1"))
	opts := p.form("/dashboard/passkeys/options", first.Get(ch, "pk_"))
	var o struct{ Tapped string }
	json.Unmarshal(opts.Body.Bytes(), &o)
	// ...then first is removed with a tap of second.
	ch = challenge(t, p.form("/dashboard/passkeys/remove", nil, "id", hex.EncodeToString(first.ID), "pk_options", "1"))
	if w := p.form("/dashboard/passkeys/remove", second.Get(ch, "pk_"), "id", hex.EncodeToString(first.ID)); w.Code != http.StatusOK {
		t.Fatalf("remove: %d %s", w.Code, w.Body)
	}
	k := passkeytest.New("example.com", "http://example.com", []byte("cred-late"))
	cd, ao := k.Create(challenge(t, opts))
	if w := p.form("/dashboard/passkeys/add", nil, "name", "Late", "tapped", o.Tapped, "clientDataJSON", cd, "attestationObject", ao); w.Code != http.StatusForbidden {
		t.Fatalf("add after the tapping passkey was removed: %d %s", w.Code, w.Body)
	}
}

// A change let through by the password, waiting its turn, is refused once
// the fallback was switched off meanwhile (R1 H4).
func TestQueuedFallbackSwitchIsRefused(t *testing.T) {
	p := withPasskeys(t, newSecretsEnv(t, revealOn, ""))
	p.firstPasskey(t)
	if err := p.h.deps.Settings.Set(settings.PasskeyFallback, false); err != nil {
		t.Fatal(err)
	}
	l, _ := p.h.currentLogin(httptest.NewRequest("GET", "/", nil))
	for _, nl := range p.h.logins.list(time.Now()) {
		l = nl
	}
	r := httptest.NewRequest("POST", "/dashboard/settings/switch", nil)
	r = r.WithContext(context.WithValue(context.WithValue(r.Context(), loginKey{}, l), authKey{}, authFallback))
	w := httptest.NewRecorder()
	if p.h.maySwitch(w, r, settings.PasskeyFallback, "on") {
		t.Fatal("a queued password change went through after the fallback was switched off")
	}
}

// A code made while the server was stopped is logged and pinged when it
// starts (R1 B3).
func TestCodeMadeBeforeStartIsLogged(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	codePath := filepath.Join(dir, "dashboard-passkey-code.json")
	if _, err := passkey.MakeCode(codePath, "root", time.Now()); err != nil {
		t.Fatal(err)
	}
	buf := &bytes.Buffer{}
	n := &fakeNotifier{}
	hash, _ := bcrypt.GenerateFromPassword([]byte("testpass"), bcrypt.MinCost)
	_, err := New(config.DashboardConfig{Enabled: true, PasswordHash: string(hash), PasskeyOrigin: "http://localhost"},
		Deps{Audit: audit.NewWriterLogger(buf), Notify: n, PasskeyPath: filepath.Join(dir, "dashboard-passkeys.json"), PasskeyCodePath: codePath})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"action":"dashboard.passkey_code","path":"made"`) || len(n.passkeyPings) != 1 {
		t.Fatalf("audit %s, pings %q", buf.String(), n.passkeyPings)
	}
}

// Forms with the same values grouped differently ask for different taps
// (R2-01).
func TestTapPurposeGroupsFields(t *testing.T) {
	purpose := func(form url.Values) string {
		r := httptest.NewRequest("POST", "/", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return tapPurpose("login", tapTarget{Action: "secret.details", What: "a/b"}, r)
	}
	forms := []url.Values{
		{"description": {"x", ""}},
		{"description": {"x"}},
		{"description": {"x"}, "url": {""}},
		{"description": {"x", "", ""}},
		{"description": {"x"}, "_csrf": {"other"}}, // the token is not covered: same as the second
		// Shared one tap with the third under the old encoding, where an empty
		// value also ended a field:
		{"description": {"x", "", "url", ""}},
	}
	seen := map[string]int{}
	for i, f := range forms {
		p := purpose(f)
		if j, ok := seen[p]; ok && !(i == 4 && j == 1) {
			t.Errorf("forms %d and %d ask for the same tap", j, i)
		}
		seen[p] = i
	}
	if purpose(forms[4]) != purpose(forms[1]) {
		t.Error("the form token changes the tap")
	}
}

// A removal waits for an add in progress, so it can't land between the add's
// check of the passkey that allowed it and its save (R2-02).
func TestRemoveWaitsForAnAdd(t *testing.T) {
	p := withPasskeys(t, newSecretsEnv(t, revealOn, ""))
	first := p.firstPasskey(t)
	second, _ := p.add(t, "Laptop", "", first)
	ch := challenge(t, p.form("/dashboard/passkeys/remove", nil, "id", hex.EncodeToString(first.ID), "pk_options", "1"))
	answer := second.Get(ch, "pk_")
	p.h.pk.mu.Lock() // an add is between its check and its save
	done := make(chan int, 1)
	go func() { done <- p.form("/dashboard/passkeys/remove", answer, "id", hex.EncodeToString(first.ID)).Code }()
	select {
	case <-done:
		t.Fatal("a removal went through while an add held the passkeys")
	case <-time.After(200 * time.Millisecond):
	}
	p.h.pk.mu.Unlock()
	if c := <-done; c != http.StatusOK {
		t.Fatalf("remove after the add: %d", c)
	}
}

// With all 20 places taken by lost passkeys, the code makes room: an add is
// refused before the code is used, and the code removes a lost one (R2-03).
func TestRecoveryAtAFullStore(t *testing.T) {
	p := withPasskeys(t, newSecretsEnv(t, revealOn, ""))
	p.firstPasskey(t)
	for i := 1; len(p.h.pk.store.List()) < 20; i++ {
		k := passkeytest.New("example.com", "http://example.com", []byte(fmt.Sprintf("lost-%d", i)))
		if err := p.h.pk.store.Add(&passkey.Credential{ID: k.ID, PublicKey: k.COSE(), Alg: passkey.AlgES256}, "lost", time.Now(), true); err != nil {
			t.Fatal(err)
		}
	}
	p.h.deps.Settings.Set(settings.PasskeyFallback, false)
	code := p.code(t)
	if _, w := p.add(t, "New", code, nil); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "All 20 places") {
		t.Fatalf("add at a full store: %d %s", w.Code, w.Body)
	}
	if _, err := passkey.ReadCode(p.h.pk.codePath); err != nil {
		t.Fatal("the code was used up by an add that could not happen")
	}
	lost := p.h.pk.store.List()[5]
	if w := p.form("/dashboard/passkeys/remove", nil, "id", hex.EncodeToString(lost.ID), "code", code); w.Code != http.StatusOK {
		t.Fatalf("remove with the code: %d %s", w.Code, w.Body)
	}
	if _, w := p.add(t, "New", p.code(t), nil); w.Code != http.StatusOK {
		t.Fatalf("add after making room: %d %s", w.Code, w.Body)
	}
}

// A broken passkey file others could write is replaced by one that is the
// server's own, which the next start reads (R2-04).
func TestStartOverMakesTheFileOurs(t *testing.T) {
	p := withPasskeys(t, newSecretsEnv(t, revealOn, ""))
	if err := os.WriteFile(p.h.deps.PasskeyPath, []byte(`{"version":1,"passkeys":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	os.Chmod(p.h.deps.PasskeyPath, 0666)
	_, err := passkey.OpenStore(p.h.deps.PasskeyPath)
	if err == nil {
		t.Fatal("a file others can write was trusted")
	}
	p.h.pk.store, p.h.pk.problem = nil, err.Error()
	if _, w := p.add(t, "Phone", p.code(t), nil); w.Code != http.StatusOK {
		t.Fatalf("add with the code: %d %s", w.Code, w.Body)
	}
	if fi, _ := os.Stat(p.h.deps.PasskeyPath); fi.Mode().Perm() != 0600 {
		t.Fatalf("new file mode %v", fi.Mode())
	}
	if st, err := passkey.OpenStore(p.h.deps.PasskeyPath); err != nil || len(st.List()) != 1 {
		t.Fatalf("the next start can't read it: %v", err)
	}
}

// Starting over from a broken file saves passkeys_required first: if it
// can't be saved, the broken file stays where it is and the code is not used,
// so a restart can't find passkeys off (R3-01).
func TestStartOverSavesRequiredFirst(t *testing.T) {
	p := withPasskeys(t, newSecretsEnv(t, revealOn, ""))
	if err := os.WriteFile(p.h.deps.PasskeyPath, []byte("{not json"), 0600); err != nil {
		t.Fatal(err)
	}
	p.h.pk.store, p.h.pk.problem = nil, "damaged"
	p.h.deps.Settings = settings.Open(filepath.Join(p.dir, "missing", "dashboard-settings.json"))
	if _, w := p.add(t, "Phone", p.code(t), nil); w.Code != http.StatusInternalServerError {
		t.Fatalf("add with settings that can't be saved: %d %s", w.Code, w.Body)
	}
	if b, _ := os.ReadFile(p.h.deps.PasskeyPath); string(b) != "{not json" {
		t.Fatal("the broken file was moved before passkeys_required was saved")
	}
	if _, err := passkey.ReadCode(p.h.pk.codePath); err != nil {
		t.Fatal("the code was used up")
	}
}

// A first add whose code can't be used up changes nothing that lasts:
// passkeys don't become required with none added (R4-01).
func TestRefusedFirstAddLeavesNothing(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores folder permissions")
	}
	p := withPasskeys(t, newSecretsEnv(t, revealOn, ""))
	code := p.code(t)
	k := passkeytest.New("example.com", "http://example.com", []byte("cred-first"))
	cd, ao := k.Create(challenge(t, p.form("/dashboard/passkeys/options", nil, "code", code)))
	os.Chmod(p.dir, 0500) // the code can't be moved away now
	defer os.Chmod(p.dir, 0700)
	if w := p.form("/dashboard/passkeys/add", nil, "name", "Phone", "code", code, "clientDataJSON", cd, "attestationObject", ao); w.Code != http.StatusForbidden {
		t.Fatalf("add with a code that can't be used up: %d %s", w.Code, w.Body)
	}
	os.Chmod(p.dir, 0700)
	if p.h.deps.Settings.On(settings.PasskeysRequired) || len(p.h.pk.store.List()) != 0 || p.h.passkeysInForce() {
		t.Fatal("a refused first add left passkeys required")
	}
}

// Moving a broken file aside never replaces a file already at the name it
// picks (R4-02).
func TestStartOverNeverReplacesAName(t *testing.T) {
	p := withPasskeys(t, newSecretsEnv(t, revealOn, ""))
	if err := os.WriteFile(p.h.deps.PasskeyPath, []byte("{not json"), 0600); err != nil {
		t.Fatal(err)
	}
	st, aside, err := p.h.startOverPasskeys()
	if err != nil || st == nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(aside); string(b) != "{not json" {
		t.Fatal("the old file is not at the name it was moved to")
	}
	if _, err := os.Stat(p.h.deps.PasskeyPath); !os.IsNotExist(err) {
		t.Fatal("the old file is still at the path")
	}
}
