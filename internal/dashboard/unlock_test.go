package dashboard

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestUnlockDestinations keeps login returns on known GET pages.
func TestUnlockDestinations(t *testing.T) {
	for _, path := range []string{"/dashboard/", "/dashboard/secrets", requestsPage, "/dashboard/more",
		"/dashboard/settings", "/dashboard/passkeys", "/dashboard/sessions", "/dashboard/audit", "/dashboard/roles"} {
		r := httptest.NewRequest("GET", path+"?error=ignored", nil)
		if got := loginPath(r); got != "/dashboard/login?next="+url.QueryEscape(path) {
			t.Errorf("lost landing page %s", path)
		}
	}
	for _, path := range []string{"/dashboard/secrets/open?path=example", "/dashboard/secrets/new",
		"/dashboard/login", "/dashboard/logout", "/dashboard/secrets?query", "/dashboard/requests/feed",
		"/dashboard/requests/req_00000000000000000000000000000000/answer", "/dashboard/../", "//example.org"} {
		if safeNext(path) != "" {
			t.Errorf("unsafe return to %s", path)
		}
	}
	r := httptest.NewRequest("GET", "/dashboard/secrets/replace?path=example", nil)
	if loginPath(r) != "/dashboard/login?next="+url.QueryEscape("/dashboard/secrets") {
		t.Error("an edit should return to the list")
	}
	r.Method = "POST"
	if loginPath(r) != "/dashboard/login" {
		t.Error("a write should never become the return target")
	}
}

// TestUnlockRequest checks a real sign-in assertion against a pending request.
// The login alone cannot answer it, even with the new cookie and form token.
func TestUnlockRequest(t *testing.T) {
	e := newAccessEnv(t)
	rq := e.request(t, "waiting", 30*time.Minute, "infra/a")
	link := requestsPage + "/" + rq.ID
	p := withPasskeys(t, &secretsEnv{h: e.h, cookie: e.cookie, csrf: e.csrf})
	k := p.firstPasskey(t)
	p.cookie = nil
	ch := challenge(t, p.do("POST", "/dashboard/login/passkey/options", nil))
	w := p.form("/dashboard/login/passkey", k.Get(ch, ""), "next", link)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"next":"`+link+`"`) {
		t.Fatal("sign-in lost the request")
	}
	p.newCookie(t, w)
	p.csrf = csrfFromCookie(t, p.h, p.cookie)
	if !strings.Contains(p.do("GET", link, nil).Body.String(), `data-focus="`+rq.ID+`"`) {
		t.Fatal("missing focus")
	}
	w = p.post(link+"/answer", "choice", "once", "path", "infra/a")
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), `"passkey":true`) {
		t.Fatal("unlock bypassed the approval tap")
	}
	e.answer(t, rq.ID, "no", nil)
	page := p.do("GET", link, nil).Body.String()
	if !strings.Contains(page, "rq-ended-focus") || strings.Contains(page, `data-request="`+rq.ID+`"`) {
		t.Fatal("ended request still actionable")
	}
}

// TestUnlockScripts exercises the dashboard scripts without a browser dependency.
func TestUnlockScripts(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil || exec.Command(node, "-e", "require('node:test')").Run() != nil {
		t.Skip("requires Node 18 or later")
	}
	if out, err := exec.Command(node, filepath.Join("jstest", "unlock.test.js")).CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}
