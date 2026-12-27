package api

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/phoenixsec/phoenix/internal/acl"
	"github.com/phoenixsec/phoenix/internal/audit"
	"github.com/phoenixsec/phoenix/internal/config"
	"github.com/phoenixsec/phoenix/internal/crypto"
	"github.com/phoenixsec/phoenix/internal/grant"
	"github.com/phoenixsec/phoenix/internal/machine"
	"github.com/phoenixsec/phoenix/internal/policy"
)

// machineEnv is a credEnv with one active machine, "nas", whose socket "app"
// is the identity "app" (test/* only, no token), behind a real HTTPS listener.
type machineEnv struct {
	*credEnv
	ts      *httptest.Server
	client  *http.Client
	store   *machine.Store
	clock   time.Time
	lookups int
	id, key string
	proto   int
}

const (
	localAddr = "127.0.0.1"
	appACL    = `[{"path":"test/*","actions":["read_value"]}]`
)

// eachProto runs a test over HTTP/1.1 and over HTTP/2.
func eachProto(t *testing.T, f func(t *testing.T, e *machineEnv)) {
	for _, h2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("http2=%v", h2), func(t *testing.T) { f(t, newMachineEnv(t, h2)) })
	}
}

func newMachineEnv(t *testing.T, h2 bool) *machineEnv {
	t.Helper()
	e := &machineEnv{credEnv: newCredEnv(t), clock: time.Now().UTC()}
	var err error
	e.store, err = machine.Open(machine.Options{
		Path: filepath.Join(e.dir, "machines.json"),
		Now:  func() time.Time { return e.clock },
		Observe: func(kind, _, _, _ string) {
			if kind == "lookup" {
				e.lookups++
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	e.srv.SetMachineStore(e.store)
	e.ts = httptest.NewUnstartedServer(e.srv)
	e.ts.EnableHTTP2 = h2
	e.ts.StartTLS()
	t.Cleanup(e.ts.Close)
	tr := e.ts.Client().Transport.(*http.Transport).Clone()
	if !h2 {
		tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
		tr.ForceAttemptHTTP2 = false
	}
	if e.proto = 1; h2 {
		e.proto = 2
	}
	e.client = &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	e.admin("POST", "/v1/agents", `{"name":"app","no_token":true,"permissions":`+appACL+`,"who":"","authority":"service-admin"}`, 200)
	e.id, e.key = e.machine("nas")
	e.allow("nas", "app", "app")
	seedSecret(t, e.srv, "admin-token", "other/b", "other-value")
	return e
}

// machine makes an active machine and returns its id and key.
func (e *machineEnv) machine(name string) (id, key string) {
	e.t.Helper()
	a, err := e.store.Add(name, false)
	if err != nil {
		e.t.Fatal(err)
	}
	return a.ID, e.activate(name, a.Code)
}

// activate redeems a code from this test's address and confirms it.
func (e *machineEnv) activate(name, code string) string {
	e.t.Helper()
	key := machine.NewKey()
	en, err := e.store.Enroll(code, crypto.HashToken(key), "nas", localAddr)
	if err == nil {
		_, _, err = e.store.Confirm(name, en.EnrolmentID, en.Fingerprint, false, "admin")
	}
	if err != nil {
		e.t.Fatal(err)
	}
	return key
}

func (e *machineEnv) allow(name, socket, identity string) {
	e.t.Helper()
	e.admin("PUT", "/v1/machines/"+name+"/sockets/"+socket, `{"identity":"`+identity+`"}`, 200)
}

// admin sends one request as the admin and checks its status.
func (e *machineEnv) admin(method, path, body string, want int) map[string]any {
	e.t.Helper()
	code, out := e.do(method, path, "admin-token", body)
	if code != want {
		e.t.Fatalf("%s %s: %d, want %d", method, path, code, want)
	}
	var m map[string]any
	json.Unmarshal([]byte(out), &m)
	return m
}

// answer is one response.
type answer struct {
	code int
	hdr  http.Header
	body string
}

func (a answer) json() map[string]any {
	var m map[string]any
	json.Unmarshal([]byte(a.body), &m)
	return m
}

func (a answer) denial() string { s, _ := a.json()["code"].(string); return s }

func factsHeader(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

// headers is what the local service sends: the key, and the facts if given.
func (e *machineEnv) headers(facts string) http.Header {
	h := http.Header{"Authorization": {"PhoenixMachine " + e.id + ":" + e.key}}
	if facts != "" {
		h.Set("X-Phoenix-Caller", factsHeader(facts))
	}
	return h
}

const appFacts = `{"v":1,"socket":"app","uid":12345}`

// send sends one request over HTTPS, its target as written.
func (e *machineEnv) send(method, target string, h http.Header, body string) answer {
	e.t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, e.ts.URL+target, rd)
	if err != nil {
		e.t.Fatal(err)
	}
	for k, v := range h {
		req.Header[k] = v
	}
	resp, err := e.client.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.ProtoMajor != e.proto {
		e.t.Fatalf("the request went over HTTP/%d, want HTTP/%d", resp.ProtoMajor, e.proto)
	}
	b, _ := io.ReadAll(resp.Body)
	return answer{resp.StatusCode, resp.Header, string(b)}
}

func refsBody(paths ...string) string {
	for i, p := range paths {
		paths[i] = "phoenix://" + p
	}
	b, _ := json.Marshal(map[string]any{"refs": paths})
	return string(b)
}

// resolve asks for paths as a caller on socket app.
func (e *machineEnv) resolve(paths ...string) answer {
	e.t.Helper()
	return e.send("POST", "/v1/resolve", e.headers(appFacts), refsBody(paths...))
}

// refCode says what one reference of a resolve answer got: "" for exactly the
// value the test stored there, "SEALED" for an envelope, the denial code, or a
// word no denial uses when the answer says nothing about it.
func (a answer) refCode(path string) string {
	var r struct {
		Values map[string]string          `json:"values"`
		Sealed map[string]json.RawMessage `json:"sealed_values"`
		Codes  map[string]refDenial       `json:"error_codes"`
	}
	if a.code != 200 || json.Unmarshal([]byte(a.body), &r) != nil {
		return "NO ANSWER"
	}
	key := "phoenix://" + path
	v, hasValue := r.Values[key]
	d, denied := r.Codes[key]
	_, sealed := r.Sealed[key]
	switch {
	case hasValue && denied || sealed && denied:
		return "BOTH"
	case hasValue && v == storedValue[path]:
		return ""
	case hasValue:
		return "WRONG VALUE"
	case sealed:
		return "SEALED"
	case denied && d.Code == "":
		return "NO CODE"
	case denied:
		return d.Code
	}
	return "MISSING"
}

// storedValue is what the fixture keeps at each path.
var storedValue = map[string]string{"test/a": "synthetic-value", "other/b": "other-value", "test/c": "third-value"}

// String is an answer for failure messages: never a body, which may hold a
// value, a code or a token. Only a code this server knows is shown.
func (a answer) String() string {
	if _, known := denialNextStep[a.denial()]; known {
		return fmt.Sprintf("%d %s", a.code, a.denial())
	}
	return fmt.Sprintf("%d, %d bytes", a.code, len(a.body))
}

// want checks the status, the denial code, and that exactly the gate's refusals
// carry the marker.
func (e *machineEnv) want(a answer, code int, denial string) {
	e.t.Helper()
	if a.code != code || a.denial() != denial {
		e.t.Errorf("%v, want %d %s", a, code, denial)
	}
	if gate := a.hdr.Get("X-Phoenix-Denial-Origin") == "machine-gate"; gate != (denial != "") {
		e.t.Errorf("marker header %v on %v", gate, a)
	}
}

// auditCount is how many audit lines there are.
func (e *machineEnv) auditCount() int {
	b, err := os.ReadFile(filepath.Join(e.dir, "audit.log"))
	if err != nil {
		e.t.Fatal(err)
	}
	return strings.Count(string(b), "\n")
}

// swap deletes the identity app and makes one of the same name that may do more.
func (e *machineEnv) swap() {
	e.t.Helper()
	e.admin("DELETE", "/v1/agents/app", "", 200)
	e.admin("POST", "/v1/agents", `{"name":"app","no_token":true,"permissions":[{"path":"**","actions":["admin"]}]}`, 200)
}

// T-GA-1: a read through the gate, and who the log says it was.
func TestMachineResolveAndAudit(t *testing.T) {
	eachProto(t, func(t *testing.T, e *machineEnv) {
		before := e.auditCount()
		a := e.resolve("test/a", "other/b")
		e.want(a, 200, "")
		if !strings.Contains(a.body, "synthetic-value") || a.refCode("other/b") != "ACL_DENIED" {
			t.Error("wrong result")
		}
		lines := e.lines(audit.QueryOptions{})[before:]
		if len(lines) != 2 {
			t.Fatalf("%d audit lines", len(lines))
		}
		for _, l := range lines {
			if l.Agent != "app" || l.Host != "nas" || !l.Attested || l.Who != "" || l.Authority != "service-admin" || l.SessionID != "" ||
				l.Metadata["machine"] != e.id || l.Metadata["socket"] != "app" || l.Metadata["uid"] != "12345" {
				t.Errorf("line %+v", l)
			}
		}
	})
}

// T-GA-2, A-CR-4: refused without HTTPS before anything is looked up.
func TestMachineKeyNeedsTLS(t *testing.T) {
	e := newMachineEnv(t, false)
	e.lookups = 0
	for _, c := range [][3]string{{"POST", "/v1/resolve", refsBody("test/a")}, {"GET", "/v1/whoami", ""}, {"GET", "/v1/machine/config", ""}, {"GET", "/v1/agents", ""}} {
		req := httptest.NewRequest(c[0], c[1], strings.NewReader(c[2]))
		req.Header = e.headers(appFacts)
		w := httptest.NewRecorder()
		e.srv.ServeHTTP(w, req)
		e.want(answer{w.Code, w.Header(), w.Body.String()}, 400, CodeMachineTLSRequired)
	}
	if e.lookups != 0 {
		t.Errorf("%d lookups", e.lookups)
	}
}

// T-GA-3, A-CR-8: two credentials are refused whole, whatever the second is.
func TestMachineMixedCredentials(t *testing.T) {
	eachProto(t, func(t *testing.T, e *machineEnv) {
		m := "PhoenixMachine " + e.id + ":" + e.key
		for name, auth := range map[string][]string{"two keys": {m, m}, "bearer first": {"Bearer admin-token", m}, "bearer second": {m, "Bearer admin-token"}} {
			for _, target := range []string{"GET /v1/agents", "GET /v1/whoami", "POST /v1/resolve"} {
				h := e.headers(appFacts)
				h["Authorization"] = auth
				method, path, _ := strings.Cut(target, " ")
				n, body := e.auditCount(), ""
				if method == "POST" {
					body = refsBody("test/a")
				}
				a := e.send(method, path, h, body)
				if e.want(a, 400, machine.CodeInvalid); strings.Contains(a.body, "worker") || strings.Contains(a.body, "synthetic-value") || e.auditCount() != n {
					t.Errorf("%s: the bearer token was honoured", name)
				}
			}
		}
		h := e.headers(appFacts)
		h["X-Phoenix-Caller"] = []string{factsHeader(appFacts), factsHeader(appFacts)}
		e.want(e.send("GET", "/v1/whoami", h, ""), 400, machine.CodeInvalid)
	})
}

// T-GA-4, 6, 9b, 10, A-ID-4, A-EN-5: every refusal, its status, marker and line.
func TestMachineGateRefusals(t *testing.T) {
	eachProto(t, func(t *testing.T, e *machineEnv) {
		otherID, otherKey := e.machine("box")
		e.admin("POST", "/v1/agents", `{"name":"solo","no_token":true,"permissions":[]}`, 200)
		e.allow("box", "boxonly", "solo")
		e.allow("nas", "gone", "solo")
		e.admin("DELETE", "/v1/agents/solo", "", 200)
		add, _ := e.store.Add("nas", true)
		pending := machine.NewKey()
		if _, err := e.store.Enroll(add.Code, crypto.HashToken(pending), "nas", "192.0.2.1"); err != nil {
			t.Fatal(err)
		}
		as := func(id, key, facts string) http.Header {
			h := e.headers(facts)
			h.Set("Authorization", "PhoenixMachine "+id+":"+key)
			return h
		}
		for _, c := range []struct {
			name, target string
			h            http.Header
			code         int
			denial       string
			machine      string // machine id on the audit line
			host         string
			socket       string
		}{
			{"wrong key", "/v1/whoami", as(e.id, machine.NewKey(), appFacts), 401, CodeMachineUnknown, e.id, "", ""},
			{"another machine's key", "/v1/whoami", as(e.id, otherKey, appFacts), 401, CodeMachineUnknown, e.id, "", ""},
			{"malformed id", "/v1/whoami", as("mch_x", e.key, appFacts), 401, CodeMachineUnknown, "", "", ""},
			{"no key", "/v1/whoami", http.Header{"Authorization": {"PhoenixMachine admin-token"}}, 401, CodeMachineUnknown, "", "", ""},
			{"pending on data", "/v1/whoami", as(e.id, pending, appFacts), 403, CodeMachineNotConfirmed, e.id, "", ""},
			{"pending from elsewhere", "/v1/machine/config", as(e.id, pending, ""), 403, CodeMachineAddress, e.id, "nas", ""},
			{"unknown on config", "/v1/machine/config", as(e.id, machine.NewKey(), ""), 401, CodeMachineUnknown, e.id, "", ""},
			{"no facts", "/v1/whoami", as(e.id, e.key, ""), 400, CodeCallerFactsInvalid, e.id, "nas", ""},
			{"unknown socket", "/v1/whoami", as(e.id, e.key, `{"v":1,"socket":"nope","uid":4711}`), 403, CodeNotRecognized, e.id, "nas", "nope"},
			{"another machine's socket", "/v1/whoami", as(e.id, e.key, `{"v":1,"socket":"boxonly","uid":4711}`), 403, CodeNotRecognized, e.id, "nas", "boxonly"},
			{"identity gone", "/v1/whoami", as(e.id, e.key, `{"v":1,"socket":"gone","uid":4711}`), 403, CodeIdentityChanged, e.id, "nas", "gone"},
		} {
			e.srv.machineRL = newRateLimiter()
			n := e.auditCount()
			a := e.send("GET", c.target, c.h, "")
			e.want(a, c.code, c.denial)
			if got := e.auditCount() - n; got != 1 || a.json()["remediation"] == nil {
				t.Errorf("%s: %d audit lines, remediation %v", c.name, got, a.json()["remediation"])
			}
			lines := e.lines(audit.QueryOptions{})
			l := lines[len(lines)-1]
			if l.Action != "machine.auth" || l.Status != "denied" || l.Reason != c.denial || l.IP != localAddr || l.Agent != "" || l.Attested ||
				l.Metadata["machine"] != c.machine || l.Host != c.host || l.Metadata["socket"] != c.socket || l.Metadata["uid"] != map[bool]string{true: "4711"}[c.socket != ""] {
				t.Errorf("%s: line %+v", c.name, l)
			}
			if ref := a.json()["ref"]; ref == nil || len(ref.(string)) != 8 || l.Metadata["ref"] != ref {
				t.Errorf("%s: ref %v, line %v", c.name, ref, l.Metadata["ref"])
			}
			if strings.Contains(fmt.Sprint(l), "phxm_") || strings.Contains(a.body, "phxm_") {
				t.Errorf("%s: a key was shown", c.name)
			}
		}
		// Not from this address.
		if _, _, err := e.store.SetAddresses("box", []string{"192.0.2.9"}, false); err != nil {
			t.Fatal(err)
		}
		for _, target := range []string{"/v1/whoami", "/v1/machine/config"} {
			n := e.auditCount()
			e.want(e.send("GET", target, as(otherID, otherKey, appFacts), ""), 403, CodeMachineAddress)
			if e.auditCount() != n+1 {
				t.Error("not one audit line for a wrong address")
			}
		}
		// Steps 1 to 4, before the key is looked at: no line, no ref, no lookup.
		n, looked := e.auditCount(), e.lookups
		quiet := func(a answer, code int, denial string) {
			t.Helper()
			if e.want(a, code, denial); a.json()["ref"] != nil {
				t.Errorf("%v has a ref", a)
			}
		}
		req := httptest.NewRequest("GET", "/v1/whoami", nil)
		req.Header = e.headers(appFacts)
		w := httptest.NewRecorder()
		e.srv.ServeHTTP(w, req)
		quiet(answer{w.Code, w.Header(), w.Body.String()}, 400, CodeMachineTLSRequired)
		h := e.headers(appFacts)
		h.Add("X-Phoenix-Caller", factsHeader(appFacts))
		quiet(e.send("GET", "/v1/whoami", h, ""), 400, machine.CodeInvalid)
		quiet(e.send("GET", "/v1/agents", e.headers(appFacts), ""), 403, CodeOperationNotAvailable)
		e.srv.machineRL = newRateLimiter()
		for range rateLimitMaxFailures {
			e.srv.machineRL.recordFailure(localAddr)
		}
		quiet(e.send("GET", "/v1/whoami", e.headers(appFacts), ""), 429, CodeMachineRateLimited)
		if e.auditCount() != n || e.lookups != looked {
			t.Error("a refusal before the key check was audited or looked something up")
		}
	})
}

// T-GA-5: the facts are read strictly.
func TestCallerFacts(t *testing.T) {
	e := newMachineEnv(t, false)
	for facts, ok := range map[string]bool{
		`{"v":1,"socket":"app","uid":0}`:                                 true,
		`{"v":1,"socket":"app","uid":4294967294}`:                        true,
		`{"v":1,"socket":"app"}`:                                         false,
		`{"socket":"app","uid":1}`:                                       false,
		`{"v":1,"uid":1}`:                                                false,
		`{"v":2,"socket":"app","uid":1}`:                                 false,
		`{"v":1,"socket":"app","uid":-1}`:                                false,
		`{"v":1,"socket":"app","uid":4294967295}`:                        false,
		`{"v":1,"socket":"a/b","uid":1}`:                                 false,
		`{"v":1,"socket":"app","uid":1,"who":"x"}`:                       false,
		`{"v":1,"socket":"app","uid":1}{}`:                               false,
		`{"v":1,"socket":"app","uid":1` + strings.Repeat(" ", 250) + `}`: false,
		`null`: false,
	} {
		a := e.send("GET", "/v1/whoami", e.headers(facts), "")
		if ok {
			e.want(a, 200, "")
		} else {
			e.want(a, 400, CodeCallerFactsInvalid)
		}
	}
	h := e.headers("")
	for _, v := range []string{"!!!", factsHeader(appFacts) + "="} {
		h.Set("X-Phoenix-Caller", v)
		e.want(e.send("GET", "/v1/whoami", h, ""), 400, CodeCallerFactsInvalid)
	}
}

// T-GA-7, A-CR-3, A-EN-3, A-ST-5: wrong keys and codes slow only machine
// credentials, and "not recognized" slows nothing.
func TestMachineLimiterIsSeparate(t *testing.T) {
	e := newMachineEnv(t, false)
	whoami := func(tok string) int {
		return e.send("GET", "/v1/whoami", http.Header{"Authorization": {"Bearer " + tok}}, "").code
	}
	for range 50 {
		e.want(e.send("GET", "/v1/whoami", e.headers(`{"v":1,"socket":"nope","uid":1}`), ""), 403, CodeNotRecognized)
	}
	if _, _, err := e.store.SetAddresses("nas", []string{"192.0.2.9"}, false); err != nil {
		t.Fatal(err)
	}
	for range 50 {
		e.want(e.send("GET", "/v1/whoami", e.headers(appFacts), ""), 403, CodeMachineAddress)
	}
	for kind, try := range map[string]func() answer{
		"key": func() answer {
			h := e.headers(appFacts)
			h.Set("Authorization", "PhoenixMachine "+e.id+":admin-token")
			return e.send("GET", "/v1/whoami", h, "")
		},
		"code": func() answer {
			return e.send("POST", "/v1/machine/enroll", nil, enrolBody("0000000000000000", machine.NewKey()))
		},
	} {
		e.srv.machineRL = newRateLimiter()
		var a answer
		for range rateLimitMaxFailures + 1 {
			a = try()
		}
		if a.code != 429 || a.denial() != CodeMachineRateLimited || a.hdr.Get("Retry-After") == "" {
			t.Errorf("%s: %v", kind, a)
		}
	}
	if whoami("old-token") != 200 {
		t.Error("a token login was slowed by machine failures")
	}
	// A right code from another address still works.
	add, _ := e.store.Add("new", false)
	req := httptest.NewRequest("POST", "/v1/machine/enroll", strings.NewReader(enrolBody(add.Code, machine.NewKey())))
	req.TLS, req.RemoteAddr = &tls.ConnectionState{}, "192.0.2.5:1"
	w := httptest.NewRecorder()
	if e.srv.ServeHTTP(w, req); w.Code != 200 {
		t.Errorf("right code elsewhere: %d", w.Code)
	}
	// The other way: a machine key as a bearer token counts for tokens only.
	e.srv.machineRL = newRateLimiter()
	if whoami(e.key) != 401 || e.srv.machineRL.entries[localAddr] != nil || e.srv.authRL.entries[localAddr] == nil {
		t.Error("a machine key as a bearer token")
	}
}

func enrolBody(code, key string) string {
	return fmt.Sprintf(`{"code":%q,"key_hash":%q,"hostname":"nas"}`, code, crypto.HashToken(key))
}

// T-GA-8, 9: the two exchanges a machine makes for itself.
func TestMachineConfigAndEnrol(t *testing.T) {
	eachProto(t, func(t *testing.T, e *machineEnv) {
		e.allow("nas", "aaa", "app")
		h := e.headers("")
		h.Set("X-Phoenix-Caller", "rubbish") // ignored here
		a := e.send("GET", "/v1/machine/config", h, "")
		if e.want(a, 200, ""); !reflect.DeepEqual(a.json(), map[string]any{"status": "active", "name": "nas", "sockets": []any{"aaa", "app"}}) {
			t.Errorf("config %v", a)
		}
		add, _ := e.store.Add("nas", true)
		key := machine.NewKey()
		for name, body := range map[string]string{"empty": "", "no fields": "{}", "one field": `{"code":"x"}`,
			"extra field": strings.Replace(enrolBody(add.Code, key), "{", `{"x":1,`, 1), "bad hash": strings.Replace(enrolBody(add.Code, key), "sha256:", "", 1),
			"bad hostname": strings.Replace(enrolBody(add.Code, key), `"nas"`, `"a b"`, 1)} {
			if a := e.send("POST", "/v1/machine/enroll", nil, body); a.code != 400 || a.denial() != machine.CodeInvalid || a.json()["remediation"] == nil {
				t.Errorf("%s: %v", name, a)
			}
		}
		body := enrolBody(add.Code, key)
		if a := e.send("POST", "/v1/machine/enroll", http.Header{"Authorization": {"Bearer admin-token"}}, body); a.code != 400 || a.denial() != machine.CodeInvalid {
			t.Errorf("with a bearer token: %v", a)
		}
		e.want(e.send("POST", "/v1/machine/enroll", e.headers(appFacts), body), 403, CodeOperationNotAvailable)
		req := httptest.NewRequest("POST", "/v1/machine/enroll", strings.NewReader(body))
		w := httptest.NewRecorder()
		if e.srv.ServeHTTP(w, req); w.Code != 400 || !strings.Contains(w.Body.String(), CodeMachineTLSRequired) {
			t.Errorf("without TLS: %d", w.Code)
		}
		for range 2 { // and once more, as after a lost answer
			a := e.send("POST", "/v1/machine/enroll", nil, body)
			if a.code != 200 || a.json()["id"] != e.id || a.json()["enrolment_id"] != add.EnrolmentID || a.json()["status"] != "awaiting_confirm" {
				t.Errorf("enrol: %v", a)
			}
		}
		if a := e.send("POST", "/v1/machine/enroll", nil, enrolBody(add.Code, machine.NewKey())); a.code != 403 || a.denial() != machine.CodeEnrolUsed {
			t.Errorf("another key: %v", a)
		}
		// A-EN-2: an unconfirmed key learns nothing.
		old := e.key
		e.key = key
		a = e.send("GET", "/v1/machine/config", e.headers(""), "")
		if e.want(a, 200, ""); !reflect.DeepEqual(a.json(), map[string]any{"status": "awaiting_confirm", "name": "nas"}) {
			t.Errorf("pending config %v", a)
		}
		e.want(e.resolve("test/a"), 403, CodeMachineNotConfirmed)
		e.key = old
		e.want(e.resolve("test/a"), 200, "")
		// Without a machine key the address is nothing.
		if a := e.send("GET", "/v1/machine/config", http.Header{"Authorization": {"Bearer admin-token"}}, ""); a.code != 404 {
			t.Errorf("config with a token: %d", a.code)
		}
	})
}

// T-GA-11: a machine key that got past the gate logs nobody in.
func TestMachineSchemeOutsideTheGate(t *testing.T) {
	e := newMachineEnv(t, false)
	r := httptest.NewRequest("GET", "/v1/whoami", nil)
	r.Header = e.headers(appFacts)
	if info, err := e.srv.authenticateInfo(r); err == nil {
		t.Errorf("logged in as %s", info.Agent)
	}
}

// T-SB-3 to 6, A-ST-3: an identity swapped during a request lends it nothing.
func TestIdentitySwappedDuringRequest(t *testing.T) {
	eachProto(t, func(t *testing.T, e *machineEnv) {
		once := func(f func()) func() {
			done := false
			return func() {
				if !done {
					done = true
					f()
				}
			}
		}
		e.srv.afterMachineAuth = once(e.swap)
		a := e.resolve("test/a", "other/b")
		if a.code != 403 || a.denial() != CodeIdentityChanged || strings.Contains(a.body, "-value") {
			t.Errorf("resolve %v", a)
		}
		e.allow("nas", "app", "app")

		e.srv.afterMachineAuth = once(e.swap)
		a = e.send("GET", "/v1/whoami", e.headers(appFacts), "")
		if a.code != 403 || a.denial() != CodeIdentityChanged || a.hdr.Get(machineDenialHeader) != "" || strings.Contains(a.body, "**") {
			t.Errorf("whoami %v", a)
		}
		e.allow("nas", "app", "app")

		e.srv.afterMachineAuth = once(e.swap)
		kp, _ := crypto.GenerateSealKeyPair()
		h := e.headers(appFacts)
		h.Set("X-Phoenix-Seal-Key", crypto.EncodeSealKey(&kp.PublicKey))
		a = e.send("POST", "/v1/resolve", h, refsBody("test/a"))
		if a.code != 403 || a.denial() != CodeIdentityChanged || a.hdr.Get(machineDenialHeader) != "" {
			t.Errorf("seal header %v", a)
		}
		e.allow("nas", "app", "app")

		e.srv.afterMachineAuth = nil
		seedSecret(t, e.srv, "admin-token", "test/c", "third-value")
		e.srv.beforeResolveRef = func(i int) {
			if i == 1 {
				e.swap()
			}
		}
		a = e.resolve("test/a", "other/b", "test/c")
		if a.code != 403 || a.denial() != CodeIdentityChanged || strings.Contains(a.body, "-value") {
			t.Errorf("mixed %v", a)
		}
	})
}

// T-FR-1 to 7, T-SB-7: each request is judged by what the server knows then.
func TestMachineFreshJudgement(t *testing.T) {
	e := newMachineEnv(t, true)
	ok := func(when string) {
		t.Helper()
		if a := e.resolve("test/a"); a.code != 200 || a.refCode("test/a") != "" {
			t.Errorf("%s: %v", when, a)
		}
	}
	ok("at first")
	e.admin("DELETE", "/v1/agents/app", "", 200)
	e.want(e.resolve("test/a"), 403, CodeIdentityChanged)
	e.admin("POST", "/v1/agents", `{"name":"app","no_token":true,"permissions":`+appACL+`}`, 200)
	e.want(e.resolve("test/a"), 403, CodeIdentityChanged)
	so := e.admin("GET", "/v1/machines", "", 200)["machines"].([]any)[0].(map[string]any)["sockets"].([]any)[0].(map[string]any)
	if so["identity_ok"] != false {
		t.Errorf("list says %v", so)
	}
	e.allow("nas", "app", "app")
	ok("allowed again")

	e.admin("POST", "/v1/agents", `{"name":"narrow","token":"narrow-token","permissions":[{"path":"none/*","actions":["list"]}]}`, 200)
	e.allow("nas", "app", "narrow")
	if a := e.resolve("test/a"); a.refCode("test/a") != "ACL_DENIED" {
		t.Errorf("re-pointed: %v", a)
	}
	lines := e.lines(audit.QueryOptions{})
	if l := lines[len(lines)-1]; l.Agent != "narrow" || !l.Attested {
		t.Errorf("line %+v", l)
	}
	// The token changing is nothing to the socket; the access list is.
	if err := e.srv.acl.UpdateAgent("narrow", "another-token", []acl.Permission{{Path: "test/*", Actions: []acl.Action{acl.ActionReadValue}}}); err != nil {
		t.Fatal(err)
	}
	ok("wider access, new token")
	if err := e.srv.acl.UpdateAgent("narrow", "another-token", []acl.Permission{{Path: "none/*", Actions: []acl.Action{acl.ActionList}}}); err != nil {
		t.Fatal(err)
	}
	if a := e.resolve("test/a"); a.refCode("test/a") != "ACL_DENIED" {
		t.Errorf("narrowed: %v", a)
	}
	if err := e.srv.acl.UpdateAgent("narrow", "another-token", []acl.Permission{{Path: "test/*", Actions: []acl.Action{acl.ActionReadValue}}}); err != nil {
		t.Fatal(err)
	}
	e.admin("POST", "/v1/agent-tokens/remove", `{"name":"narrow"}`, 200)
	ok("token removed")

	e.admin("DELETE", "/v1/machines/nas/sockets/app", "", 200)
	e.want(e.resolve("test/a"), 403, CodeNotRecognized)
	e.allow("nas", "app", "app")
	ok("mapped again")

	old := e.key
	add, _ := e.store.Add("nas", true)
	ok("new key not confirmed")
	e.key = e.activate("nas", add.Code)
	ok("new key")
	newKey := e.key
	e.key = old
	e.want(e.resolve("test/a"), 401, CodeMachineUnknown)
	e.key = newKey
	e.admin("DELETE", "/v1/machines/nas?id="+e.id, "", 200)
	e.want(e.resolve("test/a"), 401, CodeMachineUnknown)
}

// T-HM-1 to 4, 6: what the handlers do differently, and what they do the same.
func TestHandlersForMachineCaller(t *testing.T) {
	e := newMachineEnv(t, false)
	e.admin("POST", "/v1/agents", `{"name":"twin","token":"twin-token","permissions":`+appACL+`}`, 200)
	e.srv.SetAccessRequests(config.AccessRequestsSettings{Enabled: true, GrantableActions: []string{"read_value"},
		RequestTTL: time.Minute, DefaultGrantTTL: time.Minute, MaxGrantTTL: time.Hour})
	matches := 0
	real := e.srv.grantMatch
	e.srv.grantMatch = func(c grant.Caller, p, a string) grant.MatchResult { matches++; return real(c, p, a) }
	token := http.Header{"Authorization": {"Bearer twin-token"}}
	body := refsBody("test/a", "other/b", "test/missing")
	for _, dry := range []string{"", "?dry_run=true"} {
		m := e.send("POST", "/v1/resolve"+dry, e.headers(appFacts), body)
		if matches != 1 {
			t.Error("expected one socket grant lookup")
		}
		matches = 0
		tok := e.send("POST", "/v1/resolve"+dry, token, body)
		if matches != 1 {
			t.Errorf("a token caller matched %d times", matches)
		}
		matches = 0
		want := tok.body
		if m.code != 200 || m.body != want || !strings.Contains(tok.body, NextRequestUse) {
			t.Errorf("%q: machine %v and token %v answers differ", dry, m, tok)
		}
		if dry != "" && strings.Contains(m.body, "synthetic-value") {
			t.Error("a dry run returned a value")
		}
	}

	e.allow("nas", "twin", "twin")
	if code, _ := e.do("POST", "/v1/access-requests", "twin-token", `{"paths":["other/b"],"reason":"x"}`); code != 201 {
		t.Fatalf("access request: %d", code)
	}
	// An active grant of the same identity, and one request still waiting.
	e.srv.SetAccessRequests(config.AccessRequestsSettings{Enabled: true, GrantableActions: []string{"read_value"}, Approvers: []string{"admin"},
		RequestTTL: time.Minute, DefaultGrantTTL: time.Minute, MaxGrantTTL: time.Hour})
	granted := jsonField(t, e, "POST", "/v1/access-requests", "twin-token", `{"paths":["other/c"],"reason":"x"}`, 201, "id")
	jsonField(t, e, "POST", "/v1/access-requests/"+granted+"/approve", "admin-token", `{}`, 200, "")
	tok := e.send("GET", "/v1/whoami", token, "").json()
	if len(tok["grants"].([]any)) != 1 || len(tok["pending_requests"].([]any)) != 1 {
		t.Fatalf("fixture: %d grants, %d pending", len(tok["grants"].([]any)), len(tok["pending_requests"].([]any)))
	}
	anyAgent := func(acl.Agent) error { return nil }
	if err := e.srv.acl.StageAlways("twin", acl.AlwaysOrigin{RequestID: "req_x", By: "someone"}, []string{"other/b"}, "", anyAgent); err != nil {
		t.Fatal(err)
	}
	a := e.send("GET", "/v1/whoami", e.headers(`{"v":1,"socket":"twin","uid":1}`), "")
	want := map[string]any{
		"agent": "twin", "auth_method": "local-service", "machine": "nas", "socket": "twin",
		"who": "", "authority": "", "attested": true,
		"acl":             []any{map[string]any{"path": "test/*", "actions": []any{"read_value"}}},
		"access_requests": map[string]any{"enabled": true, "sealed_required": false, "seal_key_registered": false, "seal_key_fingerprint": "", "grantable_actions": []any{"read_value"}},
		"host":            "nas", "source_ip": localAddr, "kind": "", "formerly": nil,
		"grants": []any{}, "pending_requests": []any{},
	}
	if !reflect.DeepEqual(a.json(), want) {
		t.Errorf("whoami %v", a)
	}
	// A-INFO-0: no handler answer carries the marker, whatever the caller sends.
	spoof := e.headers(appFacts)
	spoof.Set("X-Phoenix-Denial-Origin", "machine-gate")
	for _, c := range []struct {
		method, target, body string
		code                 int
	}{
		{"GET", "/v1/whoami", "", 200}, {"POST", "/v1/resolve", refsBody("test/a", "other/b"), 200},
		{"POST", "/v1/resolve?dry_run=true", refsBody("test/a"), 200}, {"POST", "/v1/resolve", "{", 400}, {"POST", "/v1/resolve", "{}", 400},
	} {
		if a := e.send(c.method, c.target, spoof, c.body); a.code != c.code || a.hdr.Get("X-Phoenix-Denial-Origin") != "" {
			t.Errorf("%s %s: %v, marker %q", c.method, c.target, a, a.hdr.Get("X-Phoenix-Denial-Origin"))
		}
	}

	p, err := policy.Load([]byte(`{"attestation": {"test/*": {"source_ip": ["10.9.9.9"]}}}`))
	if err != nil {
		t.Fatal(err)
	}
	e.srv.SetPolicy(p)
	if a := e.resolve("test/a"); a.refCode("test/a") != "ATTESTATION_REQUIRED" {
		t.Errorf("source_ip: %v", a)
	}
}

// T-HM-5, A-SEAL-1: only the identity's registered seal key counts.
func TestMachineCallerSealing(t *testing.T) {
	e := newMachineEnv(t, false)
	p, err := policy.Load([]byte(`{"attestation": {"test/*": {"require_sealed": true}}}`))
	if err != nil {
		t.Fatal(err)
	}
	e.srv.SetPolicy(p)
	mine, _ := crypto.GenerateSealKeyPair()
	own := crypto.EncodeSealKey(&mine.PublicKey)
	with := func(key string) answer {
		h := e.headers(appFacts)
		h.Set("X-Phoenix-Seal-Key", key)
		return e.send("POST", "/v1/resolve", h, refsBody("test/a"))
	}
	if a := e.resolve("test/a"); a.refCode("test/a") != "SEALED_REQUIRED" {
		t.Errorf("no header: %v", a)
	}
	if a := with(own); a.code != 400 || !strings.Contains(a.body, "no registered seal key") {
		t.Errorf("none registered: %v", a)
	}
	if err := e.srv.acl.SetAgentSealKey("app", own); err != nil {
		t.Fatal(err)
	}
	other, _ := crypto.GenerateSealKeyPair()
	if a := with(crypto.EncodeSealKey(&other.PublicKey)); a.code != 400 || !strings.Contains(a.body, "does not match") {
		t.Errorf("own key: %v", a)
	}
	if a := with(own); a.code != 200 || !strings.Contains(a.body, "sealed_values") || strings.Contains(a.body, "synthetic-value") {
		t.Errorf("registered: %v", a)
	}
}

// T-HM-7 and the second locks: handlers refuse a machine caller themselves.
func TestMachineCallerSecondLock(t *testing.T) {
	e := newMachineEnv(t, false)
	info := &authInfo{Agent: "app", UsedMachine: true}
	for path, h := range map[string]http.HandlerFunc{
		"/v1/agents": e.srv.handleListAgents, "/v1/session/mint": e.srv.handleSessionMint, "/v1/session/renew": e.srv.handleSessionRenew,
		"/v1/agents/app/identity": e.srv.handleSetIdentity,
	} {
		r := httptest.NewRequest("POST", path, strings.NewReader(`{"role":"local"}`))
		r.RemoteAddr = localAddr + ":1"
		w := httptest.NewRecorder()
		h(w, r.WithContext(contextWithMachine(r, info)))
		if w.Code != 403 || !strings.Contains(w.Body.String(), CodeOperationNotAvailable) || !strings.Contains(w.Body.String(), `"remediation"`) {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
	if got := e.srv.approvedAccess(info, "test/a", localAddr).Reason; got != "acl" {
		t.Errorf("approved access: %q", got)
	}
	if got := e.srv.loginEnded(info); got != reasonIdentityChanged {
		t.Errorf("loginEnded: %q", got)
	}
}

// T-OPS-3 to 5, A-CR-2, A-CR-7: with a valid key, every route there is answers
// "not available", except the explicit allowlist.
func TestMachineKeyReachesOnlyListedRoutes(t *testing.T) {
	allowed := []string{"POST /v1/resolve", "POST /v1/resolve-look", "GET /v1/whoami", "GET /v1/metadata/", "POST /v1/access-requests", "GET /v1/access-requests/{id}", "GET /v1/grants", "POST /v1/grants/{id}/revoke"}
	eachProto(t, func(t *testing.T, e *machineEnv) {
		// The same for a caller on a socket and for one that a rule recognizes.
		e.openRules()
		e.rule(`{"login":"dev","identity":"app"}`, 201)
		callers := map[string]http.Header{"socket": e.headers(appFacts), "rule": e.by(1001, "dev")}
		refuse := func(method, target string) {
			t.Helper()
			for who, h := range callers {
				a := e.send(method, target, h, "")
				if a.code != 403 || (method != "HEAD" && a.denial() != CodeOperationNotAvailable) || a.hdr.Get(machineDenialHeader) == "" {
					t.Errorf("%s %s by %s: %v", method, target, who, a)
				}
			}
		}
		inventory := func() {
			t.Helper()
			seen := e.srv.mux.patterns
			for _, must := range append([]string{"GET /v1/agents", "/v1/sessions/", "POST /v1/resolve-approved", "PATCH /v1/metadata/"}, allowed...) {
				if !slices.Contains(seen, must) {
					t.Fatalf("%s was not recorded", must)
				}
			}
			for _, p := range seen {
				if slices.Contains(allowed, p) {
					continue
				}
				method, path, ok := strings.Cut(p, " ")
				if !ok {
					method, path = "GET", p
				}
				refuse(method, strings.NewReplacer("{$}", "", "{", "", "}", "").Replace(path))
			}
		}
		sessions := e.srv.sessions
		settings := func() {
			for _, s := range []bool{true, false} {
				for _, g := range []bool{true, false} {
					if e.srv.sessions = nil; s {
						e.srv.sessions = sessions
					}
					e.srv.SetAccessRequests(config.AccessRequestsSettings{Enabled: g, GrantableActions: []string{"read_value"}})
					inventory()
				}
			}
		}
		settings()
		e.srv.SetDashboard(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("dashboard")) }))
		settings()
		e.srv.sessions = sessions

		// Check forbidden operations and spelling variants independently of the mux.
		for _, c := range []string{
			"GET /v1/metadata/a?agent=x", "PATCH /v1/metadata/a", "POST /v1/session/mint", "POST /v1/session/renew", "GET /v1/sessions", "GET /v1/sessions/x",
			"POST /v1/agents", "GET /v1/agents", "DELETE /v1/agents/x", "POST /v1/keypair", "POST /v1/rotate-master", "GET /v1/audit", "GET /v1/status",
			"POST /v1/access-requests/", "GET /v1/access-requests", "GET /v1/access-requests/x", "POST /v1/access-requests/x/approve", "POST /v1/access-requests/x/deny",
			"GET /v1/grants?agent=x", "POST /v1/grants/x/revoke", "POST /v1/ssh/sign", "POST /v1/ssh/sign/req_x", "POST /v1/ssh/request", "POST /v1/ssh/request?ask_again=true", "GET /v1/ssh/machines", "GET /v1/ssh/ca", "GET /v1/ssh/window/h/g", "GET /v1/health", "GET /dashboard",
			"POST /v1/resolve-approved", "GET /v1/machines", "DELETE /v1/machines/nas", "POST /v1/machines/nas/confirm", "PUT /v1/machines/nas/addresses",
			"PUT /v1/machines/nas/sockets/x", "DELETE /v1/machines/nas/sockets/x", "POST /v1/machines/nas/rules", "DELETE /v1/machines/nas/rules/0a0b0c0d",
			"HEAD /v1/whoami", "GET /v1/whoami/", "GET /v1/whoami?x=1", "GET //v1/whoami", "POST /v1/resolve/", "OPTIONS /v1/whoami",
			"POST /v1/resolve?dry_run=true&x=1", "POST /v1/resolve?dry_run=false", "POST /v1/resolve?", "GET /", "GET /dashboard/",
			"GET /v1/secrets/a", "PUT /v1/secrets/a", "DELETE /v1/secrets/a", "GET /v1/policy/check?path=a&check=allow_unseal",
			"POST /v1/agent-tokens/remove", "POST /v1/agent-tokens/set", "PATCH /v1/agents/x/identity", "GET /v1/agents/x/seal-key",
			"POST /v1/access-requests/x/approve-limited", "POST /v1/token/mint", "GET /v1/approval/x", "POST /v1/machine/enroll", "POST /v1/machines", "GET /nothing",
		} {
			method, target, _ := strings.Cut(c, " ")
			refuse(method, target)
		}
		e.want(e.resolve("test/a"), 200, "")
		e.want(e.send("GET", "/v1/whoami", e.headers(appFacts), ""), 200, "")
		e.want(e.send("GET", "/v1/machine/config", e.headers(""), ""), 200, "")
	})
}

// A-CR-7: Go answers HTTP/1's OPTIONS * itself: nothing in it, nothing looked up.
func TestOptionsStar(t *testing.T) {
	e := newMachineEnv(t, false)
	c, err := tls.Dial("tcp", e.ts.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	e.lookups = 0
	fmt.Fprintf(c, "OPTIONS * HTTP/1.1\r\nHost: x\r\nAuthorization: PhoenixMachine %s:%s\r\nConnection: close\r\n\r\n", e.id, e.key)
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != 200 || len(body) != 0 || e.lookups != 0 {
		t.Errorf("%d, %d bytes of body, %d lookups, %v", resp.StatusCode, len(body), e.lookups, err)
	}
}

// A-ID-2: a token caller's facts header changes nothing about it.
func TestTokenCallerFactsIgnored(t *testing.T) {
	e := newMachineEnv(t, false)
	h := http.Header{"Authorization": {"Bearer old-token"}}
	without := e.send("GET", "/v1/whoami", h, "")
	h.Set("X-Phoenix-Caller", factsHeader(appFacts))
	h.Set("X-Phoenix-Denial-Origin", "machine-gate")
	with := e.send("GET", "/v1/whoami", h, "")
	if with.body != without.body || with.json()["attested"] != false || with.json()["agent"] != "worker" || with.hdr.Get("X-Phoenix-Denial-Origin") != "" {
		t.Errorf("without %v, with %v", without, with)
	}
}

// A-LIM-4, A-LIM-7: stated limits. A copy of the key works as every socket of
// its machine, and whoever manages machines can give one any identity.
func TestMachineStatedLimits(t *testing.T) {
	e := newMachineEnv(t, false)
	e.allow("nas", "power", "admin")
	h := e.headers(`{"v":1,"socket":"power","uid":4242}`)
	if a := e.send("POST", "/v1/resolve", h, refsBody("other/b")); a.refCode("other/b") != "" {
		t.Errorf("%v", a)
	}
}

// A-EN-4, T-E-9: every admin route needs admin on machines and on agents, with
// a token.
func TestMachineAdminRights(t *testing.T) {
	e := newMachineEnv(t, false)
	e.admin("POST", "/v1/agents", `{"name":"m-only","token":"m-token","permissions":[{"path":"machines","actions":["admin"]}]}`, 200)
	e.admin("POST", "/v1/agents", `{"name":"a-only","token":"a-token","permissions":[{"path":"agents","actions":["admin"]}]}`, 200)
	sess := e.mint("admin-token")
	before, _ := os.ReadFile(filepath.Join(e.dir, "machines.json"))
	for _, c := range [][3]string{
		{"POST", "/v1/machines", `{"name":"x"}`}, {"POST", "/v1/machines", `{"name":"nas","again":true}`}, {"GET", "/v1/machines", ""},
		{"POST", "/v1/machines/nas/confirm", `{}`}, {"DELETE", "/v1/machines/nas?id=" + e.id, ""},
		{"PUT", "/v1/machines/nas/addresses", `{"any":true}`}, {"PUT", "/v1/machines/nas/sockets/x", `{"identity":"admin"}`},
		{"DELETE", "/v1/machines/nas/sockets/app", ""}, {"POST", "/v1/machines/nas/rules", `{}`}, {"DELETE", "/v1/machines/nas/rules/0a0b0c0d", ""},
	} {
		for name, h := range map[string]http.Header{
			"nobody": {}, "machines only": {"Authorization": {"Bearer m-token"}}, "agents only": {"Authorization": {"Bearer a-token"}},
			"session": {"Authorization": {"Bearer " + sess}}, "machine": e.headers(appFacts),
		} {
			e.srv.authRL = newRateLimiter()
			if a := e.send(c[0], c[1], h, c[2]); a.code != 401 && a.code != 403 {
				t.Errorf("%s %s as %s: %v", c[0], c[1], name, a)
			}
		}
	}
	if after, _ := os.ReadFile(filepath.Join(e.dir, "machines.json")); string(after) != string(before) {
		t.Error("a refused call changed the machines file")
	}
}

// The admin routes end to end: answers, errors and one audit line each.
func TestMachineAdminRoutes(t *testing.T) {
	e := newMachineEnv(t, false)
	add := e.admin("POST", "/v1/machines", `{"name":"box"}`, 201)
	id, code := add["id"].(string), add["code"].(string)
	if len(code) != 19 || add["expires_in"] != 600.0 || !machine.ValidID(id) {
		t.Errorf("add %v", add["id"])
	}
	e.admin("POST", "/v1/machines", `{"name":"box"}`, 409)
	e.admin("POST", "/v1/machines", `{"name":"ghost","again":true}`, 404)
	e.admin("POST", "/v1/machines", `{"name":"../x"}`, 400)
	e.admin("POST", "/v1/machines", `{"name":"y","extra":1}`, 400)
	key := machine.NewKey()
	en := e.send("POST", "/v1/machine/enroll", nil, enrolBody(code, key)).json()
	confirm := fmt.Sprintf(`{"enrolment_id":%q,"fingerprint":%q}`, en["enrolment_id"], machine.Fingerprint(crypto.HashToken(key)))
	e.admin("POST", "/v1/machines/box/confirm", strings.Replace(confirm, `"fingerprint":"`, `"fingerprint":"0000`, 1), 403)
	e.admin("POST", "/v1/machines/ghost/confirm", confirm, 404)
	e.admin("POST", "/v1/machines/box/confirm", confirm, 200)
	e.admin("POST", "/v1/machines/box/confirm", confirm, 200)
	e.admin("PUT", "/v1/machines/box/addresses", `{"addresses":["nowhere"]}`, 400)
	e.admin("PUT", "/v1/machines/ghost/addresses", `{"any":true}`, 404)
	if m := e.admin("PUT", "/v1/machines/box/addresses", `{"addresses":["::ffff:192.0.2.7"]}`, 200); !reflect.DeepEqual(m["allowed_addresses"], []any{"192.0.2.7"}) {
		t.Errorf("addresses %v", m)
	}
	e.admin("PUT", "/v1/machines/box/sockets/s", `{"identity":"ghost"}`, 404)
	e.admin("PUT", "/v1/machines/ghost/sockets/s", `{"identity":"app"}`, 404)
	e.admin("PUT", "/v1/machines/box/sockets/S", `{"identity":"app"}`, 400)
	e.allow("box", "s", "app")
	e.admin("DELETE", "/v1/machines/box/sockets/nope", "", 404)
	e.admin("DELETE", "/v1/machines/box/sockets/s", "", 200)
	e.admin("DELETE", "/v1/machines/box", "", 400)
	e.admin("DELETE", "/v1/machines/box?id="+e.id, "", 409)
	e.admin("DELETE", "/v1/machines/box?id="+id, "", 200)
	e.admin("DELETE", "/v1/machines/box?id="+id, "", 404)
	e.resolve("test/a")
	list := e.admin("GET", "/v1/machines", "", 200)
	m := list["machines"].([]any)[0].(map[string]any)
	if list["storage_warning"] != false || m["status"] != "active" || m["last_seen"] == nil || m["sockets"].([]any)[0].(map[string]any)["identity_ok"] != true {
		t.Errorf("list %v", list)
	}
	count := map[string]int{}
	for _, l := range e.lines(audit.QueryOptions{Path: "box"}) {
		count[l.Action]++
		if l.Action != "machine.enroll" && l.Agent != "admin" {
			t.Errorf("line %+v", l)
		}
	}
	want := map[string]int{"machine.add": 1, "machine.enroll": 1, "machine.confirm": 1, "machine.addresses": 1, "machine.allow": 1, "machine.disallow": 1, "machine.remove": 1}
	if !reflect.DeepEqual(count, want) {
		t.Errorf("audit lines %v, want %v", count, want)
	}
	b, _ := os.ReadFile(filepath.Join(e.dir, "audit.log"))
	for _, s := range []string{key, code, strings.ReplaceAll(code, "-", ""), e.key} {
		if strings.Contains(string(b), s) {
			t.Error("the audit log holds a key or a code")
		}
	}
}

// T-MS-21: no mapping exists unless the serial is in the ACL file.
func TestAllowNeedsSavedSerial(t *testing.T) {
	e := newMachineEnv(t, false)
	old := `{"agents":{"admin":{"name":"admin","token_hash":"` + crypto.HashToken("admin-token") + `","permissions":[{"path":"*","actions":["admin"]}]},` +
		`"svc":{"name":"svc","token_hash":"sha256:x","permissions":[]}}}`
	path := filepath.Join(e.dir, "sub", "acl.json")
	if err := os.Mkdir(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	a, err := acl.New(path)
	if err != nil {
		t.Fatal(err)
	}
	e.srv.acl = a
	writable := breakDir(t, filepath.Dir(path))
	if code, body := e.do("PUT", "/v1/machines/nas/sockets/svc", "admin-token", `{"identity":"svc"}`); code != 500 || !strings.Contains(body, machine.CodeSaveFailed) {
		t.Errorf("allow with an unsaved serial: %d", code)
	}
	list, _ := e.store.List()
	if _, ok := list[0].Sockets["svc"]; ok {
		t.Error("mapped without a saved serial")
	}
	writable()
	e.allow("nas", "svc", "svc")
	list, _ = e.store.List()
	var file acl.ACLConfig
	b, _ := os.ReadFile(path)
	if err := json.Unmarshal(b, &file); err != nil || file.Agents["svc"].Serial == "" || list[0].Sockets["svc"].Serial != file.Agents["svc"].Serial {
		t.Error("the mapping's serial is not svc's in the file:", err)
	}
}

// A slow body on an admin route does nothing once the admin's token was
// replaced.
func TestMachineRoutesAfterTokenReplaced(t *testing.T) {
	for _, c := range [][3]string{
		{"POST", "/v1/machines", `{"name":"x"}`}, {"PUT", "/v1/machines/nas/sockets/x", `{"identity":"admin"}`},
		{"PUT", "/v1/machines/nas/addresses", `{"any":true}`}, {"POST", "/v1/machines/nas/confirm", `{}`},
		{"POST", "/v1/agent-tokens/set", `{"name":"app","token":"fake"}`}, {"POST", "/v1/agent-tokens/remove", `{"name":"worker"}`},
	} {
		e := newMachineEnv(t, false)
		if err := e.srv.acl.UpdateAgent("worker", "old-token", []acl.Permission{{Path: "*", Actions: []acl.Action{acl.ActionAdmin}}}); err != nil {
			t.Fatal(err)
		}
		before, _ := os.ReadFile(filepath.Join(e.dir, "machines.json"))
		code, _ := e.doReader(c[0], c[1], "old-token", &hookBody{Reader: strings.NewReader(c[2]), hook: func() {
			if err := e.srv.acl.UpdateAgent("worker", "new-token", nil); err != nil {
				t.Error(err)
			}
		}})
		after, _ := os.ReadFile(filepath.Join(e.dir, "machines.json"))
		if code != 401 || string(before) != string(after) || e.srv.acl.HasToken("app") || !e.srv.acl.HasToken("worker") {
			t.Errorf("%s %s: %d", c[0], c[1], code)
		}
	}
}

// jsonField sends one request as a token and returns one field of the answer.
func jsonField(t *testing.T, e *machineEnv, method, path, tok, body string, want int, field string) string {
	t.Helper()
	code, out := e.do(method, path, tok, body)
	if code != want {
		t.Fatalf("%s %s: %d, want %d", method, path, code, want)
	}
	var m map[string]any
	json.Unmarshal([]byte(out), &m)
	s, _ := m[field].(string)
	return s
}

// An admin who loses a right while the body is on its way changes nothing.
func TestMachineRoutesAfterRightLost(t *testing.T) {
	admin := func(paths ...string) (out []acl.Permission) {
		for _, p := range paths {
			out = append(out, acl.Permission{Path: p, Actions: []acl.Action{acl.ActionAdmin}})
		}
		return out
	}
	for _, c := range []struct{ method, path, body string }{
		{"POST", "/v1/machines", `{"name":"x"}`}, {"PUT", "/v1/machines/nas/sockets/x", `{"identity":"admin"}`},
		{"PUT", "/v1/machines/nas/addresses", `{"any":true}`}, {"POST", "/v1/machines/nas/confirm", `{}`},
		{"POST", "/v1/agent-tokens/set", `{"name":"app","token":"fake"}`}, {"POST", "/v1/agent-tokens/remove", `{"name":"narrow"}`},
	} {
		for _, left := range [][]string{{"machines"}, {"agents"}} {
			if strings.HasPrefix(c.path, "/v1/agent-tokens") && left[0] == "agents" {
				continue // that right is all those need
			}
			e := newMachineEnv(t, false)
			e.admin("POST", "/v1/agents", `{"name":"narrow","token":"narrow-token","permissions":[]}`, 200)
			if err := e.srv.acl.UpdateAgent("worker", "old-token", admin("machines", "agents")); err != nil {
				t.Fatal(err)
			}
			before, _ := os.ReadFile(filepath.Join(e.dir, "machines.json"))
			code, _ := e.doReader(c.method, c.path, "old-token", &hookBody{Reader: strings.NewReader(c.body), hook: func() {
				if err := e.srv.acl.UpdateAgent("worker", "old-token", admin(left...)); err != nil {
					t.Error(err)
				}
			}})
			after, _ := os.ReadFile(filepath.Join(e.dir, "machines.json"))
			if code != 403 || string(before) != string(after) || e.srv.acl.HasToken("app") || !e.srv.acl.HasToken("narrow") {
				t.Errorf("%s %s with only %s left: %d", c.method, c.path, left[0], code)
			}
		}
	}
}

// A-EN-2, A-EN-6: a code redeemed by somebody else first never activates
// anything without the string on the real machine's screen, and the key in use
// is untouched throughout.
func TestStolenCode(t *testing.T) {
	e := newMachineEnv(t, false)
	add := e.admin("POST", "/v1/machines", `{"name":"nas","again":true}`, 201)
	thief := machine.NewKey()
	if a := e.send("POST", "/v1/machine/enroll", nil, enrolBody(add["code"].(string), thief)); a.code != 200 {
		t.Fatalf("thief: %v", a)
	}
	mine := machine.NewKey()
	if a := e.send("POST", "/v1/machine/enroll", nil, enrolBody(add["code"].(string), mine)); a.denial() != machine.CodeEnrolUsed {
		t.Errorf("the real machine: %v", a)
	}
	confirm := fmt.Sprintf(`{"enrolment_id":%q,"fingerprint":%q}`, add["enrolment_id"], machine.Fingerprint(crypto.HashToken(mine)))
	if m := e.admin("POST", "/v1/machines/nas/confirm", confirm, 403); m["code"] != machine.CodeFingerprintMismatch {
		t.Error("the confirm was not refused for its fingerprint")
	}
	old := e.key
	check := func(when string, code int, denial string, status string) {
		t.Helper()
		e.key = thief
		e.want(e.resolve("test/a"), code, denial)
		if a := e.send("GET", "/v1/machine/config", e.headers(""), ""); status == "" {
			e.want(a, 401, CodeMachineUnknown)
		} else if !reflect.DeepEqual(a.json(), map[string]any{"status": status, "name": "nas"}) {
			t.Errorf("%s: the thief's config: %v", when, a)
		}
		e.key = old
		if a := e.resolve("test/a"); a.refCode("test/a") != "" {
			t.Errorf("%s: the old key: %v", when, a)
		}
	}
	check("waiting", 403, CodeMachineNotConfirmed, "awaiting_confirm")
	e.clock = e.clock.Add(601 * time.Second)
	check("after the deadline", 401, CodeMachineUnknown, "")
	if m, _ := e.store.Get("nas"); m.Pending != nil || m.Status() != "active" {
		t.Error("the pending enrolment is still there")
	}
}

// A missing or empty entry is not a delivery.
func TestRefCodeNeedsAValue(t *testing.T) {
	for body, want := range map[string]string{
		`{"values":{"phoenix://test/a":"synthetic-value"}}`: "",
		`{"values":{"phoenix://test/a":"another"}}`:         "WRONG VALUE",
		`{}`: "MISSING",
		`{"error_codes":{"phoenix://test/a":{}}}`:           "NO CODE",
		`{"error_codes":{"phoenix://test/a":null}}`:         "NO CODE",
		`{"error_codes":{"phoenix://test/a":{"code":"X"}}}`: "X",
		`nothing`: "NO ANSWER",
	} {
		if got := (answer{code: 200, body: body}).refCode("test/a"); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
	if got := (answer{code: 403, body: `{"values":{"phoenix://test/a":"synthetic-value"}}`}).refCode("test/a"); got != "NO ANSWER" {
		t.Errorf("a refusal counts as %q", got)
	}
}

// A-EN-2 on a first enrolment: a thief's key waits, learns no socket names and
// is served nothing, also after an admin confirmed another fingerprint.
func TestStolenFirstCode(t *testing.T) {
	e := newMachineEnv(t, false)
	add := e.admin("POST", "/v1/machines", `{"name":"fresh"}`, 201)
	e.allow("fresh", "app", "app")
	e.id, e.key = add["id"].(string), machine.NewKey()
	if a := e.send("POST", "/v1/machine/enroll", nil, enrolBody(add["code"].(string), e.key)); a.code != 200 {
		t.Fatalf("enrol: %v", a)
	}
	confirm := fmt.Sprintf(`{"enrolment_id":%q,"fingerprint":%q}`, add["enrolment_id"], machine.Fingerprint(crypto.HashToken(machine.NewKey())))
	if m := e.admin("POST", "/v1/machines/fresh/confirm", confirm, 403); m["code"] != machine.CodeFingerprintMismatch {
		t.Error("the confirm was not refused for its fingerprint")
	}
	if m, _ := e.store.Get("fresh"); m.Active != nil {
		t.Error("the machine is active")
	}
	e.want(e.resolve("test/a"), 403, CodeMachineNotConfirmed)
	if a := e.send("GET", "/v1/machine/config", e.headers(""), ""); !reflect.DeepEqual(a.json(), map[string]any{"status": "awaiting_confirm", "name": "fresh"}) {
		t.Errorf("config: %v", a)
	}
}
