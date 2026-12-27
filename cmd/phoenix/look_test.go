package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/phoenixsec/phoenix/internal/acl"
	"github.com/phoenixsec/phoenix/internal/api"
	"github.com/phoenixsec/phoenix/internal/audit"
	"github.com/phoenixsec/phoenix/internal/config"
	"github.com/phoenixsec/phoenix/internal/crypto"
	"github.com/phoenixsec/phoenix/internal/grant"
	"github.com/phoenixsec/phoenix/internal/policy"
	"github.com/phoenixsec/phoenix/internal/session"
	"github.com/phoenixsec/phoenix/internal/store"
)

// lookServer is a real API server where agents use secrets without seeing them,
// with app/one and app/two in it. This process is its agent "worker".
type lookServer struct {
	srv     *api.Server
	backend *store.FileBackend
	acl     *acl.ACL
	grants  *grant.Store
	audit   string
}

// newLookServer starts one; approved values are handed out only sealed if
// requireSealed is set.
func newLookServer(t *testing.T, requireSealed bool) *lookServer {
	t.Helper()
	dir := t.TempDir()
	key, err := crypto.GenerateAndSaveMasterKey(filepath.Join(dir, "master.key"))
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check(err)
	st, err := store.New(filepath.Join(dir, "store.json"), key)
	check(err)
	s := &lookServer{backend: store.NewFileBackend(st), audit: filepath.Join(dir, "audit.log")}
	s.acl, err = acl.New(filepath.Join(dir, "acl.json"))
	check(err)
	check(s.acl.AddAgent("worker", "worker-token", []acl.Permission{{Path: "app/*", Actions: []acl.Action{acl.ActionList, acl.ActionReadValue, acl.ActionWrite}}}))
	for _, n := range []string{"one", "two"} {
		check(s.backend.Set("app/"+n, "synthetic-"+n, "test", "", nil))
	}
	al, err := audit.NewLogger(s.audit)
	check(err)
	t.Cleanup(func() { al.Close() })
	s.srv = api.NewServer(s.backend, s.acl, al, s.audit)
	s.srv.SetUseWithoutSeeing(true)
	s.grants, err = grant.Open(grant.Options{Path: filepath.Join(dir, "grants.json"), Audit: api.NewGrantAuditSink(al),
		AgentExists: func(n string) bool { _, err := s.acl.GetAgent(n); return err == nil }, TokenCurrent: api.NewTokenCheck(s.acl),
		Always: api.NewAlwaysRules(s.acl)})
	check(err)
	s.srv.SetGrantStore(s.grants)
	set := (&config.Config{AccessRequests: config.NewInstallAccessRequests()}).AccessRequestsSettings()
	set.RequireSealed = requireSealed
	s.srv.SetAccessRequests(set)
	ss, err := session.NewStore(time.Hour)
	check(err)
	t.Cleanup(ss.Stop)
	check(s.srv.SetSessionStore(ss))
	s.srv.SetSessionRoles(map[string]config.RoleConfig{"narrow": {Namespaces: []string{"other/**"}, Actions: []string{"list", "read_value"}, BootstrapTrust: []string{"bearer"}},
		"lister": {Namespaces: []string{"app/**"}, Actions: []string{"list"}, BootstrapTrust: []string{"bearer"}}})

	ts := httptest.NewServer(s.srv)
	oldURL, oldToken, oldClient := serverURL, token, httpClient
	serverURL, token, httpClient = ts.URL, "worker-token", ts.Client()
	t.Cleanup(func() { ts.Close(); serverURL, token, httpClient = oldURL, oldToken, oldClient })
	t.Setenv("PHOENIX_TOKEN", "worker-token")
	t.Setenv("PHOENIX_ROLE", "")
	t.Setenv("PHOENIX_SEAL_KEY", "")
	t.Setenv("PHOENIX_KEY_DIR", "")
	t.Setenv("HOME", t.TempDir())
	return s
}

// approveAll says yes, once, to everything that waits.
func (s *lookServer) approveAll(t *testing.T) {
	t.Helper()
	for _, rq := range s.grants.ListRequests("", grant.StatusPending) {
		if _, _, err := s.srv.ApproveAccessRequestAs(rq.ID, "dashboard@192.0.2.9", "192.0.2.9", grant.Approval{SealKey: rq.SealKey}); err != nil {
			t.Fatal(err)
		}
	}
}

// runCmd is one command's output and error together.
func runCmd(t *testing.T, f func([]string) error, args ...string) (string, error) {
	t.Helper()
	var err error
	out := captureStdout(t, func() { err = f(args) })
	return out, err
}

// The whole way for an agent: refused with what to do instead, exec works, a
// person approves a look, and get, resolve, export and MCP each show it once.
func TestAgentLooksOnlyWithApproval(t *testing.T) {
	for _, sealed := range []bool{false, true} {
		s := newLookServer(t, sealed)
		ask := func(paths ...string) {
			t.Helper()
			if _, err := runCmd(t, cmdRequest, append(paths, "--look", "--reason", "why")...); err != nil {
				t.Fatal(err)
			}
			s.approveAll(t)
		}
		refused := func(f func([]string) error, args ...string) string {
			t.Helper()
			out, err := runCmd(t, f, args...)
			if err == nil || strings.Contains(out+err.Error(), "synthetic-") || !strings.Contains(err.Error(), "USE_OR_ASK") {
				t.Fatalf("%v: not refused as it should be (%d bytes)", args, len(out))
			}
			return err.Error()
		}
		msg := refused(cmdGet, "app/one")
		if !strings.Contains(msg, "phoenix exec --redact-output --env NAME=phoenix://app/one -- <command>") || !strings.Contains(msg, `phoenix request app/one --look --reason "why"`) {
			t.Fatalf("the refusal does not say what to do: %s", msg)
		}
		refused(cmdResolve, "phoenix://app/one")
		key, err := loadSealKeyForRequest()
		if err != nil {
			t.Fatal(err)
		}
		res, err := resolveForExec(context.Background(), []string{"phoenix://app/one"}, key)
		if err != nil || res.values["phoenix://app/one"] != "synthetic-one" {
			t.Fatalf("exec: %v %v", res.errs, err)
		}

		ask("app/one")
		if out, err := runCmd(t, cmdGet, "app/one"); err != nil || out != "synthetic-one" {
			t.Fatalf("approved get: %d bytes, %v", len(out), err)
		}
		refused(cmdGet, "app/one")

		ask("app/one", "app/two")
		if out, err := runCmd(t, cmdResolve, "phoenix://app/one", "phoenix://app/two"); err != nil || !strings.Contains(out, "synthetic-one") || !strings.Contains(out, "synthetic-two") {
			t.Fatalf("approved resolve: %d bytes, %v", len(out), err)
		}

		// An export needs a yes for every secret, and spends none without.
		ask("app/one")
		if msg := refused(cmdExport, "app/"); !strings.Contains(msg, "1 of 2") || !strings.Contains(msg, "phoenix request app/two --look") {
			t.Fatalf("export: %s", msg)
		}
		ask("app/two")
		if out, err := runCmd(t, cmdExport, "app/"); err != nil || out != "ONE=synthetic-one\nTWO=synthetic-two\n" {
			t.Fatalf("approved export: %d bytes, %v", len(out), err)
		}
		refused(cmdExport, "app/")

		// MCP, also when it returns sealed tokens otherwise.
		if sealed {
			withSealKey(t, key)
		}
		for _, c := range [][2]string{{"phoenix_get", `{"path":"app/one"}`}, {"phoenix_resolve", `{"refs":["phoenix://app/one"]}`}} {
			if text, isErr := mcpDispatchTool(c[0], json.RawMessage(c[1]), nil); !isErr || !strings.Contains(text, "USE_OR_ASK") {
				t.Fatalf("%s was not refused (%d bytes)", c[0], len(text))
			}
			if text, isErr := mcpDispatchTool("phoenix_request_use", json.RawMessage(`{"paths":["app/one"],"reason":"why","look":true}`), nil); isErr {
				t.Fatal(text)
			}
			s.approveAll(t)
			if text, isErr := mcpDispatchTool(c[0], json.RawMessage(c[1]), nil); isErr || !strings.Contains(text, "synthetic-one") {
				t.Fatalf("%s: the approved look was not shown (%d bytes)", c[0], len(text))
			}
		}

		// A person is not asked anything.
		person := "person"
		if _, err := s.acl.SetLabels("worker", acl.LabelChange{Kind: &person}); err != nil {
			t.Fatal(err)
		}
		if out, err := runCmd(t, cmdExport, "app/"); err != nil || !strings.Contains(out, "synthetic-two") {
			t.Fatalf("a person's export: %d bytes, %v", len(out), err)
		}
	}
}

// A look belongs to the agent, so it works under a role that may not read the
// secret at all.
func TestApprovedLookUnderARole(t *testing.T) {
	s := newLookServer(t, false)
	if _, err := runCmd(t, cmdRequest, "app/one", "--look", "--reason", "why"); err != nil {
		t.Fatal(err)
	}
	s.approveAll(t)
	t.Setenv("PHOENIX_ROLE", "narrow")
	if out, err := runCmd(t, cmdGet, "app/one"); err != nil || out != "synthetic-one" {
		t.Fatalf("%d bytes, %v", len(out), err)
	}
	if out, err := runCmd(t, cmdGet, "app/one"); err == nil || !strings.Contains(err.Error(), "SCOPE_EXCEEDED") {
		t.Fatalf("the role's own refusal must stand: %d bytes, %v", len(out), err)
	}
}

// Two approved looks, and the second secret is gone: the first value, whose look
// is spent, is still shown, and the other is an error of its own.
func TestFailedLookDoesNotLoseTheOthers(t *testing.T) {
	for _, sealed := range []bool{false, true} {
		s := newLookServer(t, sealed)
		approve := func() {
			t.Helper()
			if err := s.backend.Set("app/two", "synthetic-two", "test", "", nil); err != nil {
				t.Fatal(err)
			}
			if _, err := runCmd(t, cmdRequest, "app/one", "app/two", "--look", "--reason", "why"); err != nil {
				t.Fatal(err)
			}
			s.approveAll(t)
			if err := s.backend.Delete("app/two"); err != nil {
				t.Fatal(err)
			}
		}
		approve()
		var out string
		var err error
		errOut := captureStderr(t, func() { out, err = runCmd(t, cmdResolve, "phoenix://app/one", "phoenix://app/two") })
		if err == nil || !strings.Contains(out, "synthetic-one") || !strings.Contains(errOut, "NOT_FOUND") {
			t.Fatalf("resolve: %d bytes, %q %v", len(out), errOut, err)
		}
		if sealed {
			key, err := loadSealKeyForRequest()
			if err != nil {
				t.Fatal(err)
			}
			withSealKey(t, key)
		}
		approve()
		text, isErr := mcpDispatchTool("phoenix_resolve", json.RawMessage(`{"refs":["phoenix://app/one","phoenix://app/two"]}`), nil)
		if !isErr || !strings.Contains(text, "synthetic-one") || !strings.Contains(text, "NOT_FOUND") {
			t.Fatalf("phoenix_resolve: %d bytes, error %v", len(text), isErr)
		}
	}
}

// Under a role that may only list, an export shows what was approved for the
// agent, and says what is missing only when something is approved.
func TestExportUnderAListOnlyRole(t *testing.T) {
	s := newLookServer(t, false)
	ask := func(path string) {
		t.Helper()
		t.Setenv("PHOENIX_ROLE", "")
		token = "worker-token" // a role run leaves its session there
		if _, err := runCmd(t, cmdRequest, path, "--look", "--reason", "why"); err != nil {
			t.Fatal(err)
		}
		s.approveAll(t)
		t.Setenv("PHOENIX_ROLE", "lister")
	}
	t.Setenv("PHOENIX_ROLE", "lister")
	// Asking only to use them would be refused as already allowed.
	if out, err := runCmd(t, cmdExport, "app/"); err == nil || out != "" || !strings.Contains(err.Error(), "ACTION_DENIED") || !strings.Contains(err.Error(), "phoenix request app/one app/two --look") {
		t.Fatalf("nothing approved: %d bytes, %v", len(out), err)
	}
	ask("app/two")
	if out, err := runCmd(t, cmdExport, "app/"); err == nil || out != "" || !strings.Contains(err.Error(), "phoenix request app/one --look") {
		t.Fatalf("one of two approved: %d bytes, %v", len(out), err)
	}
	ask("app/one")
	if out, err := runCmd(t, cmdExport, "app/"); err != nil || !strings.Contains(out, "synthetic-one") || !strings.Contains(out, "synthetic-two") {
		t.Fatalf("both approved: %d bytes, %v", len(out), err)
	}
}

// A person's export with one request-only secret in the middle needs a look at
// that one alone. An export never suggests a request that can't succeed.
func TestExportAsksOnlyForWhatItCan(t *testing.T) {
	s := newLookServer(t, false)
	set := s.srv.AccessRequestSettings()
	set.DenyPaths = []string{"app/two"}
	s.srv.SetAccessRequests(set)
	_, err := runCmd(t, cmdExport, "app/")
	if err == nil || !strings.Contains(err.Error(), "phoenix request app/one --look") || strings.Contains(err.Error(), "request app/one app/two") || !strings.Contains(err.Error(), "ask the user: app/two") {
		t.Fatalf("%v", err)
	}
	set.DenyPaths = nil
	s.srv.SetAccessRequests(set)

	person := "person"
	if _, err := s.acl.SetLabels("worker", acl.LabelChange{Kind: &person}); err != nil {
		t.Fatal(err)
	}
	pe, err := policy.Load([]byte(`{"attestation":{"app/two":{"request_only":true}}}`))
	if err != nil {
		t.Fatal(err)
	}
	s.srv.SetPolicy(pe)
	// What it may read is printed, as it always was, up to the refused one.
	if out, err := runCmd(t, cmdExport, "app/"); err == nil || out != "ONE=synthetic-one\n" || !strings.Contains(err.Error(), "REQUEST_ONLY") {
		t.Fatalf("request-only: %d bytes, %v", len(out), err)
	}
	if _, err := runCmd(t, cmdRequest, "app/two", "--look", "--reason", "why"); err != nil {
		t.Fatal(err)
	}
	s.approveAll(t)
	if out, err := runCmd(t, cmdExport, "app/"); err != nil || out != "ONE=synthetic-one\nTWO=synthetic-two\n" {
		t.Fatalf("with a look at the request-only one: %d bytes, %v", len(out), err)
	}
}

// A value read under a one-use approval is printed even when a later path is
// refused, and a look is not spent on an export that can't be finished.
func TestExportLosesNoSpentUse(t *testing.T) {
	s := newLookServer(t, false)
	s.srv.SetUseWithoutSeeing(false)
	pe, err := policy.Load([]byte(`{"attestation":{"app/*":{"request_only":true}}}`))
	if err != nil {
		t.Fatal(err)
	}
	s.srv.SetPolicy(pe)
	if err := s.backend.Set("app/three", "synthetic-three", "test", "", nil); err != nil {
		t.Fatal(err)
	}
	ask := func(args ...string) {
		t.Helper()
		if _, err := runCmd(t, cmdRequest, append(args, "--reason", "why")...); err != nil {
			t.Fatal(err)
		}
		for _, rq := range s.grants.ListRequests("", grant.StatusPending) {
			if _, _, err := s.srv.ApproveAccessRequestAs(rq.ID, "dashboard@192.0.2.9", "192.0.2.9", grant.Approval{Uses: 1, SealKey: rq.SealKey}); err != nil {
				t.Fatal(err)
			}
		}
	}
	ask("app/one")             // to use it
	ask("app/three", "--look") // to see it; app/two has nothing
	if out, err := runCmd(t, cmdExport, "app/"); err == nil || out != "ONE=synthetic-one\n" {
		t.Fatalf("%d bytes, %v", len(out), err)
	}
	for _, g := range s.grants.ListGrants("worker", false) {
		if g.Action == grant.ActionLook && g.UseCount != 0 {
			t.Fatal("the look was spent on an export that stopped")
		}
	}
}

// One sealed answer that can't be opened does not lose the others, and an answer
// that leaves a secret out is an error, not an empty value.
func TestBrokenLookAnswers(t *testing.T) {
	kp, err := crypto.GenerateSealKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	good, err := crypto.SealValue("a/good", "phoenix://a/good", "synthetic-good", &kp.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	send := func(answer map[string]any) resolveSender {
		return func(context.Context, string, map[string]string) (*http.Response, error) {
			w := httptest.NewRecorder()
			json.NewEncoder(w).Encode(answer)
			return w.Result(), nil
		}
	}
	bad := map[string]any{"ref": "phoenix://a/bad", "path": "a/bad"}
	for range 20 { // map order
		res, err := resolveBatch(context.Background(), send(map[string]any{"sealed_values": map[string]any{"phoenix://a/good": good, "phoenix://a/bad": bad}}),
			"look", false, []string{"phoenix://a/good", "phoenix://a/bad"}, &kp.PrivateKey)
		if err != nil || res.values["phoenix://a/good"] != "synthetic-good" || res.errs["phoenix://a/bad"] == "" {
			t.Fatalf("%d values, %v, %v", len(res.values), res.errs, err)
		}
	}
	withMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/secrets/a/":
			w.Write([]byte(`{"paths":["a/one","a/two"]}`))
		case "/v1/resolve-look":
			w.Write([]byte(`{"values":{"phoenix://a/one":"synthetic-one"}}`))
		case "/v1/resolve":
			w.Write([]byte(`{"values":{},"errors":{"phoenix://a/one":"no","phoenix://a/two":"no"},"error_codes":{"phoenix://a/one":{"code":"USE_OR_ASK"},"phoenix://a/two":{"code":"USE_OR_ASK"}}}`))
		default:
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte(`{"code":"USE_OR_ASK","error":"access_denied"}`))
		}
	}, func() {
		t.Setenv("PHOENIX_SEAL_KEY", "")
		t.Setenv("PHOENIX_KEY_DIR", t.TempDir())
		if out, err := runCmd(t, cmdExport, "a/"); err == nil || out != "" {
			t.Fatalf("%d bytes, %v", len(out), err)
		}
	})
}

// phoenix audit --would-refuse adds the reads up by identity.
func TestAuditWouldRefuse(t *testing.T) {
	s := newLookServer(t, false)
	s.srv.SetUseWithoutSeeing(false)
	for range 2 {
		if _, err := runCmd(t, cmdGet, "app/one"); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.acl.AddAgent("owner", "owner-token", []acl.Permission{{Path: "*", Actions: []acl.Action{acl.ActionAdmin}}}); err != nil {
		t.Fatal(err)
	}
	token = "owner-token"
	if out, err := runCmd(t, cmdAudit, "--would-refuse"); err != nil || !strings.Contains(out, "worker") || !strings.Contains(out, "2 reads") {
		t.Fatalf("%s %v", out, err)
	}
}
