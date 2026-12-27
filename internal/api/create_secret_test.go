package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/phoenixsec/phoenix/internal/acl"
)

// postSecret calls POST /v1/secrets/<path> and returns the status.
func postSecret(srv *Server, token, path, value string) int {
	r := httptest.NewRequest("POST", "/v1/secrets/"+path, strings.NewReader(`{"value":"`+value+`"}`))
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, r)
	return w.Code
}

// POST creates a secret and never replaces one, whatever the caller may read.
func TestCreateSecretNeverReplaces(t *testing.T) {
	srv, admin := setupTestServer(t)
	if err := srv.acl.AddAgent("blind", "blind-token", []acl.Permission{{Path: "test/*", Actions: []acl.Action{acl.ActionWrite}}}); err != nil {
		t.Fatal(err)
	}
	putSecret(t, srv, admin, "test/taken", setSecretRequest{Value: "first"})

	for _, step := range []struct {
		token, path string
		want        int
	}{
		{"blind-token", "test/taken", http.StatusConflict},
		{admin, "test/taken", http.StatusConflict},
		{"blind-token", "test/free", http.StatusOK},
		{"blind-token", "test/free", http.StatusConflict},
		{"blind-token", "other/taken", http.StatusForbidden},
		{"reader-token", "test/taken", http.StatusForbidden}, // no write: learns nothing
		{"reader-token", "test/missing", http.StatusForbidden},
	} {
		if got := postSecret(srv, step.token, step.path, "second"); got != step.want {
			t.Errorf("POST %s: %d, want %d", step.path, got, step.want)
		}
	}
	if s, err := srv.backend.Get("test/taken"); err != nil || s.Value != "first" {
		t.Error("the existing secret was replaced")
	}
}

// TestAgentPut protects writes even when the caller cannot list the path.
func TestAgentPut(t *testing.T) {
	srv, _ := setupTestServer(t)
	srv.SetUseWithoutSeeing(true)
	if err := srv.acl.AddAgent("writer", "writer-token", []acl.Permission{{Path: "test/*", Actions: []acl.Action{acl.ActionWrite}}}); err != nil {
		t.Fatal(err)
	}
	write := func(method, body string) int {
		r := httptest.NewRequest(method, "/v1/secrets/test/taken", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer writer-token")
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, r)
		return w.Code
	}
	const replace = `{"value":"second","overwrite":true}`
	if write("PUT", `{"value":"first"}`) != 200 || write("PUT", `{"value":"second"}`) != 409 || write("POST", replace) != 409 {
		t.Fatal("unexpected write decision")
	}
	if got, err := srv.backend.Get("test/taken"); err != nil || got.Value != "first" {
		t.Fatal("value changed")
	}
	if write("PUT", replace) != 200 {
		t.Fatal("explicit replacement refused")
	}
	for _, kind := range []string{"person", "service"} {
		if _, err := srv.acl.SetLabels("writer", acl.LabelChange{Kind: &kind}); err != nil {
			t.Fatal(err)
		}
		if write("PUT", `{"value":"third"}`) != 200 {
			t.Errorf("%s replacement refused", kind)
		}
	}
}
