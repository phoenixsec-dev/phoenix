package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func withMockServer(t *testing.T, handler http.HandlerFunc, fn func()) {
	t.Helper()

	ts := httptest.NewServer(handler)
	defer ts.Close()

	oldURL := serverURL
	oldToken := token
	oldClient := httpClient
	serverURL = ts.URL
	token = "test-token"
	httpClient = ts.Client()
	defer func() {
		serverURL = oldURL
		token = oldToken
		httpClient = oldClient
	}()

	fn()
}

func TestCmdExportFailsOnListNon200(t *testing.T) {
	withMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte(`{"error":"list failed"}`))
	}, func() {
		err := cmdExport(nil)
		if err == nil {
			t.Fatal("expected error for non-200 list")
		}
		if !strings.Contains(err.Error(), "HTTP 500") {
			t.Fatalf("error = %v, want HTTP 500", err)
		}
	})
}

func TestCmdExportFailsOnSecretGetNon200(t *testing.T) {
	withMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/secrets/":
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"paths":["app/key"]}`))
		case "/v1/secrets/app/key":
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte(`{"error":"denied"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}, func() {
		err := cmdExport(nil)
		if err == nil {
			t.Fatal("expected error for non-200 secret read")
		}
		if !strings.Contains(err.Error(), `exporting "app/key"`) {
			t.Fatalf("error = %v, want exporting context", err)
		}
		if !strings.Contains(err.Error(), "HTTP 403") {
			t.Fatalf("error = %v, want HTTP 403", err)
		}
	})
}

// A name that a .env line cannot hold would come back as another name, or as a
// comment. Export says so before it reads a value; -f json still works.
func TestCmdExportRefusesNamesEnvCannotHold(t *testing.T) {
	t.Setenv("PHOENIX_SEAL_KEY", "")
	for path, refused := range map[string]bool{
		"app/a=b": true, "app/#old": true, "app/two words": true, "app/a\nb": true, "app/a\tb": true, "app/sub/a=b": true,
		"app/key": false, "app/key#old": false, "app/server.crt": false, "app/2fa": false, "a=b/key": false,
	} {
		reads := 0
		withMockServer(t, func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/") {
				json.NewEncoder(w).Encode(map[string]any{"paths": []string{"app/first", path}})
				return
			}
			reads++
			w.Write([]byte(`{"value":"fake"}`))
		}, func() {
			var err error
			out := captureStdout(t, func() { err = cmdExport([]string{"app/"}) })
			if (err != nil) != refused {
				t.Errorf("%q: err = %v, want refused %v", path, err, refused)
			}
			if refused && (out != "" || reads > 0 || !strings.Contains(err.Error(), "-f json")) {
				t.Errorf("%q: %d bytes printed, %d values read, err = %v", path, len(out), reads, err)
			}
			captureStdout(t, func() { err = cmdExport([]string{"app/", "-f", "json"}) })
			if err != nil {
				t.Errorf("%q as JSON: %v", path, err)
			}
		})
	}
}

func TestCmdAuditUsesURLEncoding(t *testing.T) {
	withMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/audit" {
			t.Fatalf("path = %q, want /v1/audit", r.URL.Path)
		}
		if got := r.URL.Query().Get("agent"); got != "alice&bob" {
			t.Fatalf("agent query = %q, want %q", got, "alice&bob")
		}
		if got := r.URL.Query().Get("limit"); got != "10" {
			t.Fatalf("limit query = %q, want %q", got, "10")
		}
		if got := r.URL.Query().Get("since"); got != "2026-03-01T05:00:00Z" {
			t.Fatalf("since query = %q, want %q", got, "2026-03-01T05:00:00Z")
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"entries":[]}`))
	}, func() {
		err := cmdAudit([]string{"--last", "10", "--agent", "alice&bob", "--since", "2026-03-01T05:00:00Z"})
		if err != nil {
			t.Fatalf("cmdAudit error: %v", err)
		}
	})
}

// A search the server cut short prints a note on stderr, not silence.
func TestCmdAuditWarnsWhenTruncated(t *testing.T) {
	withMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"entries":[],"truncated":true}`))
	}, func() {
		out := captureStderr(t, func() {
			if err := cmdAudit([]string{"--agent", "nobody"}); err != nil {
				t.Fatalf("cmdAudit error: %v", err)
			}
		})
		if !strings.Contains(out, "only the newest part") {
			t.Fatalf("stderr = %q", out)
		}
	})
}
