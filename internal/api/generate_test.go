package api

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

// Generating stores a value nobody is told: not in the answer, the audit log or
// the server log, and an existing secret is replaced only when asked.
func TestGenerateNeverShowsTheValue(t *testing.T) {
	e, _ := lookEnv(t, true)
	logs := captureLog(t)
	var answers []*httptest.ResponseRecorder
	stored := func(path string) string {
		t.Helper()
		s, err := e.srv.backend.Get(path)
		if err != nil {
			t.Fatal(err)
		}
		return s.Value
	}
	gen := func(path, body string) *httptest.ResponseRecorder {
		w := e.do("POST", "/v1/generate/"+path, adminTok, body)
		answers = append(answers, w)
		return w
	}
	m := expect(t, gen("made/default", `{"description":"for tests"}`), 200, "")
	if m["path"] != "made/default" || m["value"] != nil {
		t.Fatal("unexpected answer")
	}
	first := stored("made/default")
	expect(t, gen("made/default", `{}`), http.StatusConflict, "")
	if stored("made/default") != first {
		t.Fatal("replaced without being told to")
	}
	expect(t, gen("made/default", `{"overwrite":true,"length":40,"characters":"hex"}`), 200, "")
	second := stored("made/default")
	if !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(second) || second == first {
		t.Fatal("overwrite did not make a new hex secret of 40 characters")
	}
	if md, _ := e.srv.backend.Metadata("made/default"); md.Description != "for tests" {
		t.Fatal("overwriting lost the description")
	}
	for _, bad := range []string{`{"length":3}`, `{"characters":"digits"}`, `{"value":"given"}`, `{"length":100000}`} {
		expect(t, gen("made/bad", bad), http.StatusBadRequest, "")
	}
	expect(t, e.do("POST", "/v1/generate/dev/new", courierTok, `{}`), http.StatusForbidden, CodeACLDenied) // needs write
	_, raw := queryAPIAuditEntries(t, e.srv, adminTok)
	out := raw + logs.String()
	for _, w := range answers {
		out += w.Body.String()
	}
	if strings.Contains(out, first) || strings.Contains(out, second) {
		t.Fatal("a generated value was shown")
	}
}
