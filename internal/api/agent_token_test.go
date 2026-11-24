package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A session token is not an agent token. With sessions on, anything starting
// with phxs_ is checked as a session, so such an agent could never log in. With
// sessions off it worked: a token meant to expire became one that never does.
func TestSessionTokenRefusedAsAgentToken(t *testing.T) {
	for name, sessions := range map[string]bool{"sessions on": true, "sessions off": false} {
		t.Run(name, func(t *testing.T) {
			e := newCredEnv(t)
			tok := e.mint("old-token")
			if !sessions {
				e.srv.sessions = nil
			}
			for _, force := range []string{"", "?force=true"} {
				for _, agent := range []string{"worker", "fresh"} {
					r := httptest.NewRequest("POST", "/v1/agents"+force, strings.NewReader(
						`{"name":"`+agent+`","token":"`+tok+`","permissions":[{"path":"test/*","actions":["list"]}]}`))
					r.Header.Set("Authorization", "Bearer admin-token")
					w := httptest.NewRecorder()
					e.srv.ServeHTTP(w, r)
					if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "session token") {
						t.Errorf("%s%s: status %d, want 400 saying it is a session token", agent, force, w.Code)
					}
					if strings.Contains(w.Body.String(), tok) {
						t.Error("the answer repeats the token")
					}
				}
			}
			if code, _ := e.do("GET", "/v1/whoami", "old-token", ""); code != http.StatusOK {
				t.Errorf("the agent's real token: %d, want 200", code)
			}
		})
	}
}
