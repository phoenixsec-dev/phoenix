package api

import (
	"net/http"
	"strings"

	"github.com/phoenixsec/phoenix/internal/audit"
	"github.com/phoenixsec/phoenix/internal/settings"
)

// The last check before an answer leaves. Agent sessions and the local
// service can be switched off on the dashboard's Settings page at any moment,
// also while one of their requests is reading. Rather than asking again in
// every handler, the answer to a read is held up here: if its kind of caller
// was switched off meanwhile, the caller gets the refusal instead. A change
// that was already made (a write) is answered as it went.

// lastCheck wraps w for a read, or returns it as it is.
func (s *Server) lastCheck(w http.ResponseWriter, r *http.Request) http.ResponseWriter {
	if s.switches == nil || !isRead(r) {
		return w
	}
	return &checkedWriter{ResponseWriter: w, s: s, r: r}
}

// isRead is a request that changes nothing: GET and HEAD, and the resolve
// endpoints, which only read although they are POSTs.
func isRead(r *http.Request) bool {
	return r.Method == http.MethodGet || r.Method == http.MethodHead ||
		(r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/v1/resolve"))
}

// checkedWriter decides when the status is written.
type checkedWriter struct {
	http.ResponseWriter
	s                *Server
	r                *http.Request
	decided, swallow bool
}

func (c *checkedWriter) WriteHeader(code int) {
	if !c.decided {
		c.decided = true
		// Errors too: "no such session" and "not yours" say different things.
		// A refusal for the switch, written already, goes out once as it is.
		if reason := c.s.switchedOff(c.r); reason != "" && !alreadyRefused(c.r) {
			c.swallow = true
			c.s.refuseSwitchedOff(c.ResponseWriter, c.r, reason)
			return
		}
	}
	if !c.swallow {
		c.ResponseWriter.WriteHeader(code)
	}
}

func (c *checkedWriter) Write(b []byte) (int, error) {
	if !c.decided {
		c.WriteHeader(http.StatusOK)
	}
	if c.swallow {
		return len(b), nil
	}
	return c.ResponseWriter.Write(b)
}

// switchedOff is the code for the caller's kind if it is switched off now.
func (s *Server) switchedOff(r *http.Request) string {
	rc, ok := r.Context().Value(callerKey{}).(*requestCaller)
	switch {
	case !ok:
	case rc.session && s.switches.Off(settings.Sessions):
		return CodeSessionsOff
	case rc.machine != nil && s.switches.Off(settings.LocalService):
		return CodeLocalServiceOff
	}
	return ""
}

// markRefused notes that the answer is a switch refusal already.
func markRefused(r *http.Request) {
	if rc, ok := r.Context().Value(callerKey{}).(*requestCaller); ok {
		rc.refused = true
	}
}

func alreadyRefused(r *http.Request) bool {
	rc, ok := r.Context().Value(callerKey{}).(*requestCaller)
	return ok && rc.refused
}

// refuseSwitchedOff answers in place of a read that would have gone out. Not
// one header of that answer stays (handleAuthError and refuseLocalServiceOff
// clear them): which ones it had would tell something.
func (s *Server) refuseSwitchedOff(w http.ResponseWriter, r *http.Request, code string) {
	if code == CodeLocalServiceOff {
		s.refuseLocalServiceOff(w, r)
		return
	}
	agent, sessionID := "", ""
	if rc, ok := r.Context().Value(callerKey{}).(*requestCaller); ok {
		agent, sessionID = rc.agent, rc.sessionID
	}
	// After the handler's own line: the answer it describes did not go out.
	s.logAudit(s.writeAudit(r, audit.Entry{Agent: agent, Action: "request", Path: r.Method + " " + r.URL.Path,
		Status: "denied", IP: clientIP(r), Reason: code, SessionID: sessionID}))
	handleAuthError(w, &sessionAuthError{code: code, err: errSessionsOff})
}

// refuseLocalServiceOff is the gate's own refusal, so the local service on the
// machine treats it as the gate's.
func (s *Server) refuseLocalServiceOff(w http.ResponseWriter, r *http.Request) {
	markRefused(r)
	for h := range w.Header() {
		w.Header().Del(h)
	}
	w.Header().Set("Cache-Control", "no-store")
	md, host := map[string]string{}, ""
	if rc, ok := r.Context().Value(callerKey{}).(*requestCaller); ok {
		for k, v := range rc.machine {
			md[k] = v
		}
		host = rc.caller.Host
	}
	s.refuseMachine(w, r, machineRefusal{status: http.StatusServiceUnavailable, code: CodeLocalServiceOff,
		detail: "the local service is switched off on this server", metadata: md, host: host})
}
