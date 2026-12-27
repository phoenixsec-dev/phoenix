// Package api implements the Phoenix REST API server.
package api

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"

	"github.com/phoenixsec/phoenix/internal/acl"
	"github.com/phoenixsec/phoenix/internal/audit"
	"github.com/phoenixsec/phoenix/internal/change"
	"github.com/phoenixsec/phoenix/internal/config"
	"github.com/phoenixsec/phoenix/internal/crypto"
	"github.com/phoenixsec/phoenix/internal/fsutil"
	"github.com/phoenixsec/phoenix/internal/grant"
	"github.com/phoenixsec/phoenix/internal/machine"
	"github.com/phoenixsec/phoenix/internal/policy"
	"github.com/phoenixsec/phoenix/internal/recognize"
	"github.com/phoenixsec/phoenix/internal/ref"
	"github.com/phoenixsec/phoenix/internal/session"
	"github.com/phoenixsec/phoenix/internal/settings"
	"github.com/phoenixsec/phoenix/internal/store"
)

// MaxRequestBodyBytes limits the size of request bodies to prevent DoS.
const MaxRequestBodyBytes = 1 << 20 // 1 MB

const callerAuditMetadataMaxValueLen = 256

// callerAuditHeaders is the exhaustive allowlist of caller-supplied headers
// captured as audit metadata, one family per integrating agent platform.
// Headers outside this table are never recorded.
//
// Every value here is an untrusted hint from the client: a caller may set any
// of them to anything. They exist so an audit entry can be traced back to the
// conversation, task, or tool that triggered it — never to decide anything.
// Adding a header to this table must not create a path into authentication,
// ACL, policy/attestation, session identity, role mapping, or sealing.
//
// X-Phoenix-Tool is deliberately absent. It used to feed the removed
// allowed_tools/deny_tools rules; it is now ignored, and must not come back
// as a policy input under another name.
//
// Session keys (e.g. X-OpenClaw-Session-Key) are credentials and must never
// appear here — capturing one would write it to the audit log in cleartext.
var callerAuditHeaders = []struct {
	header string
	key    string
}{
	// OpenClaw
	{header: "X-OpenClaw-Agent", key: "openclaw.agent"},
	{header: "X-OpenClaw-Session-Id", key: "openclaw.session_id"},
	{header: "X-OpenClaw-Channel", key: "openclaw.channel"},
	{header: "X-OpenClaw-Requester-Sender", key: "openclaw.requester_sender"},
	{header: "X-OpenClaw-Sender-Is-Owner", key: "openclaw.sender_is_owner"},
	// Hermes
	{header: "X-Hermes-Profile", key: "hermes.profile"},
	{header: "X-Hermes-Session-Id", key: "hermes.session_id"},
	{header: "X-Hermes-Channel", key: "hermes.channel"},
	{header: "X-Hermes-Tool", key: "hermes.tool"},
	{header: "X-Hermes-Task-Id", key: "hermes.task_id"},
}

// Rate limiting constants for authentication attempts.
const (
	rateLimitMaxFailures = 5
	rateLimitBaseDelay   = 1 * time.Second
	rateLimitMaxDelay    = 60 * time.Second
	rateLimitCleanupAge  = 10 * time.Minute
)

type rateLimitEntry struct {
	failures  int
	blockedAt time.Time
}

type rateLimiter struct {
	mu      sync.Mutex
	entries map[string]*rateLimitEntry
}

func newRateLimiter() *rateLimiter {
	return &rateLimiter{entries: make(map[string]*rateLimitEntry)}
}

func (rl *rateLimiter) check(ip string) error {
	if rl.wait(ip) > 0 {
		return fmt.Errorf("too many authentication failures, retry later")
	}
	return nil
}

// wait returns how long ip must still wait, or 0.
func (rl *rateLimiter) wait(ip string) time.Duration {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	e, ok := rl.entries[ip]
	if !ok || e.failures < rateLimitMaxFailures {
		return 0
	}
	exp := e.failures - rateLimitMaxFailures
	if exp > 6 { // cap at 2^6 = 64s, prevents overflow
		exp = 6
	}
	delay := rateLimitBaseDelay * (1 << exp)
	if delay > rateLimitMaxDelay {
		delay = rateLimitMaxDelay
	}
	return max(0, delay-time.Since(e.blockedAt))
}

func (rl *rateLimiter) recordFailure(ip string) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	e, ok := rl.entries[ip]
	if !ok {
		e = &rateLimitEntry{}
		rl.entries[ip] = e
	}
	e.failures++
	e.blockedAt = time.Now()
}

func (rl *rateLimiter) recordSuccess(ip string) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	delete(rl.entries, ip)
}

func (rl *rateLimiter) cleanup() {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	cutoff := time.Now().Add(-rateLimitCleanupAge)
	for ip, e := range rl.entries {
		if e.blockedAt.Before(cutoff) {
			delete(rl.entries, ip)
		}
	}
}

// Server is the Phoenix HTTP API server.
type Server struct {
	backend       store.SecretBackend
	fileBackend   *store.FileBackend // non-nil only for file backend (rotation needs it)
	acl           *acl.ACL
	audit         *audit.Logger
	auditPath     string
	masterKeyPath string     // path to master.key file (needed for KEK rotation)
	rotateMu      sync.Mutex // one master key rotation at a time
	keyLock       *fsutil.FileLock
	policy        *policy.Engine // nil when no attestation policy configured
	bearerEnabled bool           // whether bearer token auth is allowed
	startTime     time.Time      // server start time for uptime reporting
	authRL        *rateLimiter
	sessions      *session.Store               // nil when sessions are not configured
	sessionRoles  map[string]config.RoleConfig // nil when sessions are not configured
	mux           *recordingMux

	// The per-machine service (machine_gate.go). machines is nil when no
	// machine store was opened; then every machine key is unknown.
	machines *machine.Store
	// callerRules say who a caller without a socket of its own is; nil = nobody.
	callerRules *recognize.Store
	machineRL   *rateLimiter
	// Test seams. The first two are nil in production; grantMatch is
	// grants.Match.
	afterMachineAuth func()
	beforeReloadSwap func() // runs inside the grant lock, just before an ACL reload swaps in
	beforeResolveRef func(index int)
	grantMatch       func(c grant.Caller, path, action string) grant.MatchResult

	// Request-use grants (access.go). grants is nil when no grant store was
	// opened; accessCfg holds the current access_requests settings (nil =
	// feature off). now is the clock used for grant views; tests replace it.
	grants      *grant.Store
	sshCA       ssh.Signer                // ssh.go; nil = SSH certificates off
	sshHosts    map[string]config.SSHHost // machines Phoenix can sign logins for
	accessCfg   atomic.Pointer[config.AccessRequestsSettings]
	now         func() time.Time
	push        pushSender  // optional, independent of the webhook
	pushReveals revealPings // group device alerts independently of webhook retries
	// notifyTimeout limits one access-request notification (notify.go).
	notifyTimeout time.Duration
	reveals       revealPings // notify_reveal.go

	switches    *settings.Store      // settings.go; nil = nothing switched off
	featureList func() settings.List // nil = not in /v1/status
	// configUnseen: the config file asks for use_without_seeing (look.go).
	configUnseen bool

	changes changeState // live permission and policy changes (changes.go)
}

// NewServer creates a new API server with all dependencies.
// Bearer auth is enabled by default.
func NewServer(b store.SecretBackend, a *acl.ACL, al *audit.Logger, auditPath string) *Server {
	srv := &Server{
		backend:       b,
		acl:           a,
		audit:         al,
		auditPath:     auditPath,
		bearerEnabled: true,
		startTime:     time.Now(),
		authRL:        newRateLimiter(),
		mux:           newRecordingMux(),
		machineRL:     newRateLimiter(),
		now:           time.Now,
		notifyTimeout: defaultNotifyTimeout,
	}
	// Keep a reference to FileBackend for file-specific operations (rotation).
	if fb, ok := b.(*store.FileBackend); ok {
		srv.fileBackend = fb
	}
	srv.routes()
	go func() {
		ticker := time.NewTicker(rateLimitCleanupAge)
		defer ticker.Stop()
		for range ticker.C {
			srv.authRL.cleanup()
			srv.machineRL.cleanup()
		}
	}()
	return srv
}

// SetBearerEnabled controls whether bearer token authentication is allowed.
func (s *Server) SetBearerEnabled(enabled bool) {
	s.bearerEnabled = enabled
}

// SetMasterKeyPath sets the path to the master key file.
// Required for the rotate-master endpoint to persist the new key.
func (s *Server) SetMasterKeyPath(path string) {
	s.masterKeyPath = path
}

// SetMasterKeyLock gives rotation the lock this server shares with any other
// server using the same master key; nil where files cannot be locked.
func (s *Server) SetMasterKeyLock(l *fsutil.FileLock) {
	s.keyLock = l
}

// SetPolicy configures the attestation policy engine.
// When set, secret access is subject to attestation requirements
// (source IP binding, sealed delivery) in addition to ACL checks.
func (s *Server) SetPolicy(p *policy.Engine) {
	s.policy = p
}

// SetSessionStore configures the session identity store and ties its sessions
// to the ACL: from here on a session works only while the bearer token that
// minted it is still its agent's. Loaded sessions that fail that are ended,
// logged and audited; the error means that could not be saved.
func (s *Server) SetSessionStore(ss *session.Store) error {
	s.sessions = ss
	ended, err := ss.BindCredentials(s.sessionCredentialCurrent)
	unbound := 0
	for _, sess := range ended {
		if sess.CredentialFP == "" {
			unbound++
		}
	}
	if unbound > 0 {
		log.Printf("  Sessions: ended %d saved by an older version, which did not tie sessions to the agent's token; clients mint new ones", unbound)
	}
	if n := len(ended) - unbound; n > 0 {
		log.Printf("  Sessions: ended %d whose agent was removed or whose token was replaced since the last start", n)
	}
	s.auditEndedSessions(nil, systemActor, "", "credential_not_current", ended)
	return err
}

// sessionCredentialFP is the fingerprint of the agent's current bearer token
// that sessions and running requests are bound to. The credential ID is in it
// so a token taken away and given out again is a different credential.
func sessionCredentialFP(a *acl.Agent) string {
	return a.TokenIssue()
}

// sessionCredentialCurrent reports whether credentialFP is the fingerprint of
// the agent's current bearer token. False when the agent does not exist.
func (s *Server) sessionCredentialCurrent(agent, credentialFP string) bool {
	a, err := s.acl.GetAgent(agent)
	if err != nil || a.TokenHash == "" || credentialFP == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(sessionCredentialFP(a)), []byte(credentialFP)) == 1
}

// changeAgentCredential runs change, which deletes agent or replaces its
// token. Every route that does either must go through here: the old token's
// sessions are ended and audited, and no mint or renewal can slip in between.
func (s *Server) changeAgentCredential(r *http.Request, actor, agent, cause string, change func() error) error {
	if s.sessions == nil {
		return change()
	}
	ended, err := s.sessions.ChangeCredential(agent, change)
	s.auditEndedSessions(r, actor, clientIP(r), cause, ended)
	return err
}

// systemActor stands for Phoenix itself, shown as "system" in the log.
const systemActor = ""

// auditEndedSessions writes one session.ended line per session Phoenix ended
// because of its agent's credential. actor is who caused it; systemActor when
// Phoenix noticed by itself.
func (s *Server) auditEndedSessions(r *http.Request, actor, ip, cause string, ended []*session.Session) {
	for _, sess := range ended {
		md := callerAuditMetadata(r)
		if md == nil {
			md = map[string]string{}
		}
		md["session.agent"], md["cause"] = sess.Agent, cause
		e := audit.Entry{Agent: actor, Action: "session.ended", Path: sess.ID, Status: "allowed", IP: ip, SessionID: sess.ID, Metadata: md}
		var err error
		if actor == systemActor {
			e.Agent = "system" // nobody's labels, even if an identity is called that
			err = s.audit.Log(e)
		} else {
			err = s.writeAudit(r, e)
		}
		if err != nil {
			log.Printf("WARNING: audit log write failed for session.ended %s (agent %q, by %q, cause %s): %v", sess.ID, sess.Agent, e.Agent, cause, err)
		}
	}
}

// SetSessionRoles configures the role definitions for session minting.
func (s *Server) SetSessionRoles(roles map[string]config.RoleConfig) {
	s.sessionRoles = roles
}

// SetDashboard registers the dashboard handler under /dashboard/. The bare
// server address and /dashboard both send a browser there, so typing just the
// host name lands on the login page instead of a 404.
func (s *Server) SetDashboard(h http.Handler) {
	s.mux.Handle("/dashboard/", h)
	toDashboard := func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/dashboard/", http.StatusMovedPermanently)
	}
	s.mux.HandleFunc("GET /dashboard", toDashboard)
	s.mux.HandleFunc("GET /{$}", toDashboard)
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	r = withRequestCaller(r)
	w = s.lastCheck(w, r)
	if hasMachineScheme(r) {
		s.serveMachine(w, r)
		return
	}
	s.mux.ServeHTTP(w, r)
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /v1/health", s.handleHealth)
	s.mux.HandleFunc("GET /v1/secrets/", s.handleGetSecret)
	s.mux.HandleFunc("PUT /v1/secrets/", s.handleSetSecret)
	s.mux.HandleFunc("POST /v1/secrets/", s.handleCreateSecret)
	s.mux.HandleFunc("DELETE /v1/secrets/", s.handleDeleteSecret)
	s.mux.HandleFunc("GET /v1/audit", s.handleAuditQuery)
	s.mux.HandleFunc("POST /v1/agents", s.handleCreateAgent)
	s.mux.HandleFunc("GET /v1/agents", s.handleListAgents)
	s.mux.HandleFunc("DELETE /v1/agents/", s.handleDeleteAgent)
	s.mux.HandleFunc("POST /v1/rotate-master", s.handleRotateMaster)
	s.mux.HandleFunc("POST /v1/resolve", s.handleResolve)
	s.mux.HandleFunc("POST /v1/resolve-approved", s.handleResolve)
	s.mux.HandleFunc("POST /v1/resolve-look", s.handleResolve)
	s.mux.HandleFunc("POST /v1/generate/", s.handleGenerate)
	s.mux.HandleFunc("GET /v1/status", s.handleStatus)
	s.mux.HandleFunc("POST /v1/keypair", s.handleGenerateKeyPair)
	s.mux.HandleFunc("GET /v1/agents/", s.handleAgentSubresource)
	s.mux.HandleFunc("GET /v1/policy/check", s.handlePolicyCheck)
	s.mux.HandleFunc("POST /v1/session/mint", s.handleSessionMint)
	s.mux.HandleFunc("POST /v1/session/renew", s.handleSessionRenew)
	s.mux.HandleFunc("GET /v1/sessions", s.handleSessionList)
	s.mux.HandleFunc("/v1/sessions/", s.handleSessionRouter)
	s.accessRoutes()
	s.metadataRoutes()
	s.identityRoutes()
	s.agentTokenRoutes()
	s.machineRoutes()
	s.sshRoutes()
	s.removedRouteRoutes()
	s.changeRoutes()
}

// authInfo contains authentication result and attestation evidence.
type authInfo struct {
	Agent      string
	UsedBearer bool
	IsLocal    bool   // true when client IP is loopback
	BearerFP   string // grant.BearerFingerprint of the presented token's hash (bearer auth only)
	SessionFP  string // sessionCredentialFP of that token; see loginEnded (bearer auth only)

	Labels acl.Labels   // the identity's labels when it authenticated
	Caller audit.Caller // the same, as its audit lines show them

	// Set when a machine's local service passed the request on. Agent is then
	// the identity with exactly this Serial, whatever the name means later.
	UsedMachine bool
	Serial      string
	Machine     machine.Machine
	Socket      string // "" for a caller that a rule recognized
	Facts       callerFacts
	Origin      grant.Origin // what its requests and grants are bound to
	Binding     string

	// Session identity (set when authenticated via session token)
	UsedSession       bool
	SessionID         string
	SessionRole       string
	SessionBootstrap  string // bootstrap method it was minted with
	SessionNamespaces []string
	SessionActions    []string
}

// authenticate identifies the calling agent for admin/control-plane handlers.
// Session tokens are rejected here — scoped session credentials must not
// reach admin endpoints even if the underlying agent has admin ACL.
// Data-plane handlers use authenticateInfo() directly and enforce session
// scope/action checks themselves.
func (s *Server) authenticate(r *http.Request) (*authInfo, error) {
	info, err := s.authenticateInfo(r)
	if err != nil {
		return nil, err
	}
	if info.UsedMachine {
		return nil, machineAuthError{}
	}
	if info.UsedSession {
		return nil, errSessionNotAdmin
	}
	return info, nil
}

// errSessionNotAdmin refuses a valid session token on an admin endpoint.
var errSessionNotAdmin = &sessionAuthError{
	code: "ADMIN_AUTH_REQUIRED",
	err:  errors.New("session tokens cannot access admin endpoints"),
}

// authenticateInfo identifies the calling agent and collects what the
// request shows about it (auth method, loopback, token fingerprint).
//
// Auth priority: session token (phxs_) > bearer token.
func (s *Server) authenticateInfo(r *http.Request) (*authInfo, error) {
	if info := machineInfo(r); info != nil {
		return info, nil
	}
	if strings.HasPrefix(r.Header.Get("Authorization"), machineScheme) {
		return nil, errMachineScheme // the gate handles those; a guard against bugs
	}
	ip := clientIP(r)
	local := session.IsLoopback(ip)

	tok := extractToken(r)

	// --- Session token authentication (phxs_ prefix) ---
	// Checked first: session tokens are scoped credentials that agents use
	// for all operations after bootstrap. If present, session auth is
	// authoritative for identity.
	if s.sessions != nil && tok != "" && strings.HasPrefix(tok, session.TokenPrefix) {
		if s.switches.Off(settings.Sessions) {
			return nil, &sessionAuthError{code: CodeSessionsOff, err: errSessionsOff}
		}
		sess, err := s.sessions.Validate(tok)
		if err != nil {
			code := sessionErrorCode(err)
			// Extract identity for audit even from expired/revoked tokens
			if agent, sessID, known := s.sessions.ParseClaimsInsecure(tok); known {
				if errors.Is(err, session.ErrCredentialChanged) {
					s.auditEndedSessions(r, systemActor, ip, "credential_not_current", []*session.Session{{ID: sessID, Agent: agent}})
				}
				s.auditLogSessionDenied(r, agent, "session.auth", "", ip, code, sessID)
			}
			return nil, &sessionAuthError{code: code, err: err}
		}
		info := &authInfo{
			Agent:             sess.Agent,
			IsLocal:           local,
			UsedSession:       true,
			SessionID:         sess.ID,
			SessionRole:       sess.Role,
			SessionBootstrap:  sess.BootstrapMethod,
			SessionNamespaces: sess.Namespaces,
			SessionActions:    sess.Actions,
		}
		// No labels if the identity was replaced since Validate.
		var labels acl.Labels
		if a, err := s.acl.GetAgent(sess.Agent); err == nil && sessionCredentialFP(a) == sess.CredentialFP {
			labels = a.Labels
		}
		identifyCaller(r, info, labels)
		if rc, ok := r.Context().Value(callerKey{}).(*requestCaller); ok {
			rc.session, rc.sessionID = true, sess.ID
		}
		return info, nil
	}

	// --- Bearer token authentication ---
	if err := s.authRL.check(ip); err != nil {
		return nil, err
	}
	if !s.bearerEnabled {
		return nil, fmt.Errorf("no valid authentication credentials provided")
	}
	if tok == "" {
		return nil, fmt.Errorf("no authentication credentials provided")
	}
	agent, record, err := s.acl.AuthenticateAgent(tok)
	if err != nil {
		s.authRL.recordFailure(ip)
		return nil, err
	}
	s.authRL.recordSuccess(ip)
	info := &authInfo{
		Agent:      agent,
		UsedBearer: true,
		IsLocal:    local,
		// Fingerprint of the hash that just matched, so a grant is bound to
		// this exact token (after rotation the old grants match nothing).
		BearerFP:  grant.BearerFingerprint(crypto.HashToken(tok)),
		SessionFP: sessionCredentialFP(record),
	}
	identifyCaller(r, info, record.Labels)
	return info, nil
}

// attestFull checks the attestation policy for path. Returns nil if no policy
// is configured or the request passes.
func (s *Server) attestFull(r *http.Request, path string, info *authInfo, sealKeyValidated bool) error {
	if s.policy == nil {
		return nil
	}
	ctx := &policy.RequestContext{
		SourceIP:         clientIP(r),
		SealKeyPresented: sealKeyValidated,
		SessionID:        info.SessionID,
		SessionRole:      info.SessionRole,
	}
	return s.policy.Evaluate(path, ctx)
}

// extractToken gets the bearer token from the Authorization header.
func extractToken(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	if strings.HasPrefix(auth, "Bearer ") {
		return strings.TrimPrefix(auth, "Bearer ")
	}
	return ""
}

// callerAuditMetadata returns sanitized audit-only caller metadata hints.
// These headers must never participate in authentication, ACL, policy,
// session identity, role mapping, or sealed-response decisions.
func callerAuditMetadata(r *http.Request) map[string]string {
	if r == nil {
		return nil
	}
	metadata := make(map[string]string, len(callerAuditHeaders))
	for _, h := range callerAuditHeaders {
		value := sanitizeCallerAuditMetadataValue(r.Header.Get(h.header))
		if value != "" {
			metadata[h.key] = value
		}
	}
	if rc, ok := r.Context().Value(callerKey{}).(*requestCaller); ok {
		maps.Copy(metadata, rc.machine) // Phoenix's own, not hints
	}
	if len(metadata) == 0 {
		return nil
	}
	return metadata
}

func sanitizeCallerAuditMetadataValue(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	value = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, value)
	value = strings.Join(strings.Fields(value), " ")
	if len(value) <= callerAuditMetadataMaxValueLen {
		return value
	}
	last := 0
	for i := range value {
		if i > callerAuditMetadataMaxValueLen {
			break
		}
		last = i
	}
	if last == 0 {
		return ""
	}
	return strings.TrimSpace(value[:last])
}

// clientIP extracts the client IP from the request.
// X-Forwarded-For is intentionally ignored — Phoenix is not behind a
// reverse proxy, and trusting XFF allows audit log IP spoofing.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// secretPath extracts the secret path from the URL.
func secretPath(r *http.Request) string {
	return strings.TrimPrefix(r.URL.Path, "/v1/secrets/")
}

// jsonError sends a JSON error response.
func jsonError(w http.ResponseWriter, msg string, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// jsonDenied sends a structured denial response with a machine-readable code
// and the matching next_step from the denial contract (denial.go).
func jsonDenied(w http.ResponseWriter, errMsg, code, detail, remediation string, httpCode int) {
	jsonDeniedStep(w, errMsg, code, detail, remediation, nextStepFor(code), httpCode)
}

// jsonDeniedStep is jsonDenied with an explicit next_step, for denials whose
// next step depends on the path (see Server.denialNextStep).
func jsonDeniedStep(w http.ResponseWriter, errMsg, code, detail, remediation, step string, httpCode int) {
	jsonDeniedRef(w, errMsg, code, detail, remediation, step, "", httpCode)
}

// jsonDeniedRef is jsonDeniedStep with a reference number that leads to the
// refusal's audit line.
func jsonDeniedRef(w http.ResponseWriter, errMsg, code, detail, remediation, step, ref string, httpCode int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(httpCode)
	resp := map[string]string{
		"error":     errMsg,
		"code":      code,
		"detail":    detail,
		"next_step": step,
	}
	if remediation != "" {
		resp["remediation"] = remediation
	}
	if ref != "" {
		resp["ref"] = ref
	}
	json.NewEncoder(w).Encode(resp)
}

// sessionAuthError is returned by authenticateInfo when a session token is
// present but invalid (expired, revoked, etc.). It carries a structured
// denial code so handlers can return machine-readable errors.
type sessionAuthError struct {
	code string // SESSION_EXPIRED, SESSION_REVOKED, SESSION_INVALID
	err  error
}

func (e *sessionAuthError) Error() string { return e.err.Error() }

// sessionErrorCode maps a session store error to its denial code.
func sessionErrorCode(err error) string {
	switch {
	case errors.Is(err, session.ErrTokenExpired):
		return "SESSION_EXPIRED"
	case errors.Is(err, session.ErrSessionRevoked):
		return "SESSION_REVOKED"
	}
	return "SESSION_INVALID"
}

// handleAuthError writes an appropriate error response for authentication failures.
// If the error is a session auth error, it returns a structured denial with the
// machine-readable code. Otherwise, it returns a generic 401.
func handleAuthError(w http.ResponseWriter, err error) {
	if errors.As(err, new(machineAuthError)) {
		writeMachineCode(w, CodeOperationNotAvailable, err.Error(), http.StatusForbidden)
		return
	}
	var sae *sessionAuthError
	if errors.As(err, &sae) {
		remedy := "mint a new session"
		if sae.code == CodeSessionsOff || sae.code == CodeLocalServiceOff {
			remedy = "ask the server's owner; it was switched off on the dashboard's Settings page"
			// The same headers whatever was going on: they would tell something.
			for h := range w.Header() {
				w.Header().Del(h)
			}
			w.Header().Set("Cache-Control", "no-store")
		}
		jsonDenied(w, "access_denied", sae.code, sae.err.Error(), remedy, http.StatusUnauthorized)
		return
	}
	jsonError(w, "unauthorized", http.StatusUnauthorized)
}

func (s *Server) auditLogAllowed(r *http.Request, agent, action, path, ip string) {
	s.logAudit(s.writeAudit(r, audit.Entry{Agent: agent, Action: action, Path: path, Status: "allowed", IP: ip}))
}

func (s *Server) auditLogDenied(r *http.Request, agent, action, path, ip, reason string) {
	s.logAudit(s.writeAudit(r, audit.Entry{Agent: agent, Action: action, Path: path, Status: "denied", IP: ip, Reason: reason}))
}

func (s *Server) auditLogSessionAllowed(r *http.Request, agent, action, path, ip, sessionID string) {
	s.logAudit(s.writeAudit(r, audit.Entry{Agent: agent, Action: action, Path: path, Status: "allowed", IP: ip, SessionID: sessionID}))
}

func (s *Server) auditLogSessionDenied(r *http.Request, agent, action, path, ip, reason, sessionID string) {
	s.logAudit(s.writeAudit(r, audit.Entry{Agent: agent, Action: action, Path: path, Status: "denied", IP: ip, Reason: reason, SessionID: sessionID}))
}

// auditAllowed logs an allowed action, including session ID when a session was used.
func (s *Server) auditAllowed(r *http.Request, info *authInfo, action, path, ip string) {
	if info != nil && info.UsedSession {
		s.auditLogSessionAllowed(r, info.Agent, action, path, ip, info.SessionID)
	} else {
		agent := ""
		if info != nil {
			agent = info.Agent
		}
		s.auditLogAllowed(r, agent, action, path, ip)
	}
}

// auditDenied logs a denied action, including session ID when a session was used.
func (s *Server) auditDenied(r *http.Request, info *authInfo, action, path, ip, reason string) {
	if info != nil && info.UsedSession {
		s.auditLogSessionDenied(r, info.Agent, action, path, ip, reason, info.SessionID)
	} else {
		agent := ""
		if info != nil {
			agent = info.Agent
		}
		s.auditLogDenied(r, agent, action, path, ip, reason)
	}
}

func sessionActionAllowed(actions []string, action string) bool {
	for _, a := range actions {
		if a == action || a == "admin" {
			return true
		}
	}
	return false
}

// checkSessionAction verifies the requested action is allowed by the session role.
// Returns true if access is allowed, false if denied (and writes the error response).
func (s *Server) checkSessionAction(w http.ResponseWriter, r *http.Request, info *authInfo, action, path, ip string) bool {
	if !info.UsedSession {
		return true
	}
	if sessionActionAllowed(info.SessionActions, action) {
		return true
	}
	s.auditLogSessionDenied(r, info.Agent, action, path, ip, "session_action", info.SessionID)
	jsonDenied(w, "access_denied", "ACTION_DENIED",
		fmt.Sprintf("action %q is not permitted by session role %q", action, info.SessionRole),
		"request a session with a role that includes this action",
		http.StatusForbidden)
	return false
}

// baseAccessReason is the authorization check WITHOUT grants: session scope,
// session action and the ACL for session callers; the ACL for
// everyone else. It returns "" when allowed, else "session_scope",
// "session_action", "acl" or why the login ended (loginEnded). dataAccess (access.go) layers grants on top;
// handlePolicyCheck uses this directly because grants never unseal.
func (s *Server) baseAccessReason(info *authInfo, path, sessionAction string, aclAction acl.Action) string {
	if info.UsedSession {
		if !session.PathInScope(path, info.SessionNamespaces) {
			return "session_scope"
		}
		if !sessionActionAllowed(info.SessionActions, sessionAction) {
			return "session_action"
		}
	}
	if info.UsedMachine {
		switch err := s.acl.AuthorizeSerial(info.Agent, info.Serial, path, aclAction); {
		case errors.Is(err, acl.ErrIdentityChanged):
			return reasonIdentityChanged
		case err != nil:
			return "acl"
		}
		return ""
	}
	if err := s.acl.Authorize(info.Agent, path, aclAction); err != nil {
		return "acl"
	}
	// The ACL looks permissions up by name, so the login is checked again
	// after it said yes. A token and its permissions change in one step, so
	// an old login can never use permissions given to a new token.
	return s.loginEnded(info)
}

// reasonTokenReplaced is loginEnded's answer for a bearer caller.
const reasonTokenReplaced = "token_replaced"

// loginEnded returns why the caller's login stopped being valid since it
// logged in, else "": the SESSION_ code of its session, or reasonTokenReplaced
// when its bearer token is no longer the agent's (agent deleted, or token
// replaced). Check it after a permission lookup, never before.
//
// It is also where a request already under way meets the Settings page:
// switched off since it logged in, a session or a machine's local service gets
// SESSIONS_OFF or LOCAL_SERVICE_OFF.
func (s *Server) loginEnded(info *authInfo) string {
	if info.UsedSession {
		if s.switches.Off(settings.Sessions) {
			return CodeSessionsOff
		}
		if err := s.sessions.Check(info.SessionID); err != nil {
			return sessionErrorCode(err)
		}
		return ""
	}
	if info.UsedMachine {
		if s.switches.Off(settings.LocalService) {
			return CodeLocalServiceOff
		}
		if !s.socketLive(info) {
			return reasonIdentityChanged
		}
		return ""
	}
	if !s.sessionCredentialCurrent(info.Agent, info.SessionFP) {
		return reasonTokenReplaced
	}
	return ""
}

// writeLoginEnded answers 401 and returns true if the caller's login ended
// while its request ran. Call it before acting on anything looked up by agent
// name, and after reading a body: a slow body can keep a request waiting long
// after its token was replaced.
func (s *Server) writeLoginEnded(w http.ResponseWriter, r *http.Request, info *authInfo) bool {
	reason := s.loginEnded(info)
	if reason == "" {
		return false
	}
	if reason == CodeLocalServiceOff {
		s.refuseLocalServiceOff(w, r) // the gate's refusal has its own audit line
		return true
	}
	s.auditDenied(r, info, "request", r.Method+" "+r.URL.Path, clientIP(r), reason)
	if reason == CodeSessionsOff {
		markRefused(r)
	}
	if reason == reasonIdentityChanged {
		writeIdentityChanged(w)
		return true
	}
	if reason == reasonTokenReplaced {
		handleAuthError(w, acl.ErrUnauthorized)
	} else {
		handleAuthError(w, &sessionAuthError{code: reason, err: errors.New(endedText(reason))})
	}
	return true
}

// authorize is the ACL check for a logged-in caller. Use it, not acl.Authorize,
// for anything the caller may do: it also refuses a login whose token was
// replaced after it logged in.
func (s *Server) authorize(info *authInfo, path string, action acl.Action) error {
	if err := s.acl.Authorize(info.Agent, path, action); err != nil {
		return err
	}
	if s.loginEnded(info) != "" {
		return acl.ErrUnauthorized
	}
	return nil
}

// checkSessionSealKey verifies the request seal key matches the session binding.
// Returns true if check passes, false if denied.
func (s *Server) checkSessionSealKey(w http.ResponseWriter, r *http.Request, info *authInfo) bool {
	if !info.UsedSession || info.SessionID == "" {
		return true
	}
	sess := s.sessions.Get(info.SessionID)
	if sess == nil {
		// Ended since this request logged in. Without the record the seal
		// key cannot be checked, so never carry on.
		handleAuthError(w, &sessionAuthError{code: "SESSION_INVALID", err: session.ErrSessionNotFound})
		return false
	}
	if sess.SealKeyFingerprint == "" {
		return true
	}
	header := r.Header.Get("X-Phoenix-Seal-Key")
	if header == "" {
		// Seal key is bound but not presented -- deny
		jsonDenied(w, "access_denied", "SEAL_KEY_MISMATCH",
			"session has a bound seal key but no X-Phoenix-Seal-Key header was provided",
			"include the seal key that was used when minting this session",
			http.StatusBadRequest)
		return false
	}
	pubKey, err := crypto.DecodeSealKey(header)
	if err != nil {
		jsonError(w, "malformed seal key header: "+err.Error(), http.StatusBadRequest)
		return false
	}
	fp := session.SealKeyFingerprint(pubKey[:])
	if fp != sess.SealKeyFingerprint {
		jsonDenied(w, "access_denied", "SEAL_KEY_MISMATCH",
			"request seal key does not match session binding",
			"use the same seal key that was provided at session mint",
			http.StatusForbidden)
		return false
	}
	return true
}

// jsonOK sends a JSON success response.
func jsonOK(w http.ResponseWriter, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(data)
}

// logAudit logs audit write failures. Audit errors must not be silently lost.
func (s *Server) logAudit(err error) {
	if err != nil {
		log.Printf("WARNING: audit log write failed: %v", err)
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	jsonOK(w, map[string]interface{}{
		"status":  "ok",
		"secrets": s.secretCount(),
		"time":    time.Now().UTC().Format(time.RFC3339),
	})
}

// onePassword limits vault-specific checks to the runtime broker.
// Policy-only servers can run without a secret backend.
func (s *Server) onePassword() bool {
	return s.backend != nil && s.backend.Name() == "1password"
}

// backendUnavailable is safe to show even when the lookup failed mid-listing.
const backendUnavailable = "1Password lookup unavailable"

// writeBackendError distinguishes unavailable broker lookups from missing paths.
func (s *Server) writeBackendError(w http.ResponseWriter) {
	if s.onePassword() {
		jsonError(w, backendUnavailable, http.StatusServiceUnavailable)
		return
	}
	jsonError(w, "internal error", http.StatusInternalServerError)
}

func (s *Server) handleGetSecret(w http.ResponseWriter, r *http.Request) {
	info, err := s.authenticateInfo(r)
	if err != nil {
		handleAuthError(w, err)
		return
	}

	path := secretPath(r)
	ip := clientIP(r)

	// Go routes HEAD here too, and would run the whole read (spending a
	// one-time use) only to throw the value away.
	if r.Method == http.MethodHead && path != "" && !strings.HasSuffix(path, "/") {
		w.Header().Set("Allow", "GET, PUT, POST, DELETE")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	// A "*" in a single-secret read is someone trying to list a folder.
	// Say so before scope, ACL and attestation, so it never reads as a
	// permission problem; it is decided from the path alone, so it reveals
	// nothing about which secrets exist.
	if path != "" && !strings.HasSuffix(path, "/") && strings.Contains(path, "*") {
		jsonError(w, "invalid secret path: wildcards are not secret names; to list a folder, end the path with /", http.StatusBadRequest)
		return
	}

	// Session seal key binding check
	if !s.checkSessionSealKey(w, r, info) {
		return
	}

	// Validate seal header early so attestation gets the correct state
	// for both list mode and single-secret reads.
	sealKey, sealErr := s.validateSealHeader(r, info)
	if sealErr != nil {
		jsonError(w, sealErr.Error(), http.StatusBadRequest)
		return
	}
	sealKeyValidated := sealKey != nil

	// List mode: path is empty or ends with /
	if path == "" || strings.HasSuffix(path, "/") {
		// Session action enforcement: list
		if !s.checkSessionAction(w, r, info, "list", path, ip) {
			return
		}
		allPaths, err := s.listNames(path)
		if err != nil {
			log.Printf("error listing secrets with prefix %q: %v", path, err)
			s.writeBackendError(w)
			return
		}
		visible := []string{}
		for _, p := range allPaths {
			// The ACL and the hidden mark only: never grants, and never a rule
			// about where or how the value is read.
			if s.listable(info, p) {
				visible = append(visible, p)
			}
		}
		// Not a short list: say so if the login ended meanwhile.
		if reason := s.loginEnded(info); reason != "" {
			s.writeDataDenial(w, r, info, "list", path, ip, reason)
			return
		}
		s.auditAllowed(r, info, "list", path, ip)
		jsonOK(w, map[string]interface{}{"paths": visible})
		return
	}

	// Session scope/action, ACL, then request-use grants (access.go).
	// A plain GET is always a look (look.go).
	dec := s.guardLook(info, path, ip, s.dataAccess(info, path, "read_value", acl.ActionReadValue, ip))
	if dec.Reason != "" {
		switch dec.Reason {
		// Not for an approved look: the path is known to be meant.
		case "acl", "session_scope", "session_action", reasonRequestOnly, reasonUseOrAsk:
			if s.answerFolder(w, r, info, "read_value", path, ip, dec.Reason) {
				return
			}
		}
		s.writeDataDenial(w, r, info, "read_value", path, ip, dec.Reason)
		return
	}
	// A sealed-only grant is served only to the registered seal key.
	if !s.checkGrantSealed(w, r, info, "read_value", path, ip, dec.Grant, sealKeyValidated) {
		return
	}

	// Attestation policy check (with validated seal key state)
	if err := s.attestFull(r, path, info, sealKeyValidated); err != nil {
		if s.answerFolder(w, r, info, "read_value", path, ip, "attestation") {
			return
		}
		s.denyAttestation(w, r, info, "read_value", path, ip, err)
		return
	}

	secret, err := s.backend.Get(path)
	// Reading can take a while; the token may have been taken away meanwhile.
	// A value that costs a use is left to Spend, which asks under its lock.
	costsUse := err == nil && dec.Grant != nil && dec.Grant.MaxUses > 0
	if !costsUse && s.writeLoginEnded(w, r, info) {
		return
	}
	// Access only through a grant, and access requests switched off during the
	// read: the same answer whether the secret is there or not.
	if dec.Grant != nil && !s.grantsOn() {
		s.writeDataDenial(w, r, info, "read_value", path, ip, reasonRequestsOff)
		return
	}
	if err == store.ErrInvalidPath { // a top-level folder's name is one too
		if !s.answerFolder(w, r, info, "read_value", path, ip, "") {
			jsonError(w, "invalid secret path", http.StatusBadRequest)
		}
		return
	}
	if err == store.ErrSecretNotFound {
		if !s.answerFolder(w, r, info, "read_value", path, ip, "") {
			jsonError(w, "secret not found", http.StatusNotFound)
		}
		return
	}
	if err != nil {
		log.Printf("error reading secret %q: %v", path, err)
		s.writeBackendError(w)
		return
	}

	// The login and link are for callers who may list the path (GET
	// /v1/metadata) and are never served together with the value. A copy,
	// because a backend may hand out its cached secret.
	noLogin := *secret
	noLogin.Metadata.Username, noLogin.Metadata.URL = "", ""
	secret = &noLogin
	// Seal first: the grant's use is spent only once the answer is ready.
	var env *crypto.SealedEnvelope
	if sealKey != nil {
		if env, err = crypto.SealValue(path, "", secret.Value, sealKey); err != nil {
			log.Printf("error sealing secret %q: %v", path, err)
			jsonError(w, "internal error", http.StatusInternalServerError)
			return
		}
	}
	if !costsUse && s.writeLoginEnded(w, r, info) {
		return // once more: sealing took its time too
	}
	if s.mustNotSee(info) { // switched on during the read
		s.writeDataDenial(w, r, info, "read_value", path, ip, reasonUseOrAsk)
		return
	}
	if reason := s.useGrants(info, ip, "read_value", []string{path}, []*grant.Grant{dec.Grant}, false)[0]; reason != "" {
		s.writeDataDenial(w, r, info, "read_value", path, ip, reason)
		return
	}
	s.auditAllowedAccess(r, info, "read_value", path, ip, sealKey != nil, dec.Grant, readMetadata(info, purposeLook))
	w.Header().Set("Cache-Control", "no-store")
	if env != nil {
		jsonOK(w, map[string]interface{}{
			"path":         path,
			"metadata":     secret.Metadata,
			"sealed_value": env,
		})
		return
	}
	jsonOK(w, secret)
}

// setSecretRequest is the JSON body for creating/updating secrets.
type setSecretRequest struct {
	Overwrite   bool     `json:"overwrite,omitempty"`
	Value       string   `json:"value"`
	Description string   `json:"description,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	// Username and URL: left out keeps what is stored, "" clears it.
	Username *string `json:"username,omitempty"`
	URL      *string `json:"url,omitempty"`
}

// metadataChange is the metadata part of a set request. An empty description
// or no tags keep what is stored, as they always have.
func (req setSecretRequest) metadataChange() store.MetadataChange {
	ch := store.MetadataChange{Username: req.Username, URL: req.URL}
	if req.Description != "" {
		ch.Description = &req.Description
	}
	if req.Tags != nil {
		ch.Tags = &req.Tags
	}
	return ch
}

// handleSetSecret: PUT /v1/secrets/<path> creates or replaces a secret.
func (s *Server) handleSetSecret(w http.ResponseWriter, r *http.Request) {
	s.writeSecret(w, r, givenValue, store.WriteAny)
}

// handleCreateSecret: POST /v1/secrets/<path> only creates: 409 if the secret
// is there. A separate method, not a flag on PUT, so a server too old to know
// it refuses instead of overwriting.
func (s *Server) handleCreateSecret(w http.ResponseWriter, r *http.Request) {
	s.writeSecret(w, r, givenValue, store.WriteNew)
}

// writeBody reads the body of a write: the secret to store, and whether it may
// replace one (mode is what the route allows). Its error is shown to the caller.
type writeBody func(body io.Reader, mode store.WriteMode) (setSecretRequest, store.WriteMode, error)

// givenValue is the body of a write that brings the value.
func givenValue(body io.Reader, mode store.WriteMode) (req setSecretRequest, _ store.WriteMode, err error) {
	if err := json.NewDecoder(body).Decode(&req); err != nil {
		return req, mode, errors.New("invalid request body")
	}
	if req.Value == "" {
		return req, mode, errors.New("value is required")
	}
	return req, mode, nil
}

// attestWrite checks the public key against the session or registered key
// before allowing it to satisfy a sealed-only rule.
func (s *Server) attestWrite(w http.ResponseWriter, r *http.Request, info *authInfo, action, path, ip string) bool {
	if !s.checkSessionSealKey(w, r, info) {
		return false
	}
	key, err := s.validateSealHeader(r, info)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return false
	}
	if err := s.attestFull(r, path, info, key != nil); err != nil {
		s.denyAttestation(w, r, info, action, path, ip, err)
		return false
	}
	return true
}

// writeSecret stores the secret read from the request body, as far as mode
// allows.
func (s *Server) writeSecret(w http.ResponseWriter, r *http.Request, read writeBody, mode store.WriteMode) {
	info, err := s.authenticateInfo(r)
	if err != nil {
		handleAuthError(w, err)
		return
	}
	path := secretPath(r)
	if gen, ok := strings.CutPrefix(r.URL.Path, "/v1/generate/"); ok {
		path = gen
	}
	ip := clientIP(r)

	// Reads treat "*" as a listing mistake (handleGetSecret), so a secret
	// named with one could be stored but never read back. Refuse it here.
	if strings.Contains(path, "*") {
		jsonError(w, "invalid secret path: \"*\" is not allowed in secret names (it is read as a wildcard)", http.StatusBadRequest)
		return
	}

	// write is never grantable, so this is the session + ACL check only.
	if reason := s.dataAccess(info, path, "write", acl.ActionWrite, ip).Reason; reason != "" {
		s.writeDataDenial(w, r, info, "write", path, ip, reason)
		return
	}

	if !s.attestWrite(w, r, info, "write", path, ip) {
		return
	}

	req, mode, err := read(http.MaxBytesReader(w, r.Body, MaxRequestBodyBytes), mode)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}

	ch := req.metadataChange()
	if err := ch.Validate(); err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}

	if s.backend.ReadOnly() {
		jsonError(w, "backend is read-only", http.StatusMethodNotAllowed)
		return
	}
	if s.writeLoginEnded(w, r, info) {
		return
	}

	// Decide after reading the body so a settings change during input counts.
	// WriteNew checks existence under the same lock as the write.
	if r.Method == http.MethodPut && !req.Overwrite && s.mustNotSee(info) {
		mode = store.WriteNew
	}
	if err := s.backend.Write(path, req.Value, info.Agent, ch, mode); err != nil {
		if errors.Is(err, store.ErrSecretExists) {
			s.auditDenied(r, info, "write", path, ip, "exists")
			jsonError(w, `secret already exists. Choose another path. Only to replace it, use --overwrite (API: PUT with "overwrite":true, or "overwrite":true on generate)`, http.StatusConflict)
			return
		}
		if err == store.ErrInvalidPath {
			jsonError(w, "invalid secret path", http.StatusBadRequest)
			return
		}
		log.Printf("error setting secret %q: %v", path, err)
		jsonError(w, "internal error", http.StatusInternalServerError)
		return
	}

	s.auditAllowed(r, info, "write", path, ip)
	// has_description: does the secret have one after this write (an update
	// without one keeps the old one)? `phoenix set` nudges when it is false.
	// Only for callers who may list the path, as that is the metadata
	// permission; never the text.
	// changed names the metadata fields this write set, so a CLI can tell that
	// an older server ignored a username or link it sent.
	resp := map[string]interface{}{"status": "ok", "path": path, "changed": ch.Fields()}
	if s.listable(info, path) {
		if m, err := s.backend.Metadata(path); err == nil {
			resp["has_description"] = m.Description != ""
		}
	}
	jsonOK(w, resp)
}

func (s *Server) handleDeleteSecret(w http.ResponseWriter, r *http.Request) {
	info, err := s.authenticateInfo(r)
	if err != nil {
		handleAuthError(w, err)
		return
	}
	path := secretPath(r)
	ip := clientIP(r)

	// delete never consults grants.
	if reason := s.dataAccess(info, path, "delete", acl.ActionDelete, ip).Reason; reason != "" {
		s.writeDataDenial(w, r, info, "delete", path, ip, reason)
		return
	}

	if !s.attestWrite(w, r, info, "delete", path, ip) {
		return
	}

	if s.backend.ReadOnly() {
		jsonError(w, "backend is read-only", http.StatusMethodNotAllowed)
		return
	}

	if err := s.backend.Delete(path); err != nil {
		if err == store.ErrInvalidPath {
			jsonError(w, "invalid secret path", http.StatusBadRequest)
			return
		}
		if err == store.ErrSecretNotFound {
			jsonError(w, "secret not found", http.StatusNotFound)
			return
		}
		log.Printf("error deleting secret %q: %v", path, err)
		jsonError(w, "internal error", http.StatusInternalServerError)
		return
	}

	s.auditAllowed(r, info, "delete", path, ip)
	jsonOK(w, map[string]string{"status": "ok", "path": path})
}

func (s *Server) handleAuditQuery(w http.ResponseWriter, r *http.Request) {
	info, err := s.authenticate(r)
	if err != nil {
		handleAuthError(w, err)
		return
	}

	if !s.mayRead(info, acl.PathAudit) {
		jsonError(w, `access denied: reading the audit log needs "audit:list" (or admin)`, http.StatusForbidden)
		return
	}

	opts := audit.QueryOptions{}

	if since := r.URL.Query().Get("since"); since != "" {
		t, err := time.Parse(time.RFC3339, since)
		if err != nil {
			jsonError(w, "invalid 'since' format (use RFC3339)", http.StatusBadRequest)
			return
		}
		opts.Since = &t
	}

	if agent := r.URL.Query().Get("agent"); agent != "" {
		opts.Agent = agent
		opts.FormerAgents = s.acl.FormerNames(agent)
	}
	opts.Who = r.URL.Query().Get("who")
	opts.Host = r.URL.Query().Get("host")
	opts.Authority = r.URL.Query().Get("authority")
	if r.URL.Query().Get(metaWouldRefuse) == "true" {
		opts.Metadata = [2]string{metaWouldRefuse, reasonUseOrAsk}
	}

	// No limit, or one above the cap, returns the newest maxAuditQueryLimit
	// entries: "everything" from a multi-GB log would not fit in memory.
	opts.Limit = maxAuditQueryLimit
	if limitStr := r.URL.Query().Get("limit"); limitStr != "" {
		var limit int
		fmt.Sscanf(limitStr, "%d", &limit)
		if limit > 0 && limit < maxAuditQueryLimit {
			opts.Limit = limit
		}
	}

	res, err := audit.Search(s.auditPath, opts)
	if err != nil {
		log.Printf("error querying audit log: %v", err)
		jsonError(w, "internal error", http.StatusInternalServerError)
		return
	}

	// truncated: the search stopped at its read cap or the newest archive
	// before it found `limit` matches; older entries may exist.
	// identity_filters: this server knows who, host and authority, so a client
	// can tell a filtered answer from an older server's unfiltered one.
	entries := res.Entries
	if s.authorize(info, acl.PathAudit, acl.ActionAdmin) != nil {
		entries = s.maskHidden(info, readerEntries(entries))
	}
	jsonOK(w, map[string]interface{}{"entries": entries, "truncated": res.Truncated, "identity_filters": true, "would_refuse_filter": true})
}

// maxAuditQueryLimit caps how many entries one GET /v1/audit returns.
const maxAuditQueryLimit = 10000

// createAgentRequest is the JSON body for agent registration.
type createAgentRequest struct {
	Name    string `json:"name"`
	Token   string `json:"token"`
	NoToken bool   `json:"no_token"` // an identity no token logs in as
	// Permissions left out: a new agent gets acl.NewAgentPermissions. [] or
	// null gives it nothing.
	Permissions permissionList `json:"permissions"`
	acl.LabelChange
}

// permissionList is a rule list that is nil only when it was not sent.
type permissionList []acl.Permission

// UnmarshalJSON runs whenever the field is there, null included. It refuses
// unknown fields in a rule, as the body around it does.
func (p *permissionList) UnmarshalJSON(b []byte) error {
	var rules []acl.Permission
	if err := decodeStrict(bytes.NewReader(b), &rules); err != nil {
		return err
	}
	*p = orEmpty(rules)
	return nil
}

func (s *Server) handleCreateAgent(w http.ResponseWriter, r *http.Request) {
	info, err := s.authenticate(r)
	if err != nil {
		handleAuthError(w, err)
		return
	}

	// Only admin agents can create other agents
	if err := s.authorize(info, "agents", acl.ActionAdmin); err != nil {
		jsonError(w, "access denied: admin required", http.StatusForbidden)
		return
	}

	// Unknown fields are refused, not ignored: a misspelled "permissions"
	// would otherwise make an identity with no rules and look as if it worked.
	var req createAgentRequest
	if err := decodeStrict(http.MaxBytesReader(w, r.Body, MaxRequestBodyBytes), &req); err != nil {
		// Fixed text: the decoder's error repeats what was sent (an unknown
		// key, a bad value), and this body carries a token.
		jsonError(w, "invalid request body: send only name, token or no_token, permissions (each rule only path and actions), and any of who, authority, kind, formerly", http.StatusBadRequest)
		return
	}

	force := r.URL.Query().Get("force") == "true"
	if req.NoToken && (req.Token != "" || force) {
		jsonError(w, "no_token makes a new identity without a token: leave out token and force (to take a token away use POST /v1/agent-tokens/remove)", http.StatusBadRequest)
		return
	}
	if req.Name == "" || (req.Token == "" && !req.NoToken) {
		jsonError(w, "name and token are required", http.StatusBadRequest)
		return
	}
	// Checked as a session wherever sessions are on, so it could never log in;
	// where they are off it would outlive the session it was made for.
	if strings.HasPrefix(req.Token, session.TokenPrefix) {
		jsonError(w, "an agent's token cannot start with "+session.TokenPrefix+": that is a session token, which expires and is never an agent's own. Give the agent a new token, for example from: openssl rand -hex 32", http.StatusBadRequest)
		return
	}

	if err := acl.ValidatePermissions(req.Permissions); err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}

	labels, err := req.LabelChange.Normalized(req.Name)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	action := "create-agent"
	if force {
		action = "update-agent"
	}
	s.changes.mu.Lock()
	defer s.changes.mu.Unlock()
	if !s.allowAgentCredentialChange(w, r, info, action, req.Name) {
		return
	}

	if force {
		// Permissions change only through the guarded route (changes.go): it
		// logs before and after, can be undone, and keeps the guardrails.
		release := s.switches.Hold()
		defer release()
		forced, cond, existed, msg := s.forcedChange(info, req.Name, req.Permissions)
		if msg != "" {
			s.auditDenied(r, info, "update-agent", req.Name, clientIP(r), "permissions_refused")
			jsonError(w, msg, http.StatusForbidden)
			return
		}
		permissionsOK, kindOK := cond, s.ownKindCheck(info, req.Name, labels)
		cond = func(a acl.Agent, cfg *acl.ACLConfig) error {
			if err := kindOK(a.Labels); err != nil {
				return err
			}
			return permissionsOK(a, cfg)
		}
		var cl *changeLog
		if forced != nil {
			cl = s.newChangeLog(r, *forced, info.Agent, clientIP(r), change.HowForce, "", "", "")
			// Unlike a live change, a real token replacement goes ahead when
			// the audit log can't be written (a full disk): it ends the old
			// token, and refusing would leave a token being replaced working.
			// Only that: with the same token, or a first one, there is no old
			// token to end, so it is refused like a live change. Checked again
			// under the ACL lock, with the rest of cond.
			if err := cl.attempt(); err != nil {
				newHash, prior := crypto.HashToken(req.Token), cond
				cond = func(a acl.Agent, cfg *acl.ACLConfig) error {
					if a.TokenHash == "" || a.TokenHash == newHash {
						return errAuditDown
					}
					return prior(a, cfg)
				}
			}
		}
		// Try update first; if agent doesn't exist, fall through to add
		err := s.changeAgentCredential(r, info.Agent, req.Name, "token_replaced", func() error {
			return s.acl.ReplaceAgentIf(req.Name, req.Token, req.Permissions, labels, req.Name == info.Agent, cond)
		})
		if cl != nil && err != nil && !errors.Is(err, acl.ErrAgentNotFound) {
			cl.denied(err)
		}
		if err == nil {
			s.auditAgentChange(r, info.Agent, "update-agent", req.Name, labels, "")
			reply := map[string]any{"status": "ok", "agent": req.Name, "action": "updated", "identity": s.identityOf(req.Name), "permissions": orEmpty(req.Permissions)}
			if cl != nil {
				if !cl.attempted {
					log.Printf("WARNING: --force replaced the token of %q without its .attempt audit line (the audit log could not be written)", req.Name)
				}
				c, warn := cl.finish(false)
				reply["change_id"] = c.ID
				if warn != "" {
					reply["warning"] = warn
				}
			}
			jsonOK(w, reply)
			return
		}
		if errors.Is(err, errOwnKind) {
			s.writeOwnKindRefused(w, r, info, "update-agent")
			return
		}
		if errors.Is(err, acl.ErrTokenInUse) {
			jsonError(w, "another identity already has that token: give each identity its own", http.StatusConflict)
			return
		}
		if errors.Is(err, acl.ErrChangedSince) || errors.Is(err, acl.ErrLastManager) || errors.Is(err, acl.ErrEditedOnDisk) {
			jsonError(w, err.Error(), http.StatusConflict)
			return
		}
		if errors.Is(err, errAuditDown) {
			jsonError(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if errors.Is(err, acl.ErrReplacedNotSaved) {
			log.Printf("error updating agent %q: %v", req.Name, err)
			s.auditDenied(r, info, "update-agent", req.Name, clientIP(r), "not_saved")
			jsonError(w, "this could not be saved: the old token no longer works and the new one is not in force. Free the disk and run this again; a restart before that may bring the old token back", http.StatusInternalServerError)
			return
		}
		if errors.Is(err, acl.ErrOwnNotSaved) {
			log.Printf("error updating agent %q: %v", req.Name, err)
			s.auditDenied(r, info, "update-agent", req.Name, clientIP(r), "not_saved")
			jsonError(w, "this could not be saved: your old token still works and the new one does not. Free the disk and run this again", http.StatusInternalServerError)
			return
		}
		if !errors.Is(err, acl.ErrAgentNotFound) {
			log.Printf("error updating agent %q: %v", req.Name, err)
			jsonError(w, "internal error", http.StatusInternalServerError)
			return
		}
		if existed {
			// It was there when checked: removed meanwhile, not made again here.
			if cl != nil {
				cl.denied(err)
			}
			jsonError(w, req.Name+" was removed meanwhile; run this again if you still want it", http.StatusConflict)
			return
		}
		// Agent doesn't exist — fall through to AddAgent below
	}

	// Only here, for a new agent: force on one that exists sets exactly what
	// it was given, so leaving the list out never widens anybody.
	perms := []acl.Permission(req.Permissions)
	if perms == nil {
		perms = acl.NewAgentPermissions()
	}
	add := func() error { return s.acl.AddAgentLabeled(req.Name, req.Token, perms, labels) }
	if req.NoToken {
		add = func() error { return s.acl.AddTokenlessAgent(req.Name, perms, labels) }
	}
	if err := add(); err != nil {
		if errors.Is(err, acl.ErrAgentExists) {
			jsonError(w, "agent already exists (use ?force=true to overwrite)", http.StatusConflict)
			return
		}
		if errors.Is(err, acl.ErrTokenInUse) {
			jsonError(w, "another identity already has that token: give each identity its own", http.StatusConflict)
			return
		}
		if errors.Is(err, acl.ErrEditedOnDisk) {
			jsonError(w, err.Error(), http.StatusConflict)
			return
		}
		log.Printf("error creating agent %q: %v", req.Name, err)
		jsonError(w, "internal error", http.StatusInternalServerError)
		return
	}

	s.auditAgentChange(r, info.Agent, "create-agent", req.Name, labels, "")
	jsonOK(w, map[string]any{"status": "ok", "agent": req.Name, "identity": s.identityOf(req.Name), "permissions": perms})
}

// orEmpty is perms as a list, never null.
func orEmpty(perms []acl.Permission) []acl.Permission {
	if perms == nil {
		return []acl.Permission{}
	}
	return perms
}

func (s *Server) handleListAgents(w http.ResponseWriter, r *http.Request) {
	info, err := s.authenticate(r)
	if err != nil {
		handleAuthError(w, err)
		return
	}

	if err := s.authorize(info, "agents", acl.ActionAdmin); err != nil {
		jsonError(w, "access denied: admin required", http.StatusForbidden)
		return
	}

	type listed struct {
		acl.Identity
		HasToken bool `json:"has_token"`
	}
	ids := []listed{}
	for _, id := range s.acl.Identities() {
		ids = append(ids, listed{id, s.acl.HasToken(id.Name)})
	}
	names := make([]string, len(ids))
	for i, id := range ids {
		names[i] = id.Name
	}
	jsonOK(w, map[string]interface{}{"agents": names, "identities": ids})
}

func (s *Server) handleDeleteAgent(w http.ResponseWriter, r *http.Request) {
	info, err := s.authenticate(r)
	if err != nil {
		handleAuthError(w, err)
		return
	}

	if err := s.authorize(info, "agents", acl.ActionAdmin); err != nil {
		jsonError(w, "access denied: admin required", http.StatusForbidden)
		return
	}

	target := strings.TrimPrefix(r.URL.Path, "/v1/agents/")
	if target == "" {
		jsonError(w, "agent name required", http.StatusBadRequest)
		return
	}

	if target == info.Agent {
		jsonError(w, "cannot delete your own agent identity", http.StatusBadRequest)
		return
	}

	s.changes.mu.Lock()
	defer s.changes.mu.Unlock()
	if !s.allowAgentCredentialChange(w, r, info, "delete-agent", target) {
		return
	}

	// remove drops the ACL entry and ends the agent's sessions.
	remove := func() error {
		return s.changeAgentCredential(r, info.Agent, target, "agent_deleted", func() error {
			return s.acl.RemoveAgent(target)
		})
	}
	if s.grants != nil {
		// Revoke-before-delete (plan section 5): durably revoke the agent's
		// grants and expire its requests, then remove the ACL entry.
		if !s.deleteAgentWithGrants(w, r, info.Agent, target, remove) {
			return
		}
	} else if err := remove(); err != nil {
		if errors.Is(err, acl.ErrAgentNotFound) {
			jsonError(w, "agent not found", http.StatusNotFound)
			return
		}
		log.Printf("error deleting agent %q: %v", target, err)
		jsonError(w, "internal error", http.StatusInternalServerError)
		return
	}

	s.auditLogAllowed(r, info.Agent, "delete-agent", target, clientIP(r))
	jsonOK(w, map[string]string{"status": "ok", "agent": target, "action": "deleted"})
}

func (s *Server) handleRotateMaster(w http.ResponseWriter, r *http.Request) {
	info, err := s.authenticate(r)
	if err != nil {
		handleAuthError(w, err)
		return
	}

	// Only admin agents can rotate the master key
	if err := s.authorize(info, "master-key", acl.ActionAdmin); err != nil {
		jsonError(w, "access denied: admin required", http.StatusForbidden)
		return
	}

	ip := clientIP(r)

	if s.fileBackend == nil {
		jsonError(w, "master key rotation is not supported for this backend", http.StatusNotImplemented)
		return
	}

	if s.masterKeyPath == "" {
		jsonError(w, "master key path not configured", http.StatusInternalServerError)
		return
	}

	// Verify provider is FileKeyProvider before we start
	provider, ok := s.fileBackend.Provider().(*crypto.FileKeyProvider)
	if !ok {
		log.Printf("rotation not supported: provider is %T, not FileKeyProvider", s.fileBackend.Provider())
		jsonError(w, "rotation not supported for this provider type", http.StatusInternalServerError)
		return
	}

	// One rotation at a time, and none while --protect-key saves the key file.
	s.rotateMu.Lock()
	defer s.rotateMu.Unlock()
	lock, err := fsutil.Lock(s.masterKeyPath)
	if errors.Is(err, fsutil.ErrLocked) {
		jsonError(w, "the master key file is being changed by phoenix-server --protect-key; restart the server afterwards, then rotate", http.StatusConflict)
		return
	}
	if err != nil {
		log.Printf("WARNING: cannot lock %s during rotation: %v", s.masterKeyPath, err)
	} else {
		defer lock.Release()
	}
	if s.keyLock != nil {
		if err := s.keyLock.Exclusive(); err != nil {
			log.Printf("rotation refused: %s: %v", s.masterKeyPath, err)
			jsonError(w, "another running phoenix-server uses this master key, and after a rotation its store would no longer open. Give that server its own copy of the key file first (store.master_key), restart it, then rotate", http.StatusConflict)
			return
		}
		defer func() { _ = s.keyLock.Share() }()
	}
	// The wait for another rotation may have been long.
	if s.writeLoginEnded(w, r, info) {
		return
	}
	// The rotation replaces the key file with one protected as it was at
	// start. If it is not that file any more, saving would undo the change.
	if err := provider.CheckKeyFile(s.masterKeyPath); err != nil {
		log.Printf("rotation refused: %s: %v", s.masterKeyPath, err)
		jsonError(w, "the master key file changed since the server started (new passphrase, or another key); restart the server, then rotate", http.StatusConflict)
		return
	}
	oldKey, err := os.ReadFile(s.masterKeyPath)
	if err != nil {
		log.Printf("error reading old master key: %v", err)
		jsonError(w, "internal error", http.StatusInternalServerError)
		return
	}
	defer crypto.ZeroBytes(oldKey)
	prevPath := s.masterKeyPath + ".prev"
	staged := prevPath + ".new"

	if err := placeLeftoverKey(staged, prevPath, oldKey); err != nil {
		log.Printf("rotation refused: %s, left by an earlier rotation, may hold an old key and cannot be put in its place: %v", staged, err)
		jsonError(w, "rotation failed: an earlier rotation left a file next to the master key; see the server log", http.StatusInternalServerError)
		return
	}
	backup := prevPath

	// Rotate with afterSave callback: the callback writes the new key file
	// atomically while the store lock is held, preventing any window where
	// the store has new DEKs but the key file still has the old key.
	rotated, err := s.fileBackend.Store().RotateMasterKey(func() error {
		pendingKey := provider.PendingMasterKey()
		if pendingKey == nil {
			return fmt.Errorf("no pending key after rotation")
		}
		// The old key is put on disk first, but becomes .prev only once the
		// new one is saved: a failed rotation must not replace the .prev from
		// before. The plain error text keeps a directory sync failure here
		// from being taken for one of the key file, which RotateMasterKey
		// treats as saved.
		if err := fsutil.WriteFileAtomicStrict(staged, oldKey, 0600); err != nil {
			return fmt.Errorf("backing up master key to %s: %v", staged, err)
		}
		keyPath := fsutil.RealPath(s.masterKeyPath)
		var err error
		if provider.Passphrase() != "" {
			err = crypto.SaveProtectedMasterKey(keyPath, pendingKey, provider.Passphrase())
		} else {
			err = crypto.SaveMasterKeyAtomic(keyPath, pendingKey)
		}
		if err != nil && !errors.Is(err, fsutil.ErrDirSyncFailed) {
			os.Remove(staged)
			return err
		}
		if rerr := os.Rename(staged, prevPath); rerr != nil {
			backup = staged
			log.Printf("WARNING: the old master key stays at %s: %v", staged, rerr)
		} else if serr := fsutil.SyncDir(filepath.Dir(prevPath)); serr != nil {
			log.Printf("WARNING: syncing the directory of %s: %v", prevPath, serr)
		}
		return err
	})
	if err != nil {
		log.Printf("error rotating master key: %v", err)
		jsonError(w, "rotation failed", http.StatusInternalServerError)
		return
	}

	s.auditLogAllowed(r, info.Agent, "rotate-master", fmt.Sprintf("%d namespaces", rotated), ip)
	log.Printf("master key rotated by %s: %d namespaces re-wrapped", info.Agent, rotated)

	resp := map[string]interface{}{"status": "ok", "rotated": rotated}
	if rotated > 0 {
		resp["backup"] = backup
	}
	jsonOK(w, resp)
}

// placeLeftoverKey deals with a staged old key that a rotation could not finish
// with: one that is not the current key takes its place as .prev before the
// name is used again. Anything that cannot be read and judged is an error,
// because writing over it could lose the only copy of a key.
func placeLeftoverKey(staged, prevPath string, current []byte) error {
	fi, err := os.Lstat(staged)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return errors.New("not a regular file")
	}
	left, err := os.ReadFile(staged)
	if err != nil {
		return err
	}
	defer crypto.ZeroBytes(left)
	if bytes.Equal(left, current) {
		return nil
	}
	return os.Rename(staged, prevPath)
}

// resolveRequest is the JSON body for batch reference resolution.
// Nonce and Signature are only read to refuse them: nonce challenges and
// signed resolve were removed, and a client still sending them should hear so.
type resolveRequest struct {
	Refs []string `json:"refs"`
	// AllOrNothing: if any ref is refused, deliver none and spend no use.
	// phoenix exec sends it, since it runs nothing unless every ref resolved.
	AllOrNothing bool `json:"all_or_nothing,omitempty"`
	// Purpose is what the values are for: exec, verify or openclaw. Anything
	// else, or nothing, asks to be shown them (look.go).
	Purpose   string `json:"purpose,omitempty"`
	Nonce     string `json:"nonce,omitempty"`
	Signature string `json:"signature,omitempty"`
}

// delivery is one ref of a resolve that passed every check and is ready to send.
type delivery struct {
	ref, path, value string
	sealed           *crypto.SealedEnvelope // set when the caller asked for sealed values
	grant            *grant.Grant           // set when only a grant allows it
}

func deliveryPaths(ds []delivery) []string {
	out := make([]string, len(ds))
	for i, d := range ds {
		out[i] = d.path
	}
	return out
}

func deliveryGrants(ds []delivery) []*grant.Grant {
	out := make([]*grant.Grant, len(ds))
	for i, d := range ds {
		out[i] = d.grant
	}
	return out
}

// handleResolve: POST /v1/resolve, POST /v1/resolve-approved and POST
// /v1/resolve-look. The second reads only what a human approved for this agent
// (approvedAccess), the third only what one approved to be shown to it
// (lookAccess). They are addresses of their own so a server from before them
// refuses instead of ignoring a flag and using everything the agent may read.
func (s *Server) handleResolve(w http.ResponseWriter, r *http.Request) {
	approvedOnly, lookOnly := r.URL.Path == "/v1/resolve-approved", r.URL.Path == lookRoute
	resolveAction, grantAction := "resolve", grant.ActionReadValue
	if lookOnly {
		resolveAction, grantAction = "look", grant.ActionLook
	}
	info, err := s.authenticateInfo(r)
	if err != nil {
		handleAuthError(w, err)
		return
	}
	agentName := info.Agent

	ip := clientIP(r)

	dryRun := r.URL.Query().Get("dry_run") == "true"

	// Validate seal key header early (before processing refs)
	sealKey, sealErr := s.validateSealHeader(r, info)
	if sealErr == acl.ErrIdentityChanged {
		s.auditDenied(r, info, "resolve", "", ip, reasonIdentityChanged)
		writeIdentityChanged(w)
		return
	}
	if sealErr != nil {
		jsonError(w, sealErr.Error(), http.StatusBadRequest)
		return
	}

	var req resolveRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxRequestBodyBytes)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "invalid request body", http.StatusBadRequest)
		return
	}

	if len(req.Refs) == 0 {
		jsonError(w, "refs is required and must not be empty", http.StatusBadRequest)
		return
	}

	if req.Nonce != "" || req.Signature != "" {
		jsonError(w, "nonce challenges and signed resolve were removed; send refs only", http.StatusBadRequest)
		return
	}

	purpose := req.purpose(dryRun)
	// guarded: this read asks to be shown values without an approved look.
	guarded := purpose == purposeLook && !lookOnly

	values := make(map[string]string)
	sealedValues := make(map[string]*crypto.SealedEnvelope)
	errors := make(map[string]string)
	errorCodes := make(map[string]refDenial)
	// deny records a per-ref failure: the legacy message in errors (kept for
	// existing clients) and the stable code + next step in error_codes.
	deny := func(refStr, code, msg string) {
		errors[refStr] = msg
		errorCodes[refStr] = newRefDenial(code)
	}
	// denyReason audits and records a refusal by its access reason. The next
	// step depends on the path (request_use is only advertised for requestable
	// paths).
	denyReason := func(refStr, action, path, reason string) {
		s.auditDenied(r, info, action, path, ip, reason)
		code, msg := resolveDenial(reason)
		d := refDenial{Code: code, NextStep: s.denialNextStep(info, code, path, "read_value", ip)}
		if code == CodeUseOrAsk {
			d.lookFields = s.lookFieldsFor(info, reason, path, ip)
		}
		errors[refStr], errorCodes[refStr] = msg, d
	}

	// Session seal key binding check (once, before processing refs)
	if !s.checkSessionSealKey(w, r, info) {
		return
	}

	if s.writeLoginEnded(w, r, info) {
		return
	}

	// Reading can take a while; the token may have been taken away meanwhile.
	// Asked after every read, before its outcome counts for anything. A session
	// is checked per reference: what it was already allowed stays.
	tokenEnded := func() bool { return !info.UsedSession && s.writeLoginEnded(w, r, info) }

	// The 1Password reader checks exact listed names and shares one lazy
	// item listing across authorized refs, including dry runs and grants.
	get := s.backend.Get
	if b, ok := s.backend.(*store.OPBackend); ok {
		get = b.NewReader()
	}
	var deliveries []delivery
	seen := map[string]bool{}
	for _, refStr := range req.Refs {
		// The answer has one entry per ref, so a repeat adds nothing.
		if seen[refStr] {
			continue
		}
		if s.beforeResolveRef != nil {
			s.beforeResolveRef(len(seen))
		}
		seen[refStr] = true
		path, err := ref.Parse(refStr)
		if err != nil {
			s.auditDenied(r, info, "resolve", refStr, ip, "malformed_ref")
			deny(refStr, CodeInvalidRef, err.Error())
			continue
		}

		// Session scope/action, ACL, then request-use grants (per-ref).
		dec := accessDecision{}
		switch {
		case lookOnly:
			dec = s.lookAccess(info, path, ip)
		case approvedOnly:
			dec = s.approvedAccess(info, path, ip)
		default:
			dec = s.dataAccess(info, path, "read_value", acl.ActionReadValue, ip)
		}
		if guarded {
			dec = s.guardLook(info, path, ip, dec)
		}
		if dec.Reason == reasonTokenReplaced {
			// Not a per-ref problem: the whole request gets the 401 that
			// every other endpoint answers.
			s.writeDataDenial(w, r, info, resolveAction, path, ip, dec.Reason)
			return
		}
		if dec.Reason != "" {
			denyReason(refStr, resolveAction, path, dec.Reason)
			continue
		}
		if dec.Grant != nil && dec.Grant.SealedOnly && sealKey == nil {
			s.auditDeniedMetadata(info, resolveAction, path, ip, "sealed_required", grantAuditMetadata(r, dec.Grant))
			deny(refStr, CodeSealedRequired, "sealed delivery required")
			continue
		}

		// Attestation policy check (per-ref)
		if err := s.attestFull(r, path, info, sealKey != nil); err != nil {
			s.auditDeniedDetail(r, info, resolveAction, path, ip, "attestation", err.Error())
			// The errors string stays as it always was; error_codes carry the rule.
			code := attestationDenialCode(err)
			errors[refStr] = "attestation required"
			errorCodes[refStr] = refDenial{Code: code, NextStep: nextStepFor(code), ruleDetail: s.policyRuleDetail(info, err, ip)}
			continue
		}

		action := resolveAction
		if dryRun {
			action = "dry-resolve"
		}
		secret, err := get(path)
		if tokenEnded() {
			return
		}
		if dec.Grant != nil && !s.grantsOn() { // switched off during the read
			denyReason(refStr, action, path, reasonRequestsOff)
			continue
		}
		if err != nil {
			switch err {
			case store.ErrSecretNotFound:
				s.auditDenied(r, info, action, path, ip, "not_found")
				deny(refStr, CodeNotFound, "secret not found")
			case store.ErrInvalidPath:
				s.auditDenied(r, info, action, path, ip, "invalid_path")
				deny(refStr, CodeInvalidRef, "invalid path")
			default:
				s.auditDenied(r, info, action, path, ip, "internal_error")
				log.Printf("error in %s for %q by %s: %v", action, path, agentName, err)
				msg := "internal error"
				if s.onePassword() {
					msg = backendUnavailable
				}
				deny(refStr, CodeInternalError, msg)
			}
			continue
		}
		if dryRun {
			s.auditAllowedAccess(r, info, action, path, ip, false, dec.Grant, nil)
			values[refStr] = "ok"
			continue
		}

		d := delivery{ref: refStr, path: path, value: secret.Value, grant: dec.Grant}
		if sealKey != nil {
			if d.sealed, err = crypto.SealValue(path, refStr, secret.Value, sealKey); err != nil {
				log.Printf("error sealing resolved secret %q: %v", path, err)
				deny(refStr, CodeInternalError, "internal error")
				continue
			}
		}
		deliveries = append(deliveries, d)
	}

	if tokenEnded() { // the last refs may have been refused without a read
		return
	}
	if guarded && s.mustNotSee(info) { // switched on during the reads
		for _, d := range deliveries {
			denyReason(d.ref, resolveAction, d.path, reasonUseOrAsk)
		}
		deliveries = nil
	}
	// Everything that may be delivered is ready. Spend grant uses last, so a
	// use goes only with a value that is really handed over.
	if !(req.AllOrNothing && len(errors) > 0) {
		reasons := s.useGrants(info, ip, grantAction, deliveryPaths(deliveries), deliveryGrants(deliveries), req.AllOrNothing)
		// Spend may have refused because the token was just taken away. If
		// nothing was spent (in all_or_nothing one refusal means that), the
		// values that cost no use stay here too.
		refused, spent := false, false
		if info.UsedMachine && tokenEnded() {
			return
		}
		for i, d := range deliveries {
			refused = refused || reasons[i] != ""
			spent = spent || reasons[i] == "" && d.grant != nil && d.grant.MaxUses > 0
		}
		if refused && (req.AllOrNothing || !spent) && tokenEnded() {
			return
		}
		for i, d := range deliveries {
			if reasons[i] != "" {
				denyReason(d.ref, resolveAction, d.path, reasons[i])
			}
		}
		for _, d := range deliveries {
			if errors[d.ref] != "" || (req.AllOrNothing && len(errors) > 0) {
				continue
			}
			md := map[string]string(nil)
			if !lookOnly { // its action says it already
				md = readMetadata(info, purpose)
			}
			s.auditAllowedAccess(r, info, resolveAction, d.path, ip, sealKey != nil, d.grant, md)
			if d.sealed != nil {
				sealedValues[d.ref] = d.sealed
			} else {
				values[d.ref] = d.value
			}
		}
	}

	resp := map[string]interface{}{}
	if sealKey != nil && !dryRun {
		resp["sealed_values"] = sealedValues
	} else {
		resp["values"] = values
	}
	if len(errors) > 0 {
		resp["errors"] = errors
		resp["error_codes"] = errorCodes
	}
	if !dryRun {
		w.Header().Set("Cache-Control", "no-store")
	}
	jsonOK(w, resp)
}

// mayRead reports whether info may read the audit log (acl.PathAudit) or the
// server status (acl.PathStatus): admin there, as always (so *:admin), or list
// on exactly that path. list is read-only: neither answer holds a secret
// value, a token or a token hash, and these routes change nothing. A wildcard
// list rule does not count (see acl.AuthorizeExact). Sessions and machine
// sockets never get here: authenticate refuses them.
func (s *Server) mayRead(info *authInfo, path string) bool {
	if s.authorize(info, path, acl.ActionAdmin) == nil {
		return true
	}
	return s.acl.AuthorizeExact(info.Agent, path, acl.ActionList) == nil && s.loginEnded(info) == ""
}

// readerEntries is entries as a reader with only list (audit:list,
// status:list) may see them: an agent's seal public key in a grant line is
// shown as its fingerprint. Presenting that key is what require_sealed asks
// for, so a token alone must not be able to look it up (sealKeyFingerprint).
// Admin there sees the lines as they are.
func readerEntries(entries []audit.Entry) []audit.Entry {
	out := make([]audit.Entry, len(entries))
	for i, e := range entries {
		if key, ok := e.Metadata["seal_public_key"]; ok {
			md := maps.Clone(e.Metadata)
			delete(md, "seal_public_key")
			fp := sealKeyFingerprint(key)
			if fp == "" {
				fp = "hidden"
			}
			md["seal_key_fingerprint"] = fp
			e.Metadata = md
		}
		out[i] = e
	}
	return out
}

// handleStatus returns a comprehensive server status overview.
func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	info, err := s.authenticate(r)
	if err != nil {
		handleAuthError(w, err)
		return
	}

	if !s.mayRead(info, acl.PathStatus) {
		jsonError(w, `access denied: the server status needs "status:list" (or admin)`, http.StatusForbidden)
		return
	}

	uptime := time.Since(s.startTime).Round(time.Second)

	status := map[string]interface{}{
		"status":  "ok",
		"uptime":  uptime.String(),
		"secrets": s.secretCount(),
		"agents":  len(s.acl.ListAgents()),
		"time":    time.Now().UTC().Format(time.RFC3339),
	}

	// Policy summary
	if s.policy != nil {
		rules := s.shownRules(info, acl.PathStatus)
		policySummary := make(map[string]interface{}, len(rules))
		for pattern, rule := range rules {
			var checks []string
			if len(rule.AllowedIPs) > 0 {
				checks = append(checks, "IP-bound")
			}
			if rule.RequireSealed {
				checks = append(checks, "sealed-required")
			}
			if rule.AllowUnseal {
				checks = append(checks, "unseal-allowed")
			}
			if rule.RequestOnly {
				checks = append(checks, "request-only")
			}
			if rule.Hidden {
				checks = append(checks, "hidden")
			}
			policySummary[pattern] = strings.Join(checks, " + ")
		}
		status["policy_rules"] = len(rules)
		status["policy"] = policySummary
	}

	// Request-use grants: degraded store and audit lines still pending.
	if ar := s.accessStatus(); ar != nil {
		status["access_requests"] = ar
		status["audit"] = s.grantAuditStatus()
	}

	if s.featureList != nil {
		status["settings"] = s.featureList()
	}

	// Recent audit
	entries, err := audit.Query(s.auditPath, audit.QueryOptions{Limit: 5})
	if err == nil && len(entries) > 0 {
		if s.authorize(info, acl.PathStatus, acl.ActionAdmin) != nil {
			entries = s.maskHidden(info, readerEntries(entries))
		}
		status["recent_audit"] = entries
	}

	jsonOK(w, status)
}

// handlePolicyCheck returns whether a specific policy check passes for a path.
// Query params: path (required), check (required, e.g. "allow_unseal").
//
// allow_unseal is caller-aware (plan section 8): it is true only when the
// caller can read the path WITHOUT grants (ACL, or session scope + action +
// ACL) and the path's policy has allow_unseal. Grant-only access
// never unseals, so an envelope cached while a grant was active cannot be
// opened later. Paths the caller cannot read still get 200 {allowed:false},
// which is what the plugins' startup auth probes rely on. Sessions are
// accepted here (full authentication), unlike admin endpoints.
func (s *Server) handlePolicyCheck(w http.ResponseWriter, r *http.Request) {
	info, err := s.authenticateInfo(r)
	if err != nil {
		handleAuthError(w, err)
		return
	}

	path := r.URL.Query().Get("path")
	check := r.URL.Query().Get("check")
	if path == "" || check == "" {
		jsonError(w, "path and check query parameters required", http.StatusBadRequest)
		return
	}

	if check != "allow_unseal" {
		jsonError(w, "unsupported check: "+check, http.StatusBadRequest)
		return
	}

	allowed := false
	// Standing access only, as for any read: a request-only path has none.
	// Nor may an agent open a sealed value it must not see.
	authorized := s.baseAccessReason(info, path, "read_value", acl.ActionReadValue) == "" && !s.requestOnly(path) && !s.mustNotSee(info)
	if authorized && s.policy != nil {
		rule, _ := s.policy.RuleFor(path)
		allowed = rule != nil && rule.AllowUnseal
	}
	if allowed && s.onePassword() {
		// A blocked caller must not learn which paths exist.
		if !s.checkSessionSealKey(w, r, info) {
			return
		}
		key, err := s.validateSealHeader(r, info)
		if err != nil || s.attestFull(r, path, info, key != nil) != nil {
			allowed = false
		} else {
			paths, err := s.backend.List(path)
			if s.writeLoginEnded(w, r, info) {
				return
			}
			if err != nil {
				s.writeBackendError(w)
				return
			}
			// Listing takes a while; the setting may be on by now.
			allowed = slices.Contains(paths, path) && !s.mustNotSee(info)
		}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"path":    path,
		"check":   check,
		"allowed": allowed,
	})
}

// validateSealHeader checks the X-Phoenix-Seal-Key header against the agent's
// registered public seal key. Returns the decoded 32-byte public key if valid,
// or nil if no header is present. Returns an error if the header is present but
// invalid or mismatched.
//
// For session-authenticated requests, the ACL-registered seal key check is
// skipped. Session seal key binding is handled separately by checkSessionSealKey,
// which validates the header against the fingerprint bound at session mint time.
func (s *Server) validateSealHeader(r *http.Request, info *authInfo) (*[32]byte, error) {
	header := r.Header.Get("X-Phoenix-Seal-Key")
	if header == "" {
		return nil, nil
	}

	pubKey, err := crypto.DecodeSealKey(header)
	if err == nil {
		err = crypto.CheckSealPublicKey(pubKey)
	}
	if err != nil {
		return nil, fmt.Errorf("malformed seal key header: %w", err)
	}

	// Session-authenticated requests: seal key was already validated against
	// the session's bound fingerprint by checkSessionSealKey. Skip ACL check.
	if info.UsedSession {
		return pubKey, nil
	}

	var registered string
	if info.UsedMachine {
		if registered, err = s.acl.SealKeyBySerial(info.Agent, info.Serial); err != nil {
			return nil, err
		}
	} else if registered, err = s.acl.GetAgentSealKey(info.Agent); err != nil {
		return nil, fmt.Errorf("agent lookup failed: %w", err)
	}
	if registered == "" {
		return nil, fmt.Errorf("agent has no registered seal key")
	}
	registeredKey, err := crypto.DecodeSealKey(registered)
	if err != nil {
		return nil, fmt.Errorf("registered seal key is malformed: %w", err)
	}
	if *registeredKey != *pubKey {
		return nil, fmt.Errorf("seal key does not match registered key")
	}

	return pubKey, nil
}

// generateKeyPairRequest is the JSON body for POST /v1/keypair. The client
// makes the key pair and sends only the public half; the server never sees
// the private key.
type generateKeyPairRequest struct {
	AgentName     string `json:"agent_name"`
	SealPublicKey string `json:"seal_public_key"`
}

// handleGenerateKeyPair registers (or with ?force=true replaces) an agent's
// seal public key. It used to generate the pair and return the private key;
// a request without seal_public_key (an older CLI) gets a 400 saying so.
func (s *Server) handleGenerateKeyPair(w http.ResponseWriter, r *http.Request) {
	info, err := s.authenticate(r)
	if err != nil {
		handleAuthError(w, err)
		return
	}

	if err := s.authorize(info, "keypair", acl.ActionAdmin); err != nil {
		jsonError(w, "access denied: admin required", http.StatusForbidden)
		return
	}

	var req generateKeyPairRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxRequestBodyBytes)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "invalid request body", http.StatusBadRequest)
		return
	}

	if req.AgentName == "" {
		jsonError(w, "agent_name is required", http.StatusBadRequest)
		return
	}
	if req.SealPublicKey == "" {
		jsonError(w, "seal_public_key is required: the server no longer generates key pairs (it must never see the private key); update the phoenix CLI, which makes the pair locally", http.StatusBadRequest)
		return
	}
	pubKey, err := crypto.DecodeSealKey(req.SealPublicKey)
	if err == nil {
		err = crypto.CheckSealPublicKey(pubKey)
	}
	if err != nil {
		jsonError(w, "invalid seal_public_key: "+err.Error(), http.StatusBadRequest)
		return
	}

	// Verify agent exists
	_, err = s.acl.GetAgent(req.AgentName)
	if err != nil {
		jsonError(w, "agent not found", http.StatusNotFound)
		return
	}

	// Check if agent already has a seal key
	existing, _ := s.acl.GetAgentSealKey(req.AgentName)
	force := r.URL.Query().Get("force") == "true"
	if existing != "" && !force {
		jsonError(w, "agent already has a seal key (use ?force=true to rotate)", http.StatusConflict)
		return
	}

	if s.writeLoginEnded(w, r, info) {
		return
	}
	pubEncoded := crypto.EncodeSealKey(pubKey)
	if err := s.acl.SetAgentSealKey(req.AgentName, pubEncoded); err != nil {
		log.Printf("error storing seal key for %q: %v", req.AgentName, err)
		jsonError(w, "internal error", http.StatusInternalServerError)
		return
	}

	ip := clientIP(r)
	auditAction := "generate-keypair"
	if existing != "" {
		auditAction = "rotate-keypair"
	}
	s.auditLogAllowed(r, info.Agent, auditAction, req.AgentName, ip)

	w.Header().Set("Cache-Control", "no-store")
	jsonOK(w, map[string]string{
		"agent_name":      req.AgentName,
		"seal_public_key": pubEncoded,
	})
}

// handleAgentSubresource routes GET /v1/agents/{name}/seal-key
func (s *Server) handleAgentSubresource(w http.ResponseWriter, r *http.Request) {
	// Parse: /v1/agents/{name}/seal-key
	// An agent's name may itself hold a slash.
	agentTarget, ok := strings.CutSuffix(strings.TrimPrefix(r.URL.Path, "/v1/agents/"), "/seal-key")
	if !ok {
		jsonError(w, "not found", http.StatusNotFound)
		return
	}
	if agentTarget == "" {
		jsonError(w, "agent name is required", http.StatusBadRequest)
		return
	}

	s.handleGetSealKey(w, r, agentTarget)
}

func (s *Server) handleGetSealKey(w http.ResponseWriter, r *http.Request, agentTarget string) {
	info, err := s.authenticate(r)
	if err != nil {
		handleAuthError(w, err)
		return
	}

	if err := s.authorize(info, "keypair", acl.ActionAdmin); err != nil {
		jsonError(w, "access denied: admin required", http.StatusForbidden)
		return
	}

	pubKey, err := s.acl.GetAgentSealKey(agentTarget)
	if err != nil {
		jsonError(w, "agent not found", http.StatusNotFound)
		return
	}

	jsonOK(w, map[string]string{
		"agent_name":      agentTarget,
		"seal_public_key": pubKey,
	})
}

// sessionMintRequest is the JSON body for minting a session token.
type sessionMintRequest struct {
	Role          string `json:"role"`
	SealPublicKey string `json:"seal_public_key,omitempty"` // base64-encoded 32-byte X25519 key
}

// errSessionsOff is why a session token is refused while agent sessions are
// switched off on the Settings page. It is not a revoke: switched on again, the
// same token works.
var errSessionsOff = errors.New("agent sessions are switched off on this server; ask its owner")

func (s *Server) handleSessionMint(w http.ResponseWriter, r *http.Request) {
	if s.sessions == nil || s.sessionRoles == nil {
		jsonError(w, "session identity not enabled", http.StatusNotImplemented)
		return
	}
	if s.switches.Off(settings.Sessions) {
		jsonError(w, errSessionsOff.Error(), http.StatusNotImplemented)
		return
	}

	// Authenticate the bootstrap request using existing auth channels
	info, err := s.authenticateInfo(r)
	if err != nil {
		handleAuthError(w, err)
		return
	}
	if info.UsedMachine {
		handleAuthError(w, machineAuthError{})
		return
	}

	ip := clientIP(r)

	// Only the agent's own token mints. A session minting another would shed
	// its scope and seal key, and the new one could outlive it.
	if info.UsedSession {
		jsonDenied(w, "access_denied", "BOOTSTRAP_FAILED",
			"a session token cannot mint a session",
			"mint with the agent's bearer token",
			http.StatusForbidden)
		s.auditDenied(r, info, "session.mint", "", ip, "bootstrap_failed")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, MaxRequestBodyBytes)
	var req sessionMintRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "invalid request body", http.StatusBadRequest)
		return
	}

	if req.Role == "" {
		jsonError(w, "role is required", http.StatusBadRequest)
		return
	}

	// Look up role
	role, ok := s.sessionRoles[req.Role]
	if !ok {
		jsonDenied(w, "access_denied", "ROLE_NOT_FOUND",
			fmt.Sprintf("role %q does not exist", req.Role),
			"check available roles in server config",
			http.StatusNotFound)
		s.auditLogDenied(r, info.Agent, "session.mint", req.Role, ip, "role_not_found")
		return
	}

	// Determine bootstrap method from auth info
	bootstrapMethod := s.bootstrapMethod(info)

	// Check bootstrap trust
	if !s.bootstrapAllowed(role.BootstrapTrust, bootstrapMethod, info.IsLocal) {
		jsonDenied(w, "access_denied", "BOOTSTRAP_FAILED",
			fmt.Sprintf("auth method %q is not in role's bootstrap_trust list", bootstrapMethod),
			fmt.Sprintf("role %q accepts: %v", req.Role, role.BootstrapTrust),
			http.StatusForbidden)
		s.auditLogDenied(r, info.Agent, "session.mint", req.Role, ip, "bootstrap_failed")
		return
	}

	// Validate seal key if required
	var sealPubKey []byte
	if role.RequireSealKey {
		if req.SealPublicKey == "" {
			jsonDenied(w, "bad_request", "SEAL_KEY_REQUIRED",
				fmt.Sprintf("role %q requires a seal public key", req.Role),
				"include seal_public_key in the mint request",
				http.StatusBadRequest)
			return
		}
	}
	if req.SealPublicKey != "" {
		decoded, err := crypto.DecodeSealKey(req.SealPublicKey)
		if err == nil {
			err = crypto.CheckSealPublicKey(decoded)
		}
		if err != nil {
			jsonError(w, "invalid seal_public_key: "+err.Error(), http.StatusBadRequest)
			return
		}
		sealPubKey = decoded[:]
	}

	// Compute effective TTL
	ttl := s.sessionTTL(role.MaxTTL)

	namespaces := role.Namespaces
	actions := role.Actions // nil -> store defaults to ["list", "read_value"]

	// Mint session, bound to the bearer token this caller logged in with.
	var tokenStr string
	var sess *session.Session
	err = nil
	func() {
		defer s.switches.Hold()() // not past a switch-off that came while the body did
		if !s.switches.Off(settings.Sessions) {
			tokenStr, sess, err = s.sessions.Create(req.Role, info.Agent, info.SessionFP, sealPubKey, namespaces, actions, bootstrapMethod, ip, ttl)
		}
	}()
	if sess == nil && err == nil {
		jsonError(w, errSessionsOff.Error(), http.StatusNotImplemented)
		return
	}
	if errors.Is(err, session.ErrCredentialChanged) {
		// The agent was deleted or its token replaced while this request ran.
		s.auditDenied(r, info, "session.mint", req.Role, ip, "credential_changed")
		handleAuthError(w, err)
		return
	}
	if err != nil {
		log.Printf("session mint error: %v", err)
		jsonError(w, "internal error", http.StatusInternalServerError)
		return
	}

	// Audit log
	s.auditLogAllowed(r, info.Agent, "session.mint.approved", req.Role, ip)

	w.Header().Set("Cache-Control", "no-store")
	jsonOK(w, map[string]interface{}{
		"session_id":           sess.ID,
		"session_token":        tokenStr,
		"role":                 sess.Role,
		"expires_at":           sess.ExpiresAt.Format(time.RFC3339),
		"namespaces":           sess.Namespaces,
		"seal_key_fingerprint": sess.SealKeyFingerprint,
	})
}

func (s *Server) handleSessionRenew(w http.ResponseWriter, r *http.Request) {
	if s.sessions == nil || s.sessionRoles == nil {
		jsonError(w, "session identity not enabled", http.StatusNotImplemented)
		return
	}
	if s.switches.Off(settings.Sessions) {
		jsonError(w, errSessionsOff.Error(), http.StatusNotImplemented)
		return
	}

	info, err := s.authenticateInfo(r)
	if err != nil {
		handleAuthError(w, err)
		return
	}
	if info.UsedMachine {
		handleAuthError(w, machineAuthError{})
		return
	}

	if !info.UsedSession {
		jsonDenied(w, "bad_request", "SESSION_REQUIRED",
			"only session tokens can be renewed",
			"authenticate with a session token (phxs_ prefix)",
			http.StatusBadRequest)
		return
	}

	ip := clientIP(r)

	// Re-check that the role still exists in config
	role, ok := s.sessionRoles[info.SessionRole]
	if !ok {
		jsonDenied(w, "access_denied", "ROLE_NOT_FOUND",
			fmt.Sprintf("role %q no longer exists in server config", info.SessionRole),
			"contact your administrator",
			http.StatusForbidden)
		s.auditLogSessionDenied(r, info.Agent, "session.renew", info.SessionRole, ip, "role_not_found", info.SessionID)
		return
	}

	// Re-check bootstrap trust for the method the session was minted with
	if !s.bootstrapAllowed(role.BootstrapTrust, info.SessionBootstrap, session.IsLoopback(ip)) {
		jsonDenied(w, "access_denied", "BOOTSTRAP_FAILED",
			fmt.Sprintf("original bootstrap method %q is no longer trusted for role %q", info.SessionBootstrap, info.SessionRole),
			"mint a new session with a currently trusted auth method",
			http.StatusForbidden)
		s.auditLogSessionDenied(r, info.Agent, "session.renew", info.SessionRole, ip, "bootstrap_failed", info.SessionID)
		return
	}

	ttl := s.sessionTTL(role.MaxTTL)

	var tokenStr string
	var renewedSess *session.Session
	err = errSessionsOff
	func() {
		defer s.switches.Hold()()
		if !s.switches.Off(settings.Sessions) {
			tokenStr, renewedSess, err = s.sessions.Renew(info.SessionID, ttl)
		}
	}()
	if err == errSessionsOff {
		jsonError(w, errSessionsOff.Error(), http.StatusNotImplemented)
		return
	}
	if err != nil {
		switch err {
		case session.ErrCredentialChanged, session.ErrSessionNotFound, session.ErrSessionRevoked, session.ErrTokenExpired:
			s.denyRenewal(w, r, info, ip, err)
		default:
			log.Printf("session renew error: %v", err)
			jsonError(w, "internal error", http.StatusInternalServerError)
		}
		return
	}

	s.auditLogSessionAllowed(r, info.Agent, "session.renewed", info.SessionRole, ip, info.SessionID)

	w.Header().Set("Cache-Control", "no-store")
	jsonOK(w, map[string]interface{}{
		"session_id":    renewedSess.ID,
		"session_token": tokenStr,
		"role":          renewedSess.Role,
		"expires_at":    renewedSess.ExpiresAt.Format(time.RFC3339),
		"renewed":       true,
	})
}

// denyRenewal answers a renewal whose session stopped being valid after it
// logged in, the same way logging in with it now would.
func (s *Server) denyRenewal(w http.ResponseWriter, r *http.Request, info *authInfo, ip string, err error) {
	if errors.Is(err, session.ErrCredentialChanged) {
		s.auditEndedSessions(r, systemActor, ip, "credential_not_current", []*session.Session{{ID: info.SessionID, Agent: info.Agent}})
	}
	code := sessionErrorCode(err)
	s.auditLogSessionDenied(r, info.Agent, "session.renew", info.SessionRole, ip, code, info.SessionID)
	handleAuthError(w, &sessionAuthError{code: code, err: err})
}

// bootstrapMethod returns the primary auth method string from authInfo.
func (s *Server) bootstrapMethod(info *authInfo) string {
	if info.UsedBearer {
		return "bearer"
	}
	return "unknown"
}

// bootstrapAllowed checks if the auth method satisfies the role's bootstrap trust.
// "local" is additive -- a bearer+local request matches both "bearer" and "local".
func (s *Server) bootstrapAllowed(trustMethods []string, method string, isLocal bool) bool {
	for _, allowed := range trustMethods {
		if allowed == method {
			return true
		}
		if allowed == "local" && isLocal {
			return true
		}
	}
	return false
}

// sessionTTL computes the effective TTL for a session, respecting the role's max_ttl.
func (s *Server) sessionTTL(maxTTL string) time.Duration {
	if maxTTL == "" {
		return 0 // use store default
	}
	d, err := time.ParseDuration(maxTTL)
	if err != nil {
		return 0 // validated at config load, shouldn't happen
	}
	return d
}

// handleSessionList returns sessions visible to the caller.
// Session-token callers see only their own session. Admins see all.
// Non-admin bearer callers see sessions belonging to their agent.
func (s *Server) handleSessionList(w http.ResponseWriter, r *http.Request) {
	if s.sessions == nil {
		jsonError(w, "session identity not enabled", http.StatusNotImplemented)
		return
	}

	info, err := s.authenticateInfo(r)
	if err != nil {
		handleAuthError(w, err)
		return
	}

	ip := clientIP(r)

	// Session-token callers: can only see their own session
	if info.UsedSession {
		sess := s.sessions.Get(info.SessionID)
		if sess == nil {
			jsonOK(w, map[string]interface{}{"sessions": []interface{}{}})
			return
		}
		jsonOK(w, map[string]interface{}{"sessions": []interface{}{sessionToMap(sess)}})
		s.auditAllowed(r, info, "session.list", "self", ip)
		return
	}

	isAdmin := s.authorize(info, "sessions", acl.ActionAdmin) == nil
	// Query filters
	roleFilter := r.URL.Query().Get("role")
	agentFilter := r.URL.Query().Get("agent")

	// Non-admin cannot filter by another agent
	if agentFilter != "" && agentFilter != info.Agent && !isAdmin {
		jsonError(w, "access denied: admin required to filter by agent", http.StatusForbidden)
		return
	}

	all := s.sessions.List()

	var result []*session.Session
	for _, sess := range all {
		// Non-admin: only own sessions
		if !isAdmin && sess.Agent != info.Agent {
			continue
		}
		if roleFilter != "" && sess.Role != roleFilter {
			continue
		}
		if agentFilter != "" && sess.Agent != agentFilter {
			continue
		}
		result = append(result, sess)
	}

	items := make([]map[string]interface{}, 0, len(result))
	for _, sess := range result {
		items = append(items, sessionToMap(sess))
	}
	// After the lookups: an ended login is not "an ordinary agent", the name
	// may be another's now.
	if s.writeLoginEnded(w, r, info) {
		return
	}

	jsonOK(w, map[string]interface{}{"sessions": items})
	s.auditAllowed(r, info, "session.list", "", ip)
}

// handleSessionRouter dispatches /v1/sessions/{id} and /v1/sessions/{id}/revoke.
func (s *Server) handleSessionRouter(w http.ResponseWriter, r *http.Request) {
	if s.sessions == nil {
		jsonError(w, "session identity not enabled", http.StatusNotImplemented)
		return
	}

	path := strings.TrimPrefix(r.URL.Path, "/v1/sessions/")
	parts := strings.SplitN(path, "/", 2)
	id := parts[0]
	if id == "" {
		jsonError(w, "session ID required", http.StatusBadRequest)
		return
	}

	if len(parts) == 1 {
		if r.Method != "GET" {
			jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		s.handleSessionInfo(w, r, id)
	} else if parts[1] == "revoke" && r.Method == "POST" {
		s.handleSessionRevoke(w, r, id)
	} else {
		jsonError(w, "not found", http.StatusNotFound)
	}
}

// handleSessionInfo returns details of a single session.
func (s *Server) handleSessionInfo(w http.ResponseWriter, r *http.Request, id string) {
	info, err := s.authenticateInfo(r)
	if err != nil {
		handleAuthError(w, err)
		return
	}

	ip := clientIP(r)

	sess := s.sessions.Get(id)
	if sess == nil {
		jsonError(w, "session not found", http.StatusNotFound)
		return
	}

	// Authorization: session-token callers can only see their exact session
	// (scoped credentials never escalate to admin). Bearer callers can
	// see sessions belonging to their agent, or all sessions if admin.
	if info.UsedSession {
		if info.SessionID != id {
			jsonError(w, "access denied", http.StatusForbidden)
			return
		}
	} else {
		isAdmin := s.authorize(info, "sessions", acl.ActionAdmin) == nil
		if s.writeLoginEnded(w, r, info) {
			return
		}
		if info.Agent != sess.Agent && !isAdmin {
			jsonError(w, "access denied", http.StatusForbidden)
			return
		}
	}

	jsonOK(w, sessionToMap(sess))
	s.auditAllowed(r, info, "session.info", id, ip)
}

// handleSessionRevoke revokes a session by ID.
func (s *Server) handleSessionRevoke(w http.ResponseWriter, r *http.Request, id string) {
	info, err := s.authenticateInfo(r)
	if err != nil {
		handleAuthError(w, err)
		return
	}

	ip := clientIP(r)

	sess := s.sessions.Get(id)
	if sess == nil {
		jsonError(w, "session not found", http.StatusNotFound)
		return
	}

	// Authorization: session-token callers can only revoke their exact session
	// (scoped credentials never escalate to admin). Bearer callers can
	// revoke sessions belonging to their agent, or all sessions if admin.
	if info.UsedSession {
		if info.SessionID != id {
			jsonError(w, "access denied", http.StatusForbidden)
			return
		}
	} else {
		isAdmin := s.authorize(info, "sessions", acl.ActionAdmin) == nil
		if s.writeLoginEnded(w, r, info) {
			return
		}
		if info.Agent != sess.Agent && !isAdmin {
			jsonError(w, "access denied", http.StatusForbidden)
			return
		}
	}

	if err := s.sessions.Revoke(id); err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}

	s.auditAllowed(r, info, "session.revoke", id, ip)
	jsonOK(w, map[string]string{
		"status":     "revoked",
		"session_id": id,
	})
}

// sessionToMap converts a session to a JSON-friendly map (no token).
func sessionToMap(sess *session.Session) map[string]interface{} {
	return map[string]interface{}{
		"session_id":       sess.ID,
		"role":             sess.Role,
		"agent":            sess.Agent,
		"namespaces":       sess.Namespaces,
		"actions":          sess.Actions,
		"bootstrap_method": sess.BootstrapMethod,
		"source_ip":        sess.SourceIP,
		"created_at":       sess.CreatedAt.Format(time.RFC3339),
		"expires_at":       sess.ExpiresAt.Format(time.RFC3339),
		"revoked":          sess.Revoked,
	}
}
