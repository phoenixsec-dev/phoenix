package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/phoenixsec/phoenix/internal/acl"
	"github.com/phoenixsec/phoenix/internal/audit"
	"github.com/phoenixsec/phoenix/internal/config"
	"github.com/phoenixsec/phoenix/internal/grant"
	"github.com/phoenixsec/phoenix/internal/policy"
	"github.com/phoenixsec/phoenix/internal/session"
	"github.com/phoenixsec/phoenix/internal/settings"
	"github.com/phoenixsec/phoenix/internal/store"
)

// Request-use grants: the API on top of internal/grant (plan sections 7, 8).
//
// An agent that gets ACL_DENIED with next_step request_use asks a human for
// temporary use of exact paths (POST /v1/access-requests). An approver says
// yes or no. A yes becomes a grant that dataAccess consults when the normal
// ACL says no. Sessions (phxs_ tokens) can never request or use a grant.

// neverGrantable actions are refused whatever the config says.
var neverGrantable = []string{"list", "delete", "admin", "write"}

// SetGrantStore attaches the grant store. Without one, the request API
// answers 501 REQUESTS_DISABLED and no grant is ever consulted.
func (s *Server) SetGrantStore(st *grant.Store) {
	s.grants = st
	if st != nil {
		st.SetSocketCheck(s.socketCurrent)
	}
	if s.grantMatch == nil {
		s.grantMatch = func(c grant.Caller, path, action string) grant.MatchResult { return s.grants.Match(c, path, action) }
	}
}

// SetAccessRequests installs the current access_requests settings. Approval
// re-checks use whatever is installed at approval time.
func (s *Server) SetAccessRequests(cfg config.AccessRequestsSettings) {
	// Keep the configured names stable over each agent credential change.
	s.changes.mu.Lock()
	defer s.changes.mu.Unlock()
	cfg.Approvers = slices.Clone(cfg.Approvers)
	s.accessCfg.Store(&cfg)
}

// accessSettings returns the settings in force: the config's, with what the
// Settings page switched (Enabled=false when the block is missing).
func (s *Server) accessSettings() config.AccessRequestsSettings {
	c := s.accessCfg.Load()
	if c == nil {
		return config.AccessRequestsSettings{}
	}
	set := *c
	sw := s.switches
	set.Enabled = set.Enabled && !sw.Off(settings.Requests)
	set.RequireSealed = set.RequireSealed || sw.On(settings.SealedOnly)
	set.BindSourceIP = set.BindSourceIP || sw.On(settings.SameMachine)
	if sw.Off(settings.CLIApprovers) {
		set.Approvers = nil
	}
	set.NotifyIncludePaths = set.NotifyIncludePaths && !sw.Off(settings.AlertNames)
	if sw.Off(settings.AlertLink) {
		set.NotifyDashboardURL = ""
	}
	return set
}

// grantsOn reports whether grant-backed authorization is switched on.
func (s *Server) grantsOn() bool {
	return s.grants != nil && s.accessSettings().Enabled
}

// actionGrantable reports whether action may be requested under cfg.
// Where using a secret may be asked for, so may a look at it.
func actionGrantable(cfg config.AccessRequestsSettings, action string) bool {
	if action == grant.ActionLook {
		action = grant.ActionReadValue
	}
	return !slices.Contains(neverGrantable, action) && slices.Contains(cfg.GrantableActions, action)
}

// pathDenied reports whether path matches an access_requests.deny_paths glob.
func pathDenied(cfg config.AccessRequestsSettings, path string) bool {
	return session.PathInScope(path, cfg.DenyPaths)
}

// requestable is the rule for advertising request_use (plan section 10):
// feature on, action grantable, path not in deny_paths, and no policy rule
// that keeps the path from ip (when ip is known): a request a machine rule
// would block is refused, so it is never suggested.
func (s *Server) requestable(path, action, ip string) bool {
	if !s.grantsOn() {
		return false
	}
	cfg := s.accessSettings()
	if !actionGrantable(cfg, action) || pathDenied(cfg, path) {
		return false
	}
	if s.onePassword() && !store.IsOPPath(path) {
		return false
	}
	_, blocked := s.sourceBlocked(path, ip)
	return !blocked
}

// sourceBlocked reports whether the path's policy rule allows only source
// addresses that ip is not one of, with that rule's pattern. An unknown ip
// ("") is blocked by an address rule, as a read from it would be.
//
// The machine rule wins over a request: a person's yes says who may use a
// secret, the rule says from where, and a yes cannot widen the where. So a
// request from a blocked address is refused before anyone is asked, and the
// way to say yes to a new machine is a rule change (phoenix policy set).
// Sealed-only rules are not checked: they are about how a value is
// delivered, and a path's own require_sealed still applies to every read.
func (s *Server) sourceBlocked(path, ip string) (pattern string, blocked bool) {
	if s.policy == nil {
		return "", false
	}
	return s.policy.SourceBlocked(path, ip)
}

// reasonRequestOnly is dataAccess's answer when standing permission would
// read a request-only secret: only an approved request's grant may.
const reasonRequestOnly = "request_only"

// requestOnly reports whether a policy rule makes path request-only.
func (s *Server) requestOnly(path string) bool {
	_, ok := s.policy.RequestOnly(path) // nil engine: no rules
	return ok
}

// isApprover: a bearer login, listed in access_requests.approvers, and the
// token it logged in with is still its agent's.
// Admin ACL alone does not count. Self-approval is checked per request.
// Every approver-only path (approve, deny, ?agent= lists, full views,
// revoking others' grants) goes through this one check.
func (s *Server) isApprover(info *authInfo) bool {
	if !info.UsedBearer || !slices.Contains(s.accessSettings().Approvers, info.Agent) {
		return false
	}
	return s.loginEnded(info) == ""
}

// grantCaller describes the caller's credential for grant binding: the auth
// method plus the token fingerprint or socket binding. Sessions get an empty Caller,
// which matches no grant and is refused by Create (a second guard behind
// dataAccess step 1).
func (s *Server) grantCaller(info *authInfo, ip string) grant.Caller {
	if info.UsedSession {
		return grant.Caller{}
	}
	if info.UsedMachine {
		return socketCaller(info, ip)
	}
	c := grant.Caller{Agent: info.Agent, SourceIP: ip, AuthMethod: s.bootstrapMethod(info)}
	switch c.AuthMethod {
	case grant.AuthBearer:
		c.CredentialFP, c.IssueFP = info.BearerFP, info.SessionFP
	}
	return c
}

// --- enforcement (plan section 8) --------------------------------------------

// accessDecision is dataAccess's answer. Reason is "" when allowed, else
// "session_scope", "session_action", "acl", why the login ended (loginEnded),
// "grant_expired", "grant_used_up" or "grant_revoked". Grant is set when access
// comes only from a grant; useGrants must then say yes before a value is handed
// over.
type accessDecision struct {
	Reason string
	Grant  *grant.Grant
}

// dataAccess decides a data request:
//  1. session caller: scope, action and the ACL; grants
//     are never consulted, so a session with a caller-chosen seal key can
//     never reach a grant.
//  2. non-session caller the ACL allows: allowed.
//  3. non-session, grants on, grantable action, store healthy, Match finds an
//     active grant for this exact credential: allowed with Grant.
//  4. otherwise denied; grant_expired / grant_used_up / grant_revoked when a
//     matching grant ended in the last 24h, else acl.
//
// list, write and delete never reach step 3 (only read_value is grantable).
//
// On a request-only path (policy request_only) standing permission never
// reads the value: an ACL yes for read_value becomes reasonRequestOnly, and
// only a grant (step 3) lets the read through.
func (s *Server) dataAccess(info *authInfo, path, sessionAction string, aclAction acl.Action, ip string) accessDecision {
	reason := s.baseAccessReason(info, path, sessionAction, aclAction)
	if reason == "" && aclAction == acl.ActionReadValue && s.requestOnly(path) {
		reason = reasonRequestOnly
	}
	if (reason != "acl" && reason != reasonRequestOnly) || info.UsedSession {
		return accessDecision{Reason: reason}
	}
	if !s.grantsOn() || !actionGrantable(s.accessSettings(), string(aclAction)) {
		return accessDecision{Reason: reason}
	}
	m := s.grantMatch(s.grantCaller(info, ip), path, string(aclAction))
	if m.Grant != nil {
		// The credential could have changed since the lookup.
		if ended := s.loginEnded(info); ended != "" {
			return accessDecision{Reason: ended}
		}
		return accessDecision{Grant: m.Grant}
	}
	if m.Reason != "" {
		return accessDecision{Reason: m.Reason}
	}
	return accessDecision{Reason: reason}
}

// approvedAccess is dataAccess for reads that may use nothing but what a human
// approved: an exact "always" rule or a grant that matches this caller now. The
// rest of the agent's access list does not count. phoenix exec uses it for
// secrets its role may not read.
func (s *Server) approvedAccess(info *authInfo, path, ip string) accessDecision {
	if info.UsedSession || info.UsedMachine {
		return accessDecision{Reason: "acl"}
	}
	// An Always rule is standing permission too: on a request-only path only
	// a grant counts, and without one the answer says why the Always stopped.
	refused := "acl"
	if s.acl.HasAlways(info.Agent, path) {
		if !s.requestOnly(path) {
			return accessDecision{Reason: s.loginEnded(info)} // looked up by name
		}
		refused = reasonRequestOnly
	}
	if !s.grantsOn() || !actionGrantable(s.accessSettings(), grant.ActionReadValue) {
		return accessDecision{Reason: refused}
	}
	m := s.grants.Match(s.grantCaller(info, ip), path, grant.ActionReadValue)
	switch {
	case m.Grant != nil:
		if ended := s.loginEnded(info); ended != "" {
			return accessDecision{Reason: ended}
		}
		return accessDecision{Grant: m.Grant}
	case m.Reason != "":
		return accessDecision{Reason: m.Reason}
	}
	return accessDecision{Reason: refused}
}

// checkGrantSealed enforces sealed_only on grant-backed reads: without a
// validated seal key (validateSealHeader already required it to be the
// agent's registered key) the answer is 403 SEALED_REQUIRED / use_exec.
func (s *Server) checkGrantSealed(w http.ResponseWriter, r *http.Request, info *authInfo, action, path, ip string, g *grant.Grant, sealKeyValidated bool) bool {
	if g == nil || !g.SealedOnly || sealKeyValidated {
		return true
	}
	s.auditDeniedMetadata(info, action, path, ip, "sealed_required", grantAuditMetadata(r, g))
	jsonDenied(w, "access_denied", CodeSealedRequired,
		"your temporary grant for this path is only served sealed to your registered seal key",
		"use phoenix exec --redact-output, which requests and decrypts sealed values for you and hides them in the output",
		http.StatusForbidden)
	return false
}

// grantAuditMetadata is the caller metadata plus grant_id.
func grantAuditMetadata(r *http.Request, g *grant.Grant) map[string]string {
	md := callerAuditMetadata(r)
	if md == nil {
		md = map[string]string{}
	}
	md["grant_id"] = g.ID
	return md
}

// useGrants is the last check before granted values are delivered: it spends
// one use of each grant that has a use limit, all or none of them when
// allOrNone is set. The result has one entry per path, "" meaning deliver;
// anything else is the denial reason. A nil grant (the ACL allows the path)
// needs nothing. A request already under way when access requests were switched
// off ends here too.
func (s *Server) useGrants(info *authInfo, ip, action string, paths []string, gs []*grant.Grant, allOrNone bool) []string {
	reasons := make([]string, len(paths))
	defer s.switches.Hold()()
	if off := !s.grantsOn(); off || (action == grant.ActionSSHLogin && !s.sshOn()) {
		reason := reasonRequestsOff
		if !off {
			reason = reasonSSHOff
		}
		for i, g := range gs {
			if g != nil {
				reasons[i] = reason
			}
		}
		return reasons
	}
	var items []grant.SpendItem
	var at []int
	for i, g := range gs {
		if g != nil && (g.MaxUses > 0 || info.UsedMachine) {
			items, at = append(items, grant.SpendItem{GrantID: g.ID, Path: paths[i]}), append(at, i)
		}
	}
	for n, err := range s.spend(info, ip, action, items, allOrNone) {
		if err == nil {
			continue
		}
		if reasons[at[n]] = grant.SpendReason(err); reasons[at[n]] == "" {
			log.Printf("access requests: spending a use: %v", err)
			reasons[at[n]] = reasonUseNotSaved
		}
	}
	return reasons
}

// reasonUseNotSaved is useGrants' reason when the store could not record the
// use, so nothing was delivered.
const reasonUseNotSaved = "grant_use_not_saved"

// reasonRequestsOff is useGrants' reason when access requests were switched off
// after the grant was matched.
const reasonRequestsOff = "requests_off"

// reasonSSHOff is the same for SSH logins alone.
const reasonSSHOff = "ssh_off"

// spend calls the store only when there is something to spend, so a
// server without a grant store never needs one.
func (s *Server) spend(info *authInfo, ip, action string, items []grant.SpendItem, allOrNone bool) []error {
	if len(items) == 0 {
		return nil
	}
	c := s.grantCaller(info, ip)
	if !info.UsedMachine {
		c.Current = func() bool { return s.sessionCredentialCurrent(info.Agent, info.SessionFP) }
	}
	return s.grants.Spend(c, action, items, allOrNone)
}

// auditAllowedAccess logs an allowed read. Grant-backed reads carry metadata
// grant_id and count as a use (useGrants already counted the limited ones).
// extra is more metadata for the line, or nil.
func (s *Server) auditAllowedAccess(r *http.Request, info *authInfo, action, path, ip string, sealed bool, g *grant.Grant, extra map[string]string) {
	md := callerAuditMetadata(r)
	if g != nil {
		md = grantAuditMetadata(r, g)
	}
	if md == nil {
		md = map[string]string{}
	}
	maps.Copy(md, extra)
	s.logAudit(s.writeAudit(r, audit.Entry{
		Agent: info.Agent, Action: action, Path: path, Status: "allowed", IP: ip, Sealed: sealed, SessionID: info.SessionID, Metadata: md,
	}))
	if g == nil {
		return
	}
	if g.MaxUses == 0 && action != "dry-resolve" {
		s.grants.RecordUse(g.ID)
	}
}

// --- routes and shared plumbing ----------------------------------------------

func (s *Server) accessRoutes() {
	s.mux.HandleFunc("POST /v1/access-requests", s.handleAccessRequestCreate)
	s.mux.HandleFunc("GET /v1/access-requests", s.handleAccessRequestList)
	s.mux.HandleFunc("GET /v1/access-requests/{id}", s.handleAccessRequestGet)
	s.mux.HandleFunc("POST /v1/access-requests/{id}/approve", s.handleAccessRequestApprove)
	s.mux.HandleFunc("POST /v1/access-requests/{id}/approve-limited", s.handleAccessRequestApprove)
	s.mux.HandleFunc("POST /v1/access-requests/{id}/deny", s.handleAccessRequestDeny)
	s.mux.HandleFunc("GET /v1/grants", s.handleGrantList)
	s.mux.HandleFunc("POST /v1/grants/{id}/revoke", s.handleGrantRevoke)
	s.mux.HandleFunc("GET /v1/whoami", s.handleWhoami)
}

// accessAuth authenticates a request-use call. Every response is no-store.
// Sessions are refused (403 SESSION_CANNOT_REQUEST, or APPROVER_REQUIRED on
// approver-only endpoints); a server without a grant store answers 501.
func (s *Server) accessAuth(w http.ResponseWriter, r *http.Request, approverOnly bool) (*authInfo, bool) {
	w.Header().Set("Cache-Control", "no-store")
	info, err := s.authenticateInfo(r)
	if err != nil {
		handleAuthError(w, err)
		return nil, false
	}
	if info.UsedSession {
		if approverOnly {
			writeAccessError(w, CodeApproverRequired, "session tokens cannot approve or deny access requests", http.StatusForbidden)
		} else {
			jsonDeniedStep(w, "access_denied", CodeSessionCannotRequest,
				"access requests and grants use the agent's own bearer token, not a session",
				"", s.sessionRequestStep(r), http.StatusForbidden)
		}
		return nil, false
	}
	if s.grants == nil {
		writeAccessError(w, CodeRequestsDisabled, "access requests are not enabled on this server", http.StatusNotImplemented)
		return nil, false
	}
	return info, true
}

// sessionRequestStep is the next step for SESSION_CANNOT_REQUEST: request_use
// (resend with the agent's own identity) only when that request could
// succeed under the current settings. Both request routes supply paths
// and an action in the body. Other endpoints name no path, so
// only "feature on and read_value grantable" applies.
func (s *Server) sessionRequestStep(r *http.Request) string {
	action, paths := grant.ActionReadValue, []string(nil)
	if r.Method == http.MethodPost && (r.URL.Path == "/v1/access-requests" || r.URL.Path == "/v1/ssh/request") {
		var body accessRequestBody
		if json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&body) != nil {
			return NextAskUser
		}
		if body.Action != "" {
			action = body.Action
		}
		if paths = body.Paths; len(paths) == 0 {
			return NextAskUser
		}
	}
	if s.allRequestable(paths, action, clientIP(r)) {
		return NextRequestUse
	}
	return NextAskUser
}

// allRequestable reports whether the feature is on, action is grantable and
// every one of paths is requestable from ip (an empty list checks only the
// first two).
func (s *Server) allRequestable(paths []string, action, ip string) bool {
	if action == grant.ActionSSHLogin {
		return s.grantsOn() && s.sshRequestAllowed(paths)
	}
	if !s.grantsOn() || !actionGrantable(s.accessSettings(), action) {
		return false
	}
	for _, p := range paths {
		if !s.requestable(p, action, ip) {
			return false
		}
	}
	return true
}

// writeAccessError writes the denial shape for a request-use error.
func writeAccessError(w http.ResponseWriter, code, detail string, status int) {
	errMsg := "request_failed"
	if status == http.StatusForbidden {
		errMsg = "access_denied"
	}
	jsonDenied(w, errMsg, code, detail, "", status)
}

// grantErrStatus maps a grant store error code to its HTTP status (plan section 7).
var grantErrStatus = map[grant.Code]int{
	grant.CodeInvalidRequest:     http.StatusBadRequest,
	grant.CodeActionNotGrantable: http.StatusBadRequest,
	grant.CodeNotFound:           http.StatusNotFound,
	grant.CodeUnknownAgent:       http.StatusForbidden,
	grant.CodeNotPending:         http.StatusConflict,
	grant.CodeSelfApproval:       http.StatusForbidden,
	grant.CodeWideningNotAllowed: http.StatusBadRequest,
	grant.CodeEmptyGrant:         http.StatusBadRequest,
	grant.CodeGrantLimit:         http.StatusConflict,
	grant.CodeTooManyPending:     http.StatusTooManyRequests,
	grant.CodeRateLimited:        http.StatusTooManyRequests,
	grant.CodeRequestCooldown:    http.StatusTooManyRequests,
	grant.CodeAuditWriteFailed:   http.StatusInternalServerError,
	grant.CodeStoreWriteFailed:   http.StatusInternalServerError,
	grant.CodeRevokeNotDurable:   http.StatusInternalServerError,
	grant.CodeRequestsDegraded:   http.StatusServiceUnavailable,
	grant.CodeDeleteACLFailed:    http.StatusInternalServerError,
	grant.CodeCredentialChanged:  http.StatusConflict,
	grant.CodeAlwaysNotAllowed:   http.StatusBadRequest,
	grant.CodeACLWriteFailed:     http.StatusInternalServerError,
	grant.CodeSealKeyExists:      http.StatusConflict,
	grant.CodeSealKeyNotShown:    http.StatusConflict,
	grant.CodeSealKeyConflict:    http.StatusConflict,
}

// writeGrantError maps a store error to the denial shape. Only the store's
// own message is shown; the underlying cause (disk errors) is logged.
// 429s carry Retry-After in whole seconds.
func writeGrantError(w http.ResponseWriter, err error) {
	var ge *grant.Error
	if !errors.As(err, &ge) {
		log.Printf("access requests: unexpected error: %v", err)
		writeAccessError(w, CodeInternalError, "internal error", http.StatusInternalServerError)
		return
	}
	status, ok := grantErrStatus[ge.Code]
	if !ok {
		status = http.StatusInternalServerError
	}
	if ge.Err != nil {
		log.Printf("access requests: %s: %v", ge.Code, ge.Err)
	}
	if status == http.StatusTooManyRequests {
		secs := int(math.Ceil(ge.RetryAfter.Seconds()))
		w.Header().Set("Retry-After", strconv.Itoa(max(secs, 1)))
	}
	writeAccessError(w, string(ge.Code), ge.Msg, status)
}

// auditRequestRejected records a refused access-request call (limits,
// deny_paths, ...). The store audits only transitions; this covers the rest.
func (s *Server) auditRequestRejected(r *http.Request, info *authInfo, op string, paths []string, ip, code string) {
	s.auditDeniedMetadata(info, op, strings.Join(paths, ","), ip, strings.ToLower(code), callerAuditMetadata(r))
}

// decodeBody reads a small JSON body. An empty body is allowed when optional.
func decodeBody(w http.ResponseWriter, r *http.Request, v any, optional bool) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		if optional && errors.Is(err, io.EOF) {
			return true
		}
		writeAccessError(w, CodeInvalidRequest, "invalid request body", http.StatusBadRequest)
		return false
	}
	return true
}

// parseTTL parses an optional duration string ("" = 0).
func parseTTL(w http.ResponseWriter, v string) (time.Duration, bool) {
	if v == "" {
		return 0, true
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		writeAccessError(w, CodeInvalidRequest, "ttl must be a positive duration like 15m", http.StatusBadRequest)
		return 0, false
	}
	return d, true
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// --- views -------------------------------------------------------------------

// requestNextStep says what the agent should do next for a request (plan
// section 7 table). g is the request's grant, if any.
func requestNextStep(rq grant.Request, g *grant.Grant, now time.Time) (step, msg string) {
	switch rq.Status {
	case grant.StatusPending:
		return NextWait, fmt.Sprintf("Waiting for a human to answer in Phoenix. Tell the user what you asked for, then check again when they say they answered, or in a few minutes; do not check in a tight loop. The request expires at %s UTC.",
			rq.ExpiresAt.UTC().Format("15:04"))
	case grant.StatusDenied:
		return NextAskUser, "A human said no. Do not ask again; ask the user in chat if it is really needed."
	case grant.StatusExpired:
		if rq.Note != "" { // ended by Phoenix, which says why
			return NextAskUser, "This request ended: " + rq.Note + "."
		}
		return NextAskUser, "Nobody decided in time. Ask the user before requesting again."
	}
	if g == nil {
		return NextRequestUse, "Grant ended. Request again if still needed."
	}
	switch g.State(now) {
	case grant.GrantActive:
		if g.Action == grant.ActionSSHLogin {
			if g.UsesLeft(g.Paths[0]) == 0 {
				return NextRequestUse, "Every login certificate that was allowed has been issued. Request again for another."
			}
			return NextUseExec, fmt.Sprintf("Log in with phoenix ssh %s --request-id %s until %s.",
				strings.TrimPrefix(g.Paths[0], sshPathPrefix), rq.ID, fmtTime(g.ExpiresAt))
		}
		if g.Action == grant.ActionLook {
			return NextUseExec, fmt.Sprintf("Read it once with phoenix resolve phoenix://<path> until %s. The value will be in this conversation.", fmtTime(g.ExpiresAt))
		}
		// Name a path that can still be used.
		path, limit := g.Paths[0], ""
		for _, p := range g.Paths {
			if n := g.UsesLeft(p); n != 0 {
				path = p
				if n > 0 {
					limit = fmt.Sprintf(" (uses left: %d)", n)
				}
				break
			}
		}
		return NextUseExec, fmt.Sprintf("Use it with phoenix exec --redact-output --env NAME=phoenix://%s -- <command> until %s%s.",
			path, fmtTime(g.ExpiresAt), limit)
	case grant.GrantRevoked:
		return NextAskUser, "A human revoked this. Ask the user before requesting again."
	case grant.GrantUsed:
		return NextRequestUse, "Every allowed use was spent. Request again if still needed."
	}
	return NextRequestUse, "Grant ended. Request again if still needed."
}

// requestView is the JSON for one request. approver adds what only approvers
// see; nil is the agent's own view.
func (s *Server) requestView(rq grant.Request, approver *authInfo) map[string]any {
	now := s.now()
	var g *grant.Grant
	if rq.GrantID != "" {
		if got, ok := s.grants.GetGrant(rq.GrantID); ok {
			g = &got
		}
	}
	step, msg := requestNextStep(rq, g, now)
	var always []string
	if rq.Always {
		always = s.alwaysStillAllowed(rq)
		if len(always) > 0 {
			step, msg = NextUseExec, fmt.Sprintf("Allowed always. Use it with phoenix exec --redact-output --env NAME=phoenix://%s -- <command>.", always[0])
		} else {
			step, msg = NextAskUser, "A human took this access away again. Ask the user before requesting it."
		}
	}
	// Apply the current settings: a grant cannot be used while the feature
	// is off, and request_use is only advertised for requestable paths.
	switch {
	case step == NextUseExec && !rq.Always && !s.grantsOn():
		step, msg = NextAskUser, "Access requests are turned off on this server, so the grant cannot be used. Ask the user."
	case step == NextRequestUse && !s.allRequestable(rq.Paths, rq.Action, rq.SourceIP):
		step, msg = NextAskUser, "Grant ended and these paths cannot be requested right now. Ask the user."
	}
	v := map[string]any{
		"id":            rq.ID,
		"status":        string(rq.Status),
		"paths":         rq.Paths,
		"action":        rq.Action,
		"reason":        rq.Reason,
		"requested_ttl": rq.RequestedTTL.String(),
		"created_at":    fmtTime(rq.CreatedAt),
		"expires_at":    fmtTime(rq.ExpiresAt),
		"next_step":     step,
		"message":       msg,
	}
	if rq.Action == grant.ActionSSHLogin {
		v["ssh_sign_by_request"] = true
	}
	if !rq.DecidedAt.IsZero() {
		v["decided_at"] = fmtTime(rq.DecidedAt)
	}
	if rq.Note != "" {
		v["note"] = rq.Note
	}
	if rq.GrantID != "" {
		v["grant_id"] = rq.GrantID
	}
	if g != nil {
		v["granted_paths"] = g.Paths
		v["grant_expires_at"] = fmtTime(g.ExpiresAt)
		v["grant_state"] = string(g.State(now))
		v["sealed_only"] = g.SealedOnly
		addUses(v, *g)
	}
	if rq.Always {
		v["always"] = true
		v["granted_paths"] = always
	}
	key, _ := s.NewSealKey(rq)
	if key != "" && rq.Status == grant.StatusPending {
		v["new_seal_key_fingerprint"] = sealKeyFingerprint(key)
		// Not for the agent's own request, whoever else it is: see
		// sealKeyFingerprint. It cannot answer that one anyway.
		if approver != nil && approver.Agent != rq.Agent {
			v["new_seal_key"] = key
		}
	}
	if approver != nil {
		if !rq.OtherKeyAt.IsZero() {
			v["other_key_refused_at"] = fmtTime(rq.OtherKeyAt)
			v["other_key_refused_from"] = rq.OtherKeyIP
		}
		v["agent"] = rq.Agent
		v["source_ip"] = rq.SourceIP
		v["auth_method"] = rq.AuthMethod
		if rq.AuthMethod == grant.AuthSocket {
			originView(v, rq.Origin)
		}
		if rq.DecidedBy != "" {
			v["decided_by"] = rq.DecidedBy
		}
		// Per-path badge an approver needs: the agent's ACL already allows it.
		var allowed []string
		for _, p := range rq.Paths {
			if rq.Action == grant.ActionReadValue && s.acl.Authorize(rq.Agent, p, acl.Action(rq.Action)) == nil && !s.requestOnly(p) {
				allowed = append(allowed, p)
			}
		}
		v["already_allowed_paths"] = allowed
	}
	return v
}

// alwaysStillAllowed is the part of an "always" answer the agent's access list
// still holds. A human may have removed the rest since.
func (s *Server) alwaysStillAllowed(rq grant.Request) []string {
	out := []string{}
	for _, p := range rq.GrantedPaths {
		// A path made request-only since is not read by an Always rule.
		if s.acl.Authorize(rq.Agent, p, acl.Action(rq.Action)) == nil && !s.requestOnly(p) {
			out = append(out, p)
		}
	}
	return out
}

// addUses adds a grant's use limit to its JSON; nothing when it has none.
func addUses(v map[string]any, g grant.Grant) {
	if g.MaxUses == 0 {
		return
	}
	left := map[string]int64{}
	for _, p := range g.Paths {
		left[p] = g.UsesLeft(p)
	}
	v["max_uses"] = g.MaxUses
	v["uses_left"] = left
}

// grantView is the JSON for one grant. full adds approver-only facts.
func (s *Server) grantView(g grant.Grant, full bool) map[string]any {
	v := map[string]any{
		"id":          g.ID,
		"request_id":  g.RequestID,
		"agent":       g.Agent,
		"paths":       g.Paths,
		"action":      g.Action,
		"sealed_only": g.SealedOnly,
		"state":       string(g.State(s.now())),
		"created_at":  fmtTime(g.CreatedAt),
		"expires_at":  fmtTime(g.ExpiresAt),
		"use_count":   g.UseCount,
	}
	if !g.LastUsedAt.IsZero() {
		v["last_used_at"] = fmtTime(g.LastUsedAt)
	}
	if !g.RevokedAt.IsZero() {
		v["revoked_at"] = fmtTime(g.RevokedAt)
	}
	addUses(v, g)
	if full {
		v["approved_by"] = g.ApprovedBy
		v["auth_method"] = g.AuthMethod
		if g.AuthMethod == grant.AuthSocket {
			originView(v, g.Origin)
		}
		v["bound_source_ip"] = g.BoundSourceIP
		if g.RevokedBy != "" {
			v["revoked_by"] = g.RevokedBy
		}
	}
	return v
}

func jsonStatus(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(data)
}

// --- agent side --------------------------------------------------------------

type accessRequestBody struct {
	Paths  []string `json:"paths"`
	Action string   `json:"action"`
	Reason string   `json:"reason"`
	TTL    string   `json:"ttl"`
	// The public half of the agent's seal key. Registered by a yes when the
	// agent has no key yet.
	SealPublicKey string `json:"seal_public_key"`
}

// handleAccessRequestCreate files a request: POST /v1/access-requests.
// 201 for a new request, 200 when an identical one is already pending.
// Requests are accepted whether or not the path exists (no existence oracle).
func (s *Server) handleAccessRequestCreate(w http.ResponseWriter, r *http.Request) {
	info, ok := s.accessAuth(w, r, false)
	if !ok {
		return
	}
	ip := clientIP(r)
	cfg := s.accessSettings()
	if !cfg.Enabled {
		if raw := s.accessCfg.Load(); !info.UsedMachine && raw != nil && raw.Enabled {
			s.notePausedKey(r, info, ip) // paused on the Settings page
		}
		writeAccessError(w, CodeRequestsDisabled, "access requests are turned off on this server", http.StatusNotImplemented)
		return
	}
	if s.grants.Health().Degraded {
		writeAccessError(w, CodeRequestsDegraded, "access requests are temporarily unavailable", http.StatusServiceUnavailable)
		return
	}
	var body accessRequestBody
	if !decodeBody(w, r, &body, false) {
		return
	}
	if body.Action == "" {
		body.Action = grant.ActionReadValue
	}
	// Whatever refuses a request, a different key in it is shown on the ones
	// that wait. Only then: an accepted one was not refused.
	var in grant.CreateInput
	noteKey := func() {
		if in.SealKey != "" {
			s.grants.NoteOtherKey(in)
		}
	}
	reject := func(code, detail string, status int) {
		noteKey()
		s.auditRequestRejected(r, info, "access_request.create", body.Paths, ip, code)
		writeAccessError(w, code, detail, status)
	}
	if info.UsedMachine && (!grant.SocketMayAsk(body.Action) || body.SealPublicKey != "") {
		reject(CodeOperationNotAvailable, "Ask for read_value or look only. An admin sets up the identity's seal key.", http.StatusForbidden)
		return
	}
	sshLogin := body.Action == grant.ActionSSHLogin
	requestOnly := r.URL.Path == "/v1/ssh/request"
	if requestOnly && !sshLogin {
		reject(CodeInvalidRequest, "expected ssh_login", http.StatusBadRequest)
		return
	}
	if !sshLogin && !actionGrantable(cfg, body.Action) {
		reject(CodeActionNotGrantable, "only read_value (use a secret) or look (see its value once) can be requested", http.StatusBadRequest)
		return
	}
	paths, err := grant.NormalizePaths(body.Paths)
	if err != nil {
		msg := "invalid paths"
		var ge *grant.Error
		if errors.As(err, &ge) {
			msg = ge.Msg
		}
		reject(CodeInvalidRequest, msg, http.StatusBadRequest)
		return
	}
	body.Paths = paths
	if sshLogin && body.SealPublicKey != "" {
		reject(CodeInvalidRequest, "a login needs no seal key", http.StatusBadRequest)
		return
	}
	key, err := decodeBroughtKey(body.SealPublicKey)
	if err != nil {
		reject(CodeInvalidRequest, "seal_public_key is not a usable X25519 public key in base64", http.StatusBadRequest)
		return
	}
	var registered string
	if info.UsedMachine {
		registered, _ = s.acl.SealKeyBySerial(info.Agent, info.Serial)
	} else {
		registered = s.sealKeyOf(info.Agent)
	}
	if s.writeLoginEnded(w, r, info) {
		return // looked up by name, which may be another's now
	}
	c := s.grantCaller(info, ip)
	in = grant.CreateInput{
		Origin: c.Origin,
		Labels: grantLabels(info.Caller),
		Agent:  info.Agent, Paths: paths, Action: body.Action, Reason: body.Reason,
		SourceIP: ip, AuthMethod: c.AuthMethod, CredentialFP: c.CredentialFP, IssueFP: c.IssueFP,
		SealKey: key, KeyRegistered: key != "" && key == registered,
	}
	if !info.UsedMachine {
		in.Current = func() bool { return s.sessionCredentialCurrent(info.Agent, info.SessionFP) }
	}
	in.KeyRefused = key != "" && registered != "" && key != registered
	if in.KeyRefused {
		reject(CodeSealKeyExists, sealKeyExistsDetail, http.StatusConflict)
		return
	}
	// A login is not a secret: deny_paths, the ACL and sealing do not apply to it.
	if sshLogin {
		if s.sshCA != nil && s.switches.Off(settings.SSHLogins) {
			reject(CodeNotRequestable, "SSH logins are switched off on this server", http.StatusForbidden)
			return
		}
		// Whether SSH is on is createRequest's call, under the lock.
		if !s.sshHostKnown(paths) {
			reject(CodeNotRequestable, "ask for one configured SSH host per request, with no other paths", http.StatusForbidden)
			return
		}
	} else {
		for _, p := range paths {
			if pathDenied(cfg, p) {
				reject(CodeNotRequestable, neverAskDetail, http.StatusForbidden)
				return
			}
		}
		for _, p := range paths {
			if pattern, blocked := s.sourceBlocked(p, ip); blocked {
				noteKey()
				s.auditRequestRejected(r, info, "access_request.create", body.Paths, ip, CodeAddressNotAllowed)
				d := ruleDetail{Rule: policy.KindSourceAddress, YourAddress: ip}
				d.RulePattern, d.RuleChange = s.ruleChangeFor(info, pattern)
				jsonDeniedRule(w, CodeAddressNotAllowed, addressNotAllowedDetail(p, ip), addressRemediation(d), d)
				return
			}
		}
		// Check only the spelling here. A request must not reveal whether
		// a field is in the vault. Approval and use check the listing.
		if s.onePassword() {
			for _, p := range paths {
				if !store.IsOPPath(p) {
					reject(CodeInvalidRequest, "use the exact item/field path from the Phoenix list", http.StatusBadRequest)
					return
				}
			}
		}
		// Being allowed to use a secret is not being allowed to see it.
		allAllowed := body.Action != grant.ActionLook || !s.mustNotSee(info)
		for _, p := range paths {
			// A request-only secret is never "already allowed": standing
			// permission does not read it, so asking is the way in.
			if s.baseAccessReason(info, p, grant.ActionReadValue, acl.ActionReadValue) != "" || s.requestOnly(p) {
				allAllowed = false
				break
			}
		}
		if allAllowed && (key == "" || registered != "" || !s.keyWouldHelp(r, info, paths)) {
			reject(CodeAlreadyAllowed, "your ACL already allows this; no request needed", http.StatusConflict)
			return
		}
		if info.UsedMachine && cfg.RequireSealed && registered == "" {
			reject(CodeSealKeyNotRegistered, "Ask an admin to register a seal key with phoenix keypair generate and give this service the private file via PHOENIX_SEAL_KEY. Then ask again.", http.StatusBadRequest)
			return
		}
		if cfg.RequireSealed && key == "" && registered == "" {
			reject(CodeSealKeyNotRegistered, "this server hands out approved values only sealed, and this agent has no seal key and sent none, so nobody was asked. "+
				"The phoenix CLI and MCP server make the key and send it with the request: update the client, or fix what it says keeps it from saving a key", http.StatusBadRequest)
			return
		}
	}
	ttl, ok := parseTTL(w, body.TTL)
	if !ok {
		noteKey()
		return
	}
	if s.writeLoginEnded(w, r, info) {
		return
	}
	if requestOnly {
		// Like a normal login, reuse an approval and respect revocation.
		// Looking it up here issues no certificate and spends no use.
		match := s.grants.Match(c, paths[0], grant.ActionSSHLogin)
		if match.Grant != nil {
			if rq, ok := s.grants.GetRequest(match.Grant.RequestID); ok {
				jsonOK(w, s.requestView(rq, nil))
				return
			}
		} else if match.Reason == grant.ReasonGrantRevoked && r.URL.Query().Get("ask_again") != "true" {
			reject(CodeGrantRevoked, "a human revoked your access. Ask them before using --ask-again", http.StatusForbidden)
			return
		}
	}
	in.TTL = ttl
	rq, created, alert, offReason, err := s.createRequest(in)
	if offReason != "" { // switched off while the body was on its way
		noteKey()
		if offReason == CodeLocalServiceOff {
			s.refuseLocalServiceOff(w, r)
			return
		}
		if offReason == reasonSSHOff {
			reject(CodeNotRequestable, "SSH logins are switched off on this server", http.StatusForbidden)
			return
		}
		writeAccessError(w, CodeRequestsDisabled, "access requests are turned off on this server", http.StatusNotImplemented)
		return
	}
	if err != nil {
		if grant.CodeOf(err) != grant.CodeSealKeyConflict { // Create noted that itself
			noteKey()
		}
		s.auditRequestRejected(r, info, "access_request.create", paths, ip, string(grant.CodeOf(err)))
		writeGrantError(w, err)
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
		// New requests only; a duplicate of a pending one is not news.
		s.notifyAccessRequest(alert, rq)
	}
	jsonStatus(w, status, s.requestView(rq, nil))
}

// notePausedKey is all a request does while access requests are paused on the
// Settings page: a different seal key it brings is still shown on the agent's
// waiting requests, so whoever answers them after the pause sees it. Anything
// wrong with the request is not looked at; the answer is the pause.
func (s *Server) notePausedKey(r *http.Request, info *authInfo, ip string) {
	var body accessRequestBody
	if json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&body) != nil {
		return
	}
	key, err := decodeBroughtKey(body.SealPublicKey)
	if err != nil || key == "" || s.loginEnded(info) != "" {
		return
	}
	if body.Action == "" {
		body.Action = grant.ActionReadValue
	}
	// As handleAccessRequestCreate compares them: the store needs both.
	registered := s.sealKeyOf(info.Agent)
	c := s.grantCaller(info, ip)
	s.grants.NoteOtherKey(grant.CreateInput{
		Labels: grantLabels(info.Caller), Agent: info.Agent, Paths: body.Paths, Action: body.Action,
		SourceIP: ip, AuthMethod: c.AuthMethod, CredentialFP: c.CredentialFP, IssueFP: c.IssueFP, SealKey: key,
		KeyRegistered: key == registered, KeyRefused: registered != "" && key != registered,
		Current: func() bool { return s.sessionCredentialCurrent(info.Agent, info.SessionFP) },
	})
}

// createRequest files a request, unless access requests (or, for a login, SSH
// logins) are off now: off says which (reasonRequestsOff, reasonSSHOff).
// alert is the settings its alert goes out with, taken in the same step, so the
// switches when it was filed decide whether and what is sent (NotifyURL controls only the webhook).
func (s *Server) createRequest(in grant.CreateInput) (rq grant.Request, created bool, alert config.AccessRequestsSettings, off string, err error) {
	defer s.switches.Hold()()
	switch {
	case in.AuthMethod == grant.AuthSocket && s.switches.Off(settings.LocalService):
		return rq, false, alert, CodeLocalServiceOff, nil
	case !s.grantsOn():
		return rq, false, alert, reasonRequestsOff, nil
	case in.Action == grant.ActionSSHLogin && !s.sshRequestAllowed(in.Paths):
		return rq, false, alert, reasonSSHOff, nil
	}
	alert = s.accessSettings()
	if s.switches.Off(settings.RequestAlerts) {
		alert.NotifyURL = ""
	}
	rq, created, err = s.grants.Create(in)
	if err == nil && created && !s.switches.Off(settings.RequestAlerts) {
		s.pushRequest(rq)
	}
	return rq, created, alert, "", err
}

// handleAccessRequestList: GET /v1/access-requests[?status=&agent=].
// Approvers see every agent's requests; anyone else sees only their own.
func (s *Server) handleAccessRequestList(w http.ResponseWriter, r *http.Request) {
	info, ok := s.accessAuth(w, r, false)
	if !ok {
		return
	}
	q := r.URL.Query()
	status := grant.Status(q.Get("status"))
	switch status {
	case "", grant.StatusPending, grant.StatusApproved, grant.StatusDenied, grant.StatusExpired:
	default:
		writeAccessError(w, CodeInvalidRequest, "status must be pending, approved, denied or expired", http.StatusBadRequest)
		return
	}
	approver := s.isApprover(info)
	agent := info.Agent
	if approver {
		agent = q.Get("agent")
	} else if a := q.Get("agent"); a != "" && a != info.Agent {
		writeAccessError(w, CodeApproverRequired, "only approvers can list other agents' requests", http.StatusForbidden)
		return
	}
	viewer := info
	if !approver {
		viewer = nil
	}
	items := []map[string]any{}
	for _, rq := range s.grants.ListRequests(agent, status) {
		if !approver && !s.grantCaller(info, "").Owns(rq.AuthMethod, rq.CredentialFP) {
			continue
		}
		items = append(items, s.requestView(rq, viewer))
	}
	if s.writeLoginEnded(w, r, info) {
		return // after the lookup: the name may be another's now
	}
	jsonOK(w, map[string]any{"requests": items})
}

// handleAccessRequestGet: GET /v1/access-requests/{id}. Agents get 404 for
// anything that is not theirs, so IDs are not an existence oracle.
func (s *Server) handleAccessRequestGet(w http.ResponseWriter, r *http.Request) {
	info, ok := s.accessAuth(w, r, false)
	if !ok {
		return
	}
	rq, found := s.grants.GetRequest(r.PathValue("id"))
	approver := s.isApprover(info)
	viewer := info
	if !approver {
		viewer = nil
	}
	visible := found && (approver || rq.Agent == info.Agent && s.grantCaller(info, "").Owns(rq.AuthMethod, rq.CredentialFP))
	var view map[string]any
	if visible {
		view = s.requestView(rq, viewer)
	}
	if s.writeLoginEnded(w, r, info) {
		return // after the lookups: the name may be another's now
	}
	if !visible {
		writeAccessError(w, CodeNotFound, "request not found", http.StatusNotFound)
		return
	}
	jsonOK(w, view)
}

// handleGrantList: GET /v1/grants[?include=inactive&agent=]. Approvers see
// all grants; anyone else their own. Works while the feature is disabled.
func (s *Server) handleGrantList(w http.ResponseWriter, r *http.Request) {
	info, ok := s.accessAuth(w, r, false)
	if !ok {
		return
	}
	q := r.URL.Query()
	approver := s.isApprover(info)
	agent := info.Agent
	if approver {
		agent = q.Get("agent")
	} else if a := q.Get("agent"); a != "" && a != info.Agent {
		writeAccessError(w, CodeApproverRequired, "only approvers can list other agents' grants", http.StatusForbidden)
		return
	}
	items := []map[string]any{}
	for _, g := range s.grants.ListGrants(agent, q.Get("include") == "inactive") {
		if !approver && !s.grantCaller(info, "").Owns(g.AuthMethod, g.CredentialFP) {
			continue
		}
		items = append(items, s.grantView(g, approver))
	}
	if s.writeLoginEnded(w, r, info) {
		return // after the lookup: the name may be another's now
	}
	jsonOK(w, map[string]any{"grants": items})
}

// handleGrantRevoke: POST /v1/grants/{id}/revoke. An approver may revoke any
// grant; an agent only its own (others look like 404). Idempotent. Works
// while the feature is disabled. A revoke that could not be saved still
// denies at once but answers 500 REVOKE_NOT_DURABLE.
func (s *Server) handleGrantRevoke(w http.ResponseWriter, r *http.Request) {
	info, ok := s.accessAuth(w, r, false)
	if !ok {
		return
	}
	if s.writeLoginEnded(w, r, info) {
		return
	}
	// Whether it may revoke others' grants is decided as the revoke happens.
	release := s.switches.Hold()
	g, err := s.grants.Revoke(grant.RevokeInput{
		GrantID: r.PathValue("id"), By: info.Agent, IP: clientIP(r), OwnerOnly: !s.isApprover(info), Owner: s.grantCaller(info, clientIP(r)),
		Labels: grantLabels(info.Caller),
	})
	release()
	if err != nil {
		writeGrantError(w, err)
		return
	}
	jsonOK(w, map[string]any{"grant_id": g.ID, "state": string(g.State(s.now())), "revoked_at": fmtTime(g.RevokedAt)})
}

// --- approver side -----------------------------------------------------------

type approveBody struct {
	Paths []string `json:"paths"` // nil = every requested path; [] = EMPTY_GRANT
	TTL   string   `json:"ttl"`
	// Uses allowed per path; only on approve-limited. Raw, so that one given
	// as 0 or null is noticed and refused instead of meaning "any number".
	Uses json.RawMessage `json:"uses"`
	// The key the request brings, as the approver was shown it.
	SealPublicKey string `json:"seal_public_key"`
	// The approver was shown that another key was refused meanwhile.
	OtherKeySeen bool `json:"other_key_seen"`
}

// approverAuth authenticates and requires an approver. Checked before the
// request is looked up, so non-approvers learn nothing about request IDs.
func (s *Server) approverAuth(w http.ResponseWriter, r *http.Request) (*authInfo, bool) {
	info, ok := s.accessAuth(w, r, true)
	if !ok {
		return nil, false
	}
	if !s.isApprover(info) {
		writeAccessError(w, CodeApproverRequired, "this identity is not an access-request approver", http.StatusForbidden)
		return nil, false
	}
	return info, true
}

// handleAccessRequestApprove: POST /v1/access-requests/{id}/approve with an
// optional {"paths": [subset], "ttl": "15m"}. The caller must be an API
// approver; the re-checks themselves live in approveRequest. With a use limit,
// {"uses": 1}, it is .../approve-limited: a server from before use limits has
// no such address, where /approve would ignore the limit and allow any number
// of uses. /approve refuses "uses" so nobody learns to send it there. "Always" is
// not offered here: it changes an agent's access list, and an approver need
// not be an admin. Only the dashboard can answer "always".
func (s *Server) handleAccessRequestApprove(w http.ResponseWriter, r *http.Request) {
	info, ok := s.approverAuth(w, r)
	if !ok {
		return
	}
	ip := clientIP(r)
	if !s.accessSettings().Enabled {
		writeAccessError(w, CodeRequestsDisabled, "access requests are turned off; approvals are paused", http.StatusNotImplemented)
		return
	}
	var body approveBody
	if !decodeBody(w, r, &body, true) {
		return
	}
	ttl, ok := parseTTL(w, body.TTL)
	if !ok || s.writeLoginEnded(w, r, info) {
		return
	}
	var uses int64
	limited, given := strings.HasSuffix(r.URL.Path, "/approve-limited"), len(body.Uses) > 0
	if limited != given || (given && (json.Unmarshal(body.Uses, &uses) != nil || uses < 1)) {
		writeAccessError(w, CodeInvalidRequest, "a use limit goes to .../approve-limited with uses of at least 1, and only there", http.StatusBadRequest)
		return
	}
	nr, g, err := s.approveRequest(r.PathValue("id"), info.Agent, ip, true, grantLabels(info.Caller), grant.Approval{Paths: body.Paths, TTL: ttl, Uses: uses, SealKey: body.SealPublicKey, OtherKeySeen: body.OtherKeySeen}, func(paths []string, code string) {
		s.auditRequestRejected(r, info, "access_request.approve", paths, ip, code)
	})
	if err != nil {
		var ae *ApprovalError
		if errors.As(err, &ae) {
			writeAccessError(w, ae.Code, ae.Detail, ae.Status)
			return
		}
		writeGrantError(w, err)
		return
	}
	jsonOK(w, map[string]any{
		"request_id":  nr.ID,
		"status":      string(nr.Status),
		"grant_id":    g.ID,
		"agent":       g.Agent,
		"paths":       g.Paths,
		"expires_at":  fmtTime(g.ExpiresAt),
		"sealed_only": g.SealedOnly,
		"max_uses":    g.MaxUses,
	})
}

// ApprovalError is an approval refused by an API-level re-check (feature
// off, unknown request, self-approval, deny_paths, ...). Code is one of the
// denial codes in denial.go; Status is the HTTP status the API answers with.
// Grant store refusals come back as *grant.Error instead.
type ApprovalError struct {
	Code   string
	Detail string
	Status int
}

func (e *ApprovalError) Error() string { return e.Code + ": " + e.Detail }

// ErrorCode returns the denial code (lets the dashboard read it without
// importing this package).
func (e *ApprovalError) ErrorCode() string { return e.Code }

// listApprovalPaths checks only requested, selected fields. An invalid
// attempt to widen an approval must not trigger arbitrary vault lookups.
func (s *Server) listApprovalPaths(id, approver string, selected []string) ([]string, error) {
	if !s.onePassword() || s.grants == nil {
		return nil, nil
	}
	rq, ok := s.grants.GetRequest(id)
	if !ok || rq.Status != grant.StatusPending || rq.Action == grant.ActionSSHLogin || rq.Agent == approver {
		return nil, nil
	}
	paths := rq.Paths
	if selected != nil {
		paths = slices.DeleteFunc(paths, func(p string) bool { return !slices.Contains(selected, p) })
	}
	if len(paths) == 0 {
		return nil, nil
	}
	if b, ok := s.backend.(*store.OPBackend); ok {
		return b.ListForPaths(paths)
	}
	return s.backend.List("")
}

// approveRequest is the one approval path for the API and the dashboard.
// Everything is re-checked against the CURRENT config: feature on, action
// grantable, no path in deny_paths, require_sealed (and that the agent has a
// seal key or this request brings its first), bind_source_ip, TTL clamped to max_grant_ttl, and that the
// agent's token is still the one that asked. The store
// re-checks that the agent still exists and the active-grant cap. onReject
// audits refusals (not NOT_PENDING, which is an ordinary race).
//
// It does NOT decide who may approve: the API checks the approvers list
// first, the dashboard checks its login.
//
// apiApprover is set when the approver came in through the API: its place on
// the approvers list is checked again here, where nobody can switch it off
// before the answer is saved.
func (s *Server) approveRequest(id, approver, ip string, apiApprover bool, labels grant.Labels, how grant.Approval, onReject func(paths []string, code string)) (grant.Request, grant.Grant, error) {
	// Do slow lookups outside the settings lock. Only the approver sees
	// lookup errors, after the normal checks below.
	listed, listErr := s.listApprovalPaths(id, approver, how.Paths)
	// Nobody can switch access requests or Always off between this check and the
	// answer being saved.
	defer s.switches.Hold()()
	cfg := s.accessSettings()
	if s.grants == nil || !cfg.Enabled {
		return grant.Request{}, grant.Grant{}, &ApprovalError{CodeRequestsDisabled, "access requests are turned off; approvals are paused", http.StatusNotImplemented}
	}
	if apiApprover && !slices.Contains(cfg.Approvers, approver) {
		return grant.Request{}, grant.Grant{}, &ApprovalError{CodeApproverRequired, "this identity is not an access-request approver", http.StatusForbidden}
	}
	rq, found := s.grants.GetRequest(id)
	if !found {
		return grant.Request{}, grant.Grant{}, &ApprovalError{CodeNotFound, "request not found", http.StatusNotFound}
	}
	reject := func(code, detail string, status int) (grant.Request, grant.Grant, error) {
		onReject(rq.Paths, code)
		return grant.Request{}, grant.Grant{}, &ApprovalError{code, detail, status}
	}
	if rq.Agent == approver {
		return reject(CodeSelfApproval, "an agent cannot approve its own request", http.StatusForbidden)
	}
	if how.Always && rq.AuthMethod == grant.AuthSocket {
		return reject(CodeAlwaysNotAllowed, "A caller of a machine's local service can be allowed once or for a time. Always would give every machine using this identity access.", http.StatusBadRequest)
	}
	if how.Always && s.switches.Off(settings.Always) {
		return reject(CodeAlwaysNotAllowed, "Always is switched off on this server", http.StatusBadRequest)
	}
	if how.Always {
		alwaysPaths := rq.Paths
		if how.Paths != nil {
			alwaysPaths = how.Paths
		}
		for _, p := range alwaysPaths {
			if s.requestOnly(p) {
				return reject(CodeAlwaysNotAllowed, p+" is request-only: allow it once or for a time; Always would be standing access", http.StatusBadRequest)
			}
		}
	}
	if rq.Action == grant.ActionLook {
		// Shown once, whatever button or number was sent.
		if how.Always || how.Uses > 1 {
			return reject(CodeAlwaysNotAllowed, "a look shows the value once: approve it once, not always or for more uses", http.StatusBadRequest)
		}
		how.Uses = 1
	}
	sshLogin := rq.Action == grant.ActionSSHLogin
	if !sshLogin && !actionGrantable(cfg, rq.Action) {
		return reject(CodeActionNotGrantable, "this action is no longer grantable", http.StatusBadRequest)
	}
	check := rq.Paths
	if how.Paths != nil {
		check = how.Paths
	}
	// Access is tied to the token that asked. If it was replaced, a yes could
	// only reach whoever holds the new one.
	a, err := s.acl.GetAgent(rq.Agent)
	if err != nil {
		return reject(CodeUnknownAgent, "requesting agent no longer exists", http.StatusForbidden)
	}
	if rq.AuthMethod == grant.AuthSocket {
		if !s.RequestTokenCurrent(rq) {
			return reject(CodeCredentialChanged, "The socket or rule, the machine or the identity changed. The agent has to ask again.", http.StatusConflict)
		}
	} else if !tokenAsked(rq, a) {
		return reject(CodeCredentialChanged, "this agent's token was replaced after it asked; it has to ask again", http.StatusConflict)
	}
	if sshLogin {
		if !s.sshRequestAllowed(rq.Paths) {
			return reject(CodeNotRequestable, "this SSH host is no longer configured", http.StatusForbidden)
		}
	} else {
		for _, p := range check {
			if pathDenied(cfg, p) {
				return reject(CodeNotRequestable, "a path in this request is now on this server's never-ask list (access_requests.deny_paths in its config file); only a person can change that list", http.StatusForbidden)
			}
		}
		// Filed before this check existed, or the rule changed since. Only a
		// waiting request: one already answered is the store's to report.
		for _, p := range check {
			if _, blocked := s.sourceBlocked(p, rq.SourceIP); blocked && rq.Status == grant.StatusPending {
				return reject(CodeAddressNotAllowed, fmt.Sprintf("%s asked from %s, and a rule on %s does not let that address read it, so a yes would not let it read the secret. "+
					"The rule has to change instead", rq.Agent, rq.SourceIP, p), http.StatusForbidden)
			}
		}
		if cfg.RequireSealed && !s.requestHasKey(rq) {
			return reject(CodeSealKeyNotRegistered, "sealed delivery is required and the agent has no registered seal key", http.StatusBadRequest)
		}
	}
	// A request already answered registers nothing more; the store says what it is.
	if rq.Status == grant.StatusPending {
		if !sshLogin && s.onePassword() {
			for _, p := range check {
				if !slices.Contains(rq.Paths, p) {
					return reject(CodeWideningNotAllowed, "a path was not requested", http.StatusBadRequest)
				}
				if listErr != nil {
					return reject(CodeInternalError, backendUnavailable, http.StatusServiceUnavailable)
				}
				if !slices.Contains(listed, p) {
					return reject(CodeNotFound, "a requested path is not uniquely listed in 1Password", http.StatusNotFound)
				}
			}
		}
		if kerr := s.checkNewKey(rq, how.SealKey); kerr != nil {
			return reject(kerr.Code, kerr.Detail, kerr.Status)
		}
	}
	var nr grant.Request
	var g grant.Grant
	if how.Always {
		nr, err = s.grants.ApproveAlways(grant.AlwaysInput{RequestID: id, Approver: approver, ApproverIP: ip, Paths: how.Paths, OtherKeySeen: how.OtherKeySeen, Labels: labels})
	} else {
		nr, g, err = s.grants.Approve(grant.ApproveInput{
			RequestID: id, Approver: approver, ApproverIP: ip, Paths: how.Paths, TTL: how.TTL, MaxUses: how.Uses,
			// A login is always tied to the IP that asked, whatever secrets are set to.
			MaxTTL: cfg.MaxGrantTTL, SealedOnly: cfg.RequireSealed && !sshLogin, BindSourceIP: cfg.BindSourceIP || sshLogin,
			OtherKeySeen: how.OtherKeySeen, Labels: labels,
		})
	}
	if err != nil {
		if grant.CodeOf(err) != grant.CodeNotPending {
			onReject(rq.Paths, string(grant.CodeOf(err)))
		}
		return grant.Request{}, grant.Grant{}, err
	}
	return nr, g, nil
}

// ApproveAccessRequestAs approves a request for an approver the caller has
// already authenticated, with the same re-checks as the API. The dashboard
// uses it with approver "dashboard@<ip>"; it is not subject to the
// access_requests.approvers list (that list is for API/CLI identities).
// Refusals are audited under the approver's name.
func (s *Server) ApproveAccessRequestAs(id, approver, ip string, how grant.Approval) (grant.Request, grant.Grant, error) {
	return s.approveRequest(id, approver, ip, false, grant.Labels{}, how, func(paths []string, code string) {
		s.logAudit(s.audit.LogDenied(approver, "access_request.approve", strings.Join(paths, ","), ip, strings.ToLower(code)))
	})
}

// AccessRequestSettings returns the access_requests settings in force now
// (Enabled=false when the block is missing). The dashboard reads it to show
// delivery mode and the legal TTL choices.
func (s *Server) AccessRequestSettings() config.AccessRequestsSettings {
	return s.accessSettings()
}

// handleAccessRequestDeny: POST /v1/access-requests/{id}/deny with an
// optional {"note": "..."}. Works while the feature is disabled.
func (s *Server) handleAccessRequestDeny(w http.ResponseWriter, r *http.Request) {
	info, ok := s.approverAuth(w, r)
	if !ok {
		return
	}
	var body struct {
		Note string `json:"note"`
	}
	if !decodeBody(w, r, &body, true) || s.writeLoginEnded(w, r, info) {
		return
	}
	var rq grant.Request
	err := s.asApprover(info, func() error {
		var err error
		rq, err = s.grants.Deny(grant.DenyInput{
			RequestID: r.PathValue("id"), Denier: info.Agent, DenierIP: clientIP(r), Note: body.Note, Labels: grantLabels(info.Caller),
		})
		return err
	})
	if errors.Is(err, errNoLongerApprover) {
		writeAccessError(w, CodeApproverRequired, "this identity is not an access-request approver", http.StatusForbidden)
		return
	}
	if err != nil {
		writeGrantError(w, err)
		return
	}
	jsonOK(w, map[string]any{"request_id": rq.ID, "status": string(rq.Status), "decided_at": fmtTime(rq.DecidedAt)})
}

// errNoLongerApprover: the approvers list changed while the request ran.
var errNoLongerApprover = errors.New("no longer an approver")

// asApprover runs do only while info is still an approver, and nobody can
// switch that off on the Settings page until it is done.
func (s *Server) asApprover(info *authInfo, do func() error) error {
	defer s.switches.Hold()()
	if !s.isApprover(info) {
		return errNoLongerApprover
	}
	return do()
}

// --- whoami ------------------------------------------------------------------

// handleWhoami: GET /v1/whoami. The caller's identity, its own ACL rules,
// active grants and pending requests, and the access_requests summary. A
// session caller gets its session scope and grants: [] (grants are used
// through the agent's own identity, never a session).
func (s *Server) handleWhoami(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	info, err := s.authenticateInfo(r)
	if err != nil {
		handleAuthError(w, err)
		return
	}
	cfg := s.accessSettings()
	enabled := s.grantsOn()
	grantable := []string{}
	if enabled {
		grantable = cfg.GrantableActions
	}
	resp := map[string]any{
		"agent":     info.Agent,
		"who":       info.Caller.Who,
		"host":      info.Caller.Host,
		"authority": info.Caller.Authority,
		"kind":      info.Labels.Kind,
		"formerly":  info.Labels.Formerly,
		"attested":  info.Caller.Attested,
		"source_ip": clientIP(r),
		"access_requests": map[string]any{
			"enabled":           enabled,
			"grantable_actions": grantable,
			"sealed_required":   cfg.RequireSealed,
		},
	}
	access := resp["access_requests"].(map[string]any)
	var key string
	if info.UsedMachine {
		key, _ = s.acl.SealKeyBySerial(info.Agent, info.Serial)
	} else {
		key = s.sealKeyOf(info.Agent)
	}
	access["seal_key_registered"] = key != ""
	if info.UsedSession {
		resp["auth_method"] = "session"
		resp["session"] = map[string]any{
			"id":         info.SessionID,
			"role":       info.SessionRole,
			"namespaces": info.SessionNamespaces,
			"actions":    info.SessionActions,
		}
		resp["grants"] = []any{}
		resp["pending_requests"] = []any{}
		resp["note"] = "grants are used through the agent's own bearer token, not a session"
		if s.writeLoginEnded(w, r, info) {
			return
		}
		jsonOK(w, resp)
		return
	}
	access["seal_key_fingerprint"] = sealKeyFingerprint(key)
	c := s.grantCaller(info, "")
	resp["auth_method"] = c.AuthMethod
	if info.UsedMachine {
		originView(resp, c.Origin)
	}
	resp["acl"] = []map[string]any{}
	if a, err := s.acl.GetAgent(info.Agent); err == nil {
		resp["acl"] = aclRules(a)
	}
	grants := []map[string]any{}
	pending := []map[string]any{}
	if s.grants != nil {
		for _, g := range s.grants.ListGrants(info.Agent, false) {
			if !c.Owns(g.AuthMethod, g.CredentialFP) {
				continue
			}
			v := map[string]any{
				"id": g.ID, "paths": g.Paths, "action": g.Action,
				"expires_at": fmtTime(g.ExpiresAt), "sealed_only": g.SealedOnly,
			}
			addUses(v, g)
			grants = append(grants, v)
		}
		for _, rq := range s.grants.ListRequests(info.Agent, grant.StatusPending) {
			if !c.Owns(rq.AuthMethod, rq.CredentialFP) {
				continue
			}
			pending = append(pending, map[string]any{"id": rq.ID, "paths": rq.Paths, "expires_at": fmtTime(rq.ExpiresAt)})
		}
	}
	resp["grants"] = grants
	resp["pending_requests"] = pending
	// Everything above was looked up by name, so it may be a new token's.
	if s.writeLoginEnded(w, r, info) {
		return
	}
	jsonOK(w, resp)
}

// aclRules lists an agent's own rules for whoami.
func aclRules(a *acl.Agent) []map[string]any {
	rules := []map[string]any{}
	for _, p := range a.Permissions {
		if p.Always != nil && p.Always.Staged {
			continue // not a permission yet
		}
		rule := map[string]any{"path": p.Path, "actions": p.Actions}
		if p.Always != nil {
			rule["always"] = true
		}
		rules = append(rules, rule)
	}
	return rules
}

// --- agent delete and status -------------------------------------------------

// deleteAgentWithGrants runs DELETE /v1/agents/{name} through the grant store:
// under its lock, durably revoke the agent's grants, expire its pending
// requests, THEN remove the ACL entry. If the grant
// save fails nothing is removed (500). remove ends the agent's sessions and
// removes the ACL entry. Writes the error response and returns false on failure.
func (s *Server) deleteAgentWithGrants(w http.ResponseWriter, r *http.Request, actor, target string, remove func() error) bool {
	if _, err := s.acl.GetAgent(target); err != nil {
		jsonError(w, "agent not found", http.StatusNotFound)
		return false
	}
	_, err := s.grants.DeleteAgentBy(target, actor, clientIP(r), grantLabels(callerFor(r, actor)), remove)
	if err == nil {
		return true
	}
	var ge *grant.Error
	if errors.As(err, &ge) && ge.Code == grant.CodeDeleteACLFailed && errors.Is(ge.Err, acl.ErrAgentNotFound) {
		jsonError(w, "agent not found", http.StatusNotFound)
		return false
	}
	log.Printf("error deleting agent %q: %v", target, err)
	writeGrantError(w, err)
	return false
}

// accessStatus is the /v1/status "access_requests" section, or nil when no
// grant store is attached.
func (s *Server) accessStatus() map[string]any {
	if s.grants == nil {
		return nil
	}
	h := s.grants.Health()
	st := map[string]any{
		"enabled":       s.accessSettings().Enabled,
		"state":         "ok",
		"pending":       len(s.grants.ListRequests("", grant.StatusPending)),
		"active_grants": len(s.grants.ListGrants("", false)),
	}
	if h.Degraded {
		st["state"] = "degraded"
		st["reason"] = h.Reason
		st["writes_refused"] = h.WritesRefused
	}
	if h.QuarantinedTo != "" {
		st["quarantined_to"] = h.QuarantinedTo
	}
	return st
}

// grantAuditStatus is "degraded" while committed grant events are still
// waiting to reach the audit log (they are retried every cleanup tick).
func (s *Server) grantAuditStatus() map[string]any {
	n := s.grants.Health().AuditPending
	if n > 0 {
		return map[string]any{"state": "degraded", "pending_events": n}
	}
	return map[string]any{"state": "ok"}
}

// --- audit sink --------------------------------------------------------------

// grantAuditSink writes grant store events to the Phoenix audit log. The
// actor (approver, agent or "system") is the audit agent, the event name is
// the action, and the paths are joined into the audit path. Failed-phase
// lines are logged as denied.
type grantAuditSink struct{ l *audit.Logger }

// NewGrantAuditSink adapts the audit logger for grant.Options.Audit.
func NewGrantAuditSink(l *audit.Logger) grant.AuditSink { return grantAuditSink{l: l} }

func (g grantAuditSink) Append(e grant.Event) error {
	md := e.Metadata()
	if e.Action != "" {
		md["grant.action"] = e.Action
	}
	actor := e.Actor
	if actor == "" {
		actor = e.Agent
	}
	entry := audit.Entry{
		Agent: actor, Action: e.Name, Path: strings.Join(e.Paths, ","), Status: "allowed", IP: e.ActorIP, Metadata: md,
		Caller: audit.Caller{Who: e.ActorWho, Authority: e.ActorAuthority, Host: e.ActorHost, Attested: e.ActorHost != ""},
	}
	if e.Phase == grant.PhaseFailed {
		entry.Status, entry.Reason = "denied", "store_write_failed"
	}
	return g.l.Log(entry)
}
