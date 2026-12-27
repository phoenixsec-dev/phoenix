package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/phoenixsec/phoenix/internal/acl"
	"github.com/phoenixsec/phoenix/internal/audit"
	"github.com/phoenixsec/phoenix/internal/change"
	"github.com/phoenixsec/phoenix/internal/grant"
	"github.com/phoenixsec/phoenix/internal/machine"
	"github.com/phoenixsec/phoenix/internal/policy"
)

// Denial contract shared by every access denial the API returns.
//
// Each denial carries a stable `code` and a `next_step` from the closed sets
// below, so CLI, MCP and plugins can tell an agent what to do next without
// parsing free text. The public list lives in docs/denial-codes.md; keep the
// two in sync. Clients treat any code or next_step they do not know as
// NextAskUser.

// Next steps an agent may be told to take after a denial.
const (
	NextRequestUse    = "request_use"    // ask Phoenix for temporary use (request-use grants)
	NextWait          = "wait"           // a human decision is pending; poll again
	NextUseExec       = "use_exec"       // use the value through phoenix exec, not plaintext
	NextRemintSession = "remint_session" // mint a new session (or one with a different role)
	NextAskUser       = "ask_user"       // only a human can fix this
	NextNone          = "none"           // not an access problem; retrying or asking will not help
)

// Codes for data-access denials (get, set, delete, resolve).
const (
	CodeACLDenied           = "ACL_DENIED"
	CodeAttestationRequired = "ATTESTATION_REQUIRED"
	CodeSealedRequired      = "SEALED_REQUIRED"
	CodeScopeExceeded       = "SCOPE_EXCEEDED"
	CodeActionDenied        = "ACTION_DENIED"
	CodeNotFound            = "NOT_FOUND"
	CodeACLEdited           = "ACL_EDITED" // acl.json has a hand edit not loaded yet
	CodeInvalidRef          = "INVALID_REF"
	CodeInternalError       = "INTERNAL_ERROR"
	CodeGrantExpired        = "GRANT_EXPIRED"
	CodeGrantRevoked        = "GRANT_REVOKED"
	CodeSSHGrantRequired    = "SSH_GRANT_REQUIRED"
	// CodeRequestOnly: a policy rule makes the secret request-only, so the
	// caller's standing permission does not read it; an approved request does.
	CodeRequestOnly = "REQUEST_ONLY"
	// CodeUseOrAsk: agents use secrets without seeing them here (look.go).
	CodeUseOrAsk = "USE_OR_ASK"
)

// Codes for machine keys and enrolment (machine_gate.go, machine_admin.go).
// The rest are internal/machine's.
const (
	CodeMachineTLSRequired    = "MACHINE_TLS_REQUIRED"
	CodeLocalServiceOff       = "LOCAL_SERVICE_OFF"
	CodeSessionsOff           = "SESSIONS_OFF"
	CodeCallerFactsInvalid    = "CALLER_FACTS_INVALID"
	CodeMachineUnknown        = "MACHINE_UNKNOWN"
	CodeMachineNotConfirmed   = "MACHINE_NOT_CONFIRMED"
	CodeMachineAddress        = "MACHINE_ADDRESS"
	CodeNotRecognized         = "NOT_RECOGNIZED"
	CodeCallerUnclear         = "CALLER_UNCLEAR"
	CodeAgentInAgent          = "AGENT_IN_AGENT"
	CodeIdentityChanged       = "IDENTITY_CHANGED"
	CodeOperationNotAvailable = "OPERATION_NOT_AVAILABLE"
	CodeMachineRateLimited    = "MACHINE_RATE_LIMITED"
	CodeIdentityNotFound      = "IDENTITY_NOT_FOUND"
)

// reasonIdentityChanged is baseAccessReason's answer when a machine caller's
// identity was removed or replaced since the gate let the request in.
const reasonIdentityChanged = "identity_changed"

// Codes for the request-use API (access.go). Store errors use the
// grant.Code strings, which are listed here too so every code the server
// can emit has a documented next step.
const (
	CodeNotRequestable       = "NOT_REQUESTABLE"
	CodeAddressNotAllowed    = "ADDRESS_NOT_ALLOWED"
	CodeSessionCannotRequest = "SESSION_CANNOT_REQUEST"
	CodeRequestsDisabled     = "REQUESTS_DISABLED"
	CodeRequestsDegraded     = "REQUESTS_DEGRADED"
	CodeAlreadyAllowed       = "ALREADY_ALLOWED"
	CodeSealKeyNotRegistered = "SEAL_KEY_NOT_REGISTERED"
	CodeApproverRequired     = "APPROVER_REQUIRED"
	CodeInvalidRequest       = "INVALID_REQUEST"
	CodeActionNotGrantable   = "ACTION_NOT_GRANTABLE"
	CodeSelfApproval         = "SELF_APPROVAL"
	CodeWideningNotAllowed   = "WIDENING_NOT_ALLOWED"
	CodeEmptyGrant           = "EMPTY_GRANT"
	CodeNotPending           = "NOT_PENDING"
	CodeGrantLimit           = "GRANT_LIMIT"
	CodeTooManyPending       = "TOO_MANY_PENDING"
	CodeRateLimited          = "RATE_LIMITED"
	CodeRequestCooldown      = "REQUEST_COOLDOWN"
	CodeUnknownAgent         = "UNKNOWN_AGENT"
	CodeAuditWriteFailed     = "AUDIT_WRITE_FAILED"
	CodeStoreWriteFailed     = "STORE_WRITE_FAILED"
	CodeRevokeNotDurable     = "REVOKE_NOT_DURABLE"
	CodeAgentDeleteACLFailed = "AGENT_DELETE_ACL_FAILED"
	CodeCredentialChanged    = "CREDENTIAL_CHANGED"
	CodeAlwaysNotAllowed     = "ALWAYS_NOT_ALLOWED"
	CodeACLWriteFailed       = "ACL_WRITE_FAILED"
	CodeSealKeyExists        = "SEAL_KEY_EXISTS"
	CodeSealKeyConflict      = "SEAL_KEY_CONFLICT"
	CodeSealKeyNotShown      = "SEAL_KEY_NOT_SHOWN"
)

// denialNextStep maps every code the server emits to its next step.
// Codes missing from this map fall back to NextAskUser.
var denialNextStep = map[string]string{
	CodeACLDenied:           NextAskUser,
	CodeAttestationRequired: NextAskUser,
	CodeSealedRequired:      NextUseExec,
	CodeScopeExceeded:       NextRemintSession,
	CodeActionDenied:        NextRemintSession,
	CodeNotFound:            NextNone,
	CodeInvalidRef:          NextNone,
	CodeInternalError:       NextAskUser,
	// GRANT_EXPIRED and SESSION_CANNOT_REQUEST are upgraded to request_use
	// by denialNextStep / sessionRequestStep when the path is requestable.
	// request_use is never static: it depends on the current settings.
	CodeGrantExpired: NextAskUser,
	CodeGrantRevoked: NextAskUser,
	// The sign endpoint upgrades this to request_use itself: see denySSHSign.
	CodeSSHGrantRequired: NextAskUser,
	// Upgraded to request_use by denialNextStep when the path is requestable.
	CodeRequestOnly: NextAskUser,
	CodeUseOrAsk:    NextUseExec,

	// Request-use API codes.
	CodeNotRequestable:       NextAskUser,
	CodeAddressNotAllowed:    NextAskUser,
	CodeSessionCannotRequest: NextAskUser,
	CodeRequestsDisabled:     NextAskUser,
	CodeRequestsDegraded:     NextAskUser,
	CodeAlreadyAllowed:       NextNone,
	CodeSealKeyNotRegistered: NextAskUser,
	CodeApproverRequired:     NextAskUser,
	CodeInvalidRequest:       NextNone,
	CodeActionNotGrantable:   NextAskUser,
	CodeSelfApproval:         NextAskUser,
	CodeWideningNotAllowed:   NextNone,
	CodeEmptyGrant:           NextNone,
	CodeNotPending:           NextNone,
	CodeGrantLimit:           NextAskUser,
	CodeTooManyPending:       NextWait,
	CodeRateLimited:          NextAskUser,
	CodeRequestCooldown:      NextAskUser,
	CodeUnknownAgent:         NextAskUser,
	CodeAuditWriteFailed:     NextAskUser,
	CodeStoreWriteFailed:     NextAskUser,
	CodeRevokeNotDurable:     NextAskUser,
	CodeAgentDeleteACLFailed: NextAskUser,
	CodeCredentialChanged:    NextAskUser,
	CodeAlwaysNotAllowed:     NextNone,
	CodeACLWriteFailed:       NextAskUser,
	CodeSealKeyExists:        NextAskUser,
	CodeSealKeyConflict:      NextAskUser,
	CodeSealKeyNotShown:      NextNone,

	// Machine codes: only a human can fix any of them.
	CodeMachineTLSRequired:          NextAskUser,
	CodeLocalServiceOff:             NextAskUser,
	CodeSessionsOff:                 NextAskUser,
	CodeCallerFactsInvalid:          NextAskUser,
	CodeMachineUnknown:              NextAskUser,
	CodeMachineNotConfirmed:         NextAskUser,
	CodeMachineAddress:              NextAskUser,
	CodeNotRecognized:               NextAskUser,
	CodeCallerUnclear:               NextAskUser,
	CodeAgentInAgent:                NextAskUser,
	CodeIdentityChanged:             NextAskUser,
	CodeOperationNotAvailable:       NextAskUser,
	CodeMachineRateLimited:          NextAskUser,
	CodeIdentityNotFound:            NextAskUser,
	machine.CodeInvalid:             NextAskUser,
	machine.CodeEnrolInvalid:        NextAskUser,
	machine.CodeEnrolUsed:           NextAskUser,
	machine.CodeFingerprintMismatch: NextAskUser,
	machine.CodeEnrolNotPending:     NextAskUser,
	machine.CodeEnrolAddressNew:     NextAskUser,
	machine.CodeMachineExists:       NextAskUser,
	machine.CodeMachineIDMismatch:   NextAskUser,
	machine.CodeMachineNotFound:     NextAskUser,
	machine.CodeSaveFailed:          NextAskUser,

	// Session codes.
	"SESSION_EXPIRED":     NextRemintSession,
	"SESSION_INVALID":     NextRemintSession,
	"SESSION_REVOKED":     NextAskUser,
	"SESSION_REQUIRED":    NextNone,
	"SEAL_KEY_MISMATCH":   NextRemintSession,
	"SEAL_KEY_REQUIRED":   NextAskUser,
	"ROLE_NOT_FOUND":      NextAskUser,
	"BOOTSTRAP_FAILED":    NextAskUser,
	"ADMIN_AUTH_REQUIRED": NextAskUser,
}

// nextStepFor returns the next step for a denial code.
func nextStepFor(code string) string {
	if step, ok := denialNextStep[code]; ok {
		return step
	}
	return NextAskUser
}

// refDenial is one entry in /v1/resolve's error_codes map: the per-ref
// counterpart of a jsonDenied body. A policy denial adds its ruleDetail.
type refDenial struct {
	Code     string `json:"code"`
	NextStep string `json:"next_step"`
	ruleDetail
	lookFields
}

func newRefDenial(code string) refDenial {
	return refDenial{Code: code, NextStep: nextStepFor(code)}
}

// denialNextStep is nextStepFor plus the request_use rule (plan section 10):
// request_use is only advertised when the feature is on, the action is
// grantable, the path is not in deny_paths and no source-address rule keeps
// it from the caller's address. ACL_DENIED, GRANT_EXPIRED and
// the session scope/action denials on a requestable path say request_use
// (the request and the use then go through the agent's own identity).
func (s *Server) denialNextStep(info *authInfo, code, path, action, ip string) string {
	switch code {
	case CodeACLDenied, CodeGrantExpired, CodeScopeExceeded, CodeActionDenied, CodeRequestOnly:
		if s.requestable(path, action, ip) {
			return NextRequestUse
		}
	}
	return nextStepFor(code)
}

// writeDataDenial audits and writes the denial for a get/set/delete whose
// dataAccess reason is non-empty. The session audit entries are exactly the
// ones the handlers wrote before grants existed.
func (s *Server) writeDataDenial(w http.ResponseWriter, r *http.Request, info *authInfo, action, path, ip, reason string) {
	switch reason {
	case "session_scope":
		s.auditLogSessionDenied(r, info.Agent, "scope_check", path, ip, "session_scope", info.SessionID)
		jsonDeniedStep(w, "access_denied", CodeScopeExceeded,
			fmt.Sprintf("path %q is outside session scope for role %q", path, info.SessionRole),
			"request a session with a role that includes this namespace",
			s.denialNextStep(info, CodeScopeExceeded, path, action, ip), http.StatusForbidden)
	case "session_action":
		s.auditLogSessionDenied(r, info.Agent, action, path, ip, "session_action", info.SessionID)
		jsonDeniedStep(w, "access_denied", CodeActionDenied,
			fmt.Sprintf("action %q is not permitted by session role %q", action, info.SessionRole),
			"request a session with a role that includes this action",
			s.denialNextStep(info, CodeActionDenied, path, action, ip), http.StatusForbidden)
	case "SESSION_INVALID", "SESSION_REVOKED", "SESSION_EXPIRED", CodeSessionsOff, CodeLocalServiceOff:
		// The session stopped being valid while this request ran.
		if reason == CodeSessionsOff || reason == CodeLocalServiceOff {
			markRefused(r)
		}
		s.auditDenied(r, info, action, path, ip, reason)
		handleAuthError(w, &sessionAuthError{code: reason, err: errors.New(endedText(reason))})
	case reasonTokenReplaced:
		// The token stopped being the agent's while this request ran.
		s.auditDenied(r, info, action, path, ip, reason)
		handleAuthError(w, acl.ErrUnauthorized)
	case grant.ReasonGrantExpired:
		s.auditDenied(r, info, action, path, ip, reason)
		jsonDeniedStep(w, "access_denied", CodeGrantExpired,
			"your temporary grant for this path has ended",
			"request temporary use again if it is still needed",
			s.denialNextStep(info, CodeGrantExpired, path, action, ip), http.StatusForbidden)
	case grant.ReasonGrantUsedUp:
		s.auditDenied(r, info, action, path, ip, reason)
		jsonDeniedStep(w, "access_denied", CodeGrantExpired,
			"every use a human allowed for this path has been spent",
			"request it again if it is still needed",
			s.denialNextStep(info, CodeGrantExpired, path, action, ip), http.StatusForbidden)
	case reasonUseNotSaved:
		s.auditDenied(r, info, action, path, ip, reason)
		writeAccessError(w, CodeRequestsDegraded, "your approval could not be used right now; nothing was delivered", http.StatusServiceUnavailable)
	case grant.ReasonGrantRevoked:
		s.auditDenied(r, info, action, path, ip, reason)
		jsonDeniedStep(w, "access_denied", CodeGrantRevoked,
			"a human revoked your temporary grant for this path",
			"ask the user before requesting again",
			NextAskUser, http.StatusForbidden)
	case reasonRequestsOff: // as if the grant had not been there
		s.auditDenied(r, info, action, path, ip, reason)
		s.writeACLDenied(w, info, action, path, ip)
	case reasonIdentityChanged:
		s.auditDenied(r, info, action, path, ip, reason)
		writeIdentityChanged(w)
	case reasonUseOrAsk, reasonLookApproved:
		s.writeUseOrAsk(w, r, info, action, path, ip, reason)
	case reasonRequestOnly:
		s.auditDenied(r, info, action, path, ip, reason)
		step := s.denialNextStep(info, CodeRequestOnly, path, action, ip)
		jsonDeniedStep(w, "access_denied", CodeRequestOnly, requestOnlyDetail, requestOnlyRemedy(step), step, http.StatusForbidden)
	default:
		s.auditDenied(r, info, action, path, ip, "acl")
		s.writeACLDenied(w, info, action, path, ip)
	}
}

// endedText says why a login that was fine when the request came in no longer is.
func endedText(reason string) string {
	switch reason {
	case CodeSessionsOff:
		return errSessionsOff.Error()
	case CodeLocalServiceOff:
		return "the local service is switched off on this server"
	}
	return "the session is no longer valid"
}

// resolveDenial maps a dataAccess reason to the per-ref code and the legacy
// errors-map message used by /v1/resolve.
func resolveDenial(reason string) (code, msg string) {
	switch reason {
	case "session_scope":
		return CodeScopeExceeded, "path outside session scope"
	case "session_action":
		return CodeActionDenied, "action read_value not permitted by session role"
	case "SESSION_INVALID", "SESSION_REVOKED", "SESSION_EXPIRED", CodeSessionsOff, CodeLocalServiceOff:
		return reason, endedText(reason)
	case grant.ReasonGrantExpired:
		return CodeGrantExpired, "access denied: temporary grant has ended"
	case grant.ReasonGrantUsedUp:
		return CodeGrantExpired, "access denied: every allowed use has been spent"
	case reasonUseNotSaved:
		return CodeRequestsDegraded, "your approval could not be used right now; nothing was delivered"
	case grant.ReasonGrantRevoked:
		return CodeGrantRevoked, "access denied: temporary grant was revoked"
	case reasonIdentityChanged:
		return CodeIdentityChanged, "access denied: the identity was removed or replaced"
	case reasonRequestOnly:
		return CodeRequestOnly, requestOnlyDetail
	case reasonUseOrAsk, reasonLookApproved:
		return CodeUseOrAsk, useOrAskDetail(reason)
	}
	return CodeACLDenied, "access denied: read_value permission required"
}

// requestOnlyDetail is the plain reason a standing read of a request-only
// secret is refused.
const requestOnlyDetail = "this secret is request-only: no standing permission reads it, only an access request a person approves"

// requestOnlyRemedy says what to do about REQUEST_ONLY for a next step.
func requestOnlyRemedy(step string) string {
	if step == NextRequestUse {
		return "request it: phoenix request <path> --reason \"why\" (or POST /v1/access-requests); a person approves it once or for a time"
	}
	return "a person has to make it requestable from here (access requests on, the path not in deny_paths, this address allowed), or open it on the dashboard"
}

// writeIdentityChanged answers a machine caller whose identity was removed or
// replaced while its request ran.
func writeIdentityChanged(w http.ResponseWriter) {
	jsonDenied(w, "access_denied", CodeIdentityChanged,
		"the socket, its machine enrolment or its identity changed",
		machineRemedy[CodeIdentityChanged], http.StatusForbidden)
}

// writeACLDenied writes the denial for a caller whose ACL does not allow
// action on the path. It says that the secret exists only to a caller who can
// list it (seesSecret); a hidden one gets the words of a missing one. The next
// step is request_use only when the path is requestable.
func (s *Server) writeACLDenied(w http.ResponseWriter, info *authInfo, action, path, ip string) {
	step := s.denialNextStep(info, CodeACLDenied, path, action, ip)
	remediation := "ask the Phoenix operator to grant access"
	if step == NextRequestUse {
		remediation = "request temporary use: phoenix request <path> --reason \"why\", or POST /v1/access-requests (agent's own identity, not a session)"
	}
	detail := fmt.Sprintf("%s is not allowed on this path for your identity", action)
	if action == string(acl.ActionReadValue) && s.seesSecret(info, path) {
		detail += ": you can see that this secret is there, but a person has to allow you its value"
	}
	if action == string(acl.ActionWrite) {
		detail += "; phoenix whoami shows where you may write (a/* is one level, a/** every level)"
	}
	jsonDeniedStep(w, "access_denied", CodeACLDenied,
		detail,
		remediation, step, http.StatusForbidden)
}

// attestationDenialCode picks the code for an attestFull error:
// SEALED_REQUIRED when only sealed delivery was missing, else ATTESTATION_REQUIRED.
func attestationDenialCode(err error) string {
	var de *policy.DeniedError
	if errors.As(err, &de) && de.SealedRequired {
		return CodeSealedRequired
	}
	return CodeAttestationRequired
}

// ruleDetail says, in fields a client can build its own words from, which
// kind of policy rule a caller did not meet. It never lists the addresses a
// rule allows. RulePattern and RuleChange are filled only for a caller that
// may change rules itself (admin or ask on "policy") and is shown that rule
// (shownRules); RuleChange then says whether its change would apply at once
// ("at_once") or wait for a person ("ask").
type ruleDetail struct {
	Rule        string `json:"rule,omitempty"`         // policy.KindSourceAddress, policy.KindSealedOnly or "attestation"
	YourAddress string `json:"your_address,omitempty"` // the caller's own address
	RulePattern string `json:"rule_pattern,omitempty"`
	RuleChange  string `json:"rule_change,omitempty"`
}

// ruleKindAttestation names a policy denial whose kind is not known.
const ruleKindAttestation = "attestation"

// policyRuleDetail is the ruleDetail for an attestFull error seen by info
// from ip. Only an address rule offers a rule change: for sealed-only the
// fix is phoenix exec, and suggesting a rule change would only teach agents
// to weaken sealing.
func (s *Server) policyRuleDetail(info *authInfo, err error, ip string) ruleDetail {
	d := ruleDetail{Rule: ruleKindAttestation}
	var de *policy.DeniedError
	if !errors.As(err, &de) {
		return d
	}
	if de.Kind != "" {
		d.Rule = de.Kind
	}
	d.YourAddress = ip
	if d.Rule != policy.KindSourceAddress {
		return d
	}
	d.RulePattern, d.RuleChange = s.ruleChangeFor(info, de.Pattern)
	return d
}

// ruleChangeFor returns pattern and how a change by info would go ("at_once"
// or "ask"), or "", "" when info may not change rules. Sessions and machine
// sockets never may: the change routes refuse them.
func (s *Server) ruleChangeFor(info *authInfo, pattern string) (string, string) {
	if info == nil || info.UsedSession || info.UsedMachine || pattern == "" {
		return "", ""
	}
	live, _, ok := s.route(info, change.Policy, false)
	switch {
	case !ok:
		return "", ""
	case s.policy.NamesHidden(pattern) && s.authorize(info, acl.PathPolicy, acl.ActionAdmin) != nil:
		return "", "" // a rule it is not shown (shownRules)
	case live:
		return pattern, "at_once"
	}
	return pattern, "ask"
}

// addSourceIPCommand is the command that adds ip to the rule on pattern, with
// pattern quoted for a POSIX shell, or "" when the live change route would
// refuse the pattern (policy.CheckPattern: spaces, control or invisible
// characters, too long), it starts with a dash, or ip is not an address.
func addSourceIPCommand(pattern, ip string) string {
	if strings.HasPrefix(pattern, "-") || policy.CheckPattern(pattern) != nil || net.ParseIP(ip) == nil {
		return ""
	}
	return fmt.Sprintf(`phoenix policy add-source-ip %s %s --reason "why"`, shellQuote(pattern), ip)
}

// shellQuote quotes s as one POSIX shell argument, whatever it holds.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// addressRemediation is the remediation line for an address-rule denial.
func addressRemediation(d ruleDetail) string {
	if cmd := addSourceIPCommand(d.RulePattern, d.YourAddress); d.RuleChange != "" && cmd != "" {
		return "you may change rules: " + cmd
	}
	return "ask the user or Phoenix operator to change the rule"
}

// denyAttestation audits and writes the denial for a request that did not
// meet the path's attestation policy. The answer names the kind of rule and
// the caller's own address, never the addresses a rule allows; the policy
// error itself goes only to the audit log (metadata "denial.detail"). The
// audit reason stays "attestation" for existing audit filters.
func (s *Server) denyAttestation(w http.ResponseWriter, r *http.Request, info *authInfo, action, path, ip string, err error) {
	s.auditDeniedDetail(r, info, action, path, ip, "attestation", err.Error())
	d := s.policyRuleDetail(info, err, ip)
	switch {
	case attestationDenialCode(err) == CodeSealedRequired:
		jsonDeniedRule(w, CodeSealedRequired,
			"this path is only served sealed to your registered seal key",
			"use phoenix exec --redact-output, which requests and decrypts sealed values for you and hides them in the output",
			d)
	case d.Rule == policy.KindSourceAddress:
		jsonDeniedRule(w, CodeAttestationRequired, addressDeniedDetail(ip), addressRemediation(d), d)
	default:
		jsonDeniedRule(w, CodeAttestationRequired,
			"this path requires attestation that the request did not meet",
			"ask the Phoenix operator which attestation this path requires", d)
	}
}

// addressDeniedDetail is the detail of a read refused by an address rule.
func addressDeniedDetail(ip string) string {
	return fmt.Sprintf("a rule on this path lets only certain machine addresses read it, and yours (%s) is not one of them", ip)
}

// jsonDeniedRule writes a 403 policy denial with its ruleDetail fields.
func jsonDeniedRule(w http.ResponseWriter, code, detail, remediation string, d ruleDetail) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	json.NewEncoder(w).Encode(struct {
		Error       string `json:"error"`
		Code        string `json:"code"`
		Detail      string `json:"detail"`
		NextStep    string `json:"next_step"`
		Remediation string `json:"remediation"`
		ruleDetail
	}{"access_denied", code, detail, nextStepFor(code), remediation, d})
}

// auditDeniedDetail is auditDenied plus a "denial.detail" metadata entry for
// detail that must reach the audit log but not the caller.
func (s *Server) auditDeniedDetail(r *http.Request, info *authInfo, action, path, ip, reason, detail string) {
	s.auditDeniedMetadata(info, action, path, ip, reason, denialAuditMetadata(r, detail))
}

// auditDeniedMetadata writes a denied audit entry with the given metadata,
// as a session entry when the caller used a session token.
func (s *Server) auditDeniedMetadata(info *authInfo, action, path, ip, reason string, metadata map[string]string) {
	e := audit.Entry{Action: action, Path: path, Status: "denied", IP: ip, Reason: reason, Metadata: metadata}
	if info != nil {
		e.Agent, e.Caller, e.SessionID = info.Agent, info.Caller, info.SessionID
	}
	s.logAudit(s.audit.Log(e))
}

// denialAuditMetadata returns the request's caller audit metadata plus
// "denial.detail", capped by capDenialDetail.
func denialAuditMetadata(r *http.Request, detail string) map[string]string {
	metadata := callerAuditMetadata(r)
	if metadata == nil {
		metadata = make(map[string]string, 1)
	}
	metadata["denial.detail"] = capDenialDetail(detail)
	return metadata
}

// maxDenialDetailBytes caps the stored denial.detail. The detail can embed
// caller-controlled text (for example a source IP or role name), and
// /v1/resolve logs it once per ref, so it must stay small.
const maxDenialDetailBytes = 512

// denialDetailTruncated marks a denial.detail that was cut by capDenialDetail.
const denialDetailTruncated = "...(truncated)"

// capDenialDetail limits s to maxDenialDetailBytes, including the marker,
// without splitting a UTF-8 character.
func capDenialDetail(s string) string {
	if len(s) <= maxDenialDetailBytes {
		return s
	}
	cut := maxDenialDetailBytes - len(denialDetailTruncated)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + denialDetailTruncated
}

// addressNotAllowedDetail says why a request for path from ip was refused:
// the path's rule lets only certain machine addresses read it. It names the
// caller's own address, never the allowed ones.
func addressNotAllowedDetail(path, ip string) string {
	return fmt.Sprintf("your address (%s) may not read %s: a rule lets only certain machine addresses read it, and no approval can get past that, so nobody was asked. "+
		"The rule has to change instead; ask the user", ip, path)
}

// neverAskDetail says why a request for a deny_paths path was refused.
const neverAskDetail = "one or more paths are on this server's never-ask list (access_requests.deny_paths in its config file), so nobody was asked. " +
	"Only a person can change that list; ask the user"
