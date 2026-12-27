package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"unicode"

	"github.com/phoenixsec/phoenix/internal/policy"
)

// Client side of the server's denial contract (internal/api/denial.go,
// docs/denial-codes.md). The CLI, phoenix exec and the MCP server use these
// helpers to show a denial's code and a fixed, client-authored next step.

// refDenial is one entry of /v1/resolve's error_codes map.
type refDenial struct {
	Code     string `json:"code"`
	NextStep string `json:"next_step"`
	ruleInfo
	lookInfo
}

// ruleInfo is what a policy denial says about the rule that was not met
// (internal/api ruleDetail). Only its parts are read; the words shown are
// ours, built from parts that are checked first.
type ruleInfo struct {
	Rule        string `json:"rule"`
	YourAddress string `json:"your_address"`
	RulePattern string `json:"rule_pattern"`
	RuleChange  string `json:"rule_change"`
}

// ruleHint says in plain words which kind of rule refused the caller and,
// for a caller that may change rules, the command that lets its address in,
// with the MCP way on a line of its own. Each part is checked before it is
// pasted: the address must parse, and the pattern is quoted as one shell
// argument and left out when it could not be one or the live change route
// would refuse it (policy.CheckPattern). nil when the denial names no rule
// this client knows.
func ruleHint(ri ruleInfo) []string {
	addr := net.ParseIP(ri.YourAddress)
	from := ""
	if addr != nil {
		from = fmt.Sprintf(" (your address: %s)", addr)
	}
	switch ri.Rule {
	case "sealed_only":
		return []string{"rule: this path is only handed out sealed" + from}
	case "attestation":
		return []string{"rule: an attestation rule on this path was not met" + from}
	case "source_address":
	default:
		return nil
	}
	if addr == nil {
		return []string{"rule: source address (only certain machines may read this path)"}
	}
	hint := fmt.Sprintf("rule: source address; yours is %s.", addr)
	p := ri.RulePattern
	cmd := fmt.Sprintf(`phoenix policy add-source-ip %s %s --reason "why"`, shellQuote(p), addr)
	mcp := "or with MCP: phoenix_policy_rule op=add_source_ip"
	if strings.HasPrefix(p, "-") || cleanPath(p) != p || policy.CheckPattern(p) != nil {
		ri.RuleChange = ""
	}
	switch ri.RuleChange {
	case "at_once":
		return []string{hint + " You may change rules, with:", cmd, mcp}
	case "ask":
		return []string{hint + " You may ask for a rule change (a person approves it on the Requests page), with:", cmd, mcp}
	}
	return []string{hint + " The rule has to change; ask the user or Phoenix operator."}
}

// shellQuote quotes s as one POSIX shell argument, whatever it holds.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// nextStepHints holds the text shown for each next_step. The text is ours,
// not the server's, so a hostile or buggy server cannot inject instructions.
var nextStepHints = map[string]string{
	"request_use":    `request temporary use from a human: phoenix request <path> --reason "why you need it"`,
	"wait":           "a human decision is pending; tell the user what you asked for, then check again when they say they answered, or in a few minutes",
	"use_exec":       "use phoenix exec --redact-output --env NAME=phoenix://<path> -- <command>; it requests and decrypts sealed values for you and hides them in the output",
	"remint_session": "this session has ended or its role does not cover this; run the command once more, and if it says the same, ask the user or Phoenix operator",
	"ask_user":       "ask the user or Phoenix operator; this cannot be fixed by retrying",
	"none":           "fix what it names; trying the same again will not help",
}

// What to say where the next_step says too little, or none came back.
const (
	alreadyAllowedHint = "no request is needed: use it with phoenix exec --redact-output --env NAME=phoenix://<path> -- <command>. If phoenix exec was refused too, ask the user or Phoenix operator to check the role this agent runs with"
	wrongPathHint      = "check the path (phoenix list shows the ones you can see); trying the same again will not help"
	unknownLoginHint   = "Phoenix does not accept this login. Ask the user or Phoenix operator to check the PHOENIX_TOKEN this agent runs with; no token belongs in chat, and never use another identity's"
	noLoginHint        = "ask the user or Phoenix operator to set this agent's own PHOENIX_TOKEN where it runs; no token belongs in chat, and never use another identity's"
	unreachableHint    = "Phoenix can't be reached from here. Tell the user; retrying at once will not help"
	sandboxHint        = "tell the user, who decides; don't look for a way around the sandbox. The choices, and what each one opens: docs/local-service.md, \"Inside a coding agent's sandbox\""
)

// statusHint is the hint for a refusal without a denial code, "" when there is
// none to give.
func statusHint(status int) string {
	switch status {
	case http.StatusUnauthorized:
		return unknownLoginHint
	case http.StatusForbidden:
		return nextStepHints["ask_user"]
	}
	return ""
}

// withHint adds a "next:" line prefixed by indent to msg, if there is a hint.
func withHint(msg, indent, hint string) string {
	if hint == "" {
		return msg
	}
	return msg + "\n" + indent + "next: " + hint
}

// errorText is err in words, with what to do when the server did not answer.
func errorText(err error, indent string) string {
	hint := ""
	if errors.As(err, new(*url.Error)) {
		hint = unreachableHint
	}
	return withHint(err.Error(), indent, hint)
}

// nextStepHint returns the hint for a next_step. Unknown or missing values
// are treated as ask_user.
func nextStepHint(step string) string {
	if hint, ok := nextStepHints[step]; ok {
		return hint
	}
	return nextStepHints["ask_user"]
}

// hintPathPattern is what a path must look like to be pasted into a
// suggested command: plain path characters only, so the hint can never
// carry shell metacharacters, spaces or control characters.
var hintPathPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,255}$`)

// hintPath returns p (without a phoenix:// prefix) when it is safe to show
// inside a suggested command, or "".
func hintPath(p string) string {
	p = strings.TrimPrefix(p, "phoenix://")
	if !hintPathPattern.MatchString(p) {
		return ""
	}
	return p
}

// denialHintForPath is denialHint with the concrete request command for
// request_use: phoenix request infra/b2/app-key --reason "...".
func denialHintForPath(code, step, path string) string {
	hint := denialHint(code, step)
	if code == "NOT_FOUND" && step == "none" && path != "" {
		return wrongPathHint
	}
	if p := hintPath(path); p != "" && hint == nextStepHints["request_use"] {
		hint = strings.Replace(hint, "<path>", p, 1)
	}
	return hint
}

// knownDenialCodes is every code in docs/denial-codes.md. A code outside this
// set gets the ask_user hint whatever next_step the server sent.
var knownDenialCodes = map[string]bool{
	"ACL_DENIED": true, "ATTESTATION_REQUIRED": true, "SEALED_REQUIRED": true,
	"SCOPE_EXCEEDED": true, "ACTION_DENIED": true, "NOT_FOUND": true,
	"INVALID_REF": true, "INTERNAL_ERROR": true,
	"SESSION_EXPIRED": true, "SESSION_INVALID": true, "SESSION_REVOKED": true,
	"SESSION_REQUIRED": true, "SEAL_KEY_MISMATCH": true, "SEAL_KEY_REQUIRED": true,
	"ROLE_NOT_FOUND": true, "BOOTSTRAP_FAILED": true,
	"ATTESTATION_FAILED": true, "ADMIN_AUTH_REQUIRED": true,
	// Request-use grants.
	"GRANT_EXPIRED": true, "GRANT_REVOKED": true, "NOT_REQUESTABLE": true, "ADDRESS_NOT_ALLOWED": true, "SSH_GRANT_REQUIRED": true,
	"REQUEST_ONLY":           true,
	"USE_OR_ASK":             true,
	"SESSION_CANNOT_REQUEST": true, "REQUESTS_DISABLED": true, "REQUESTS_DEGRADED": true,
	"ALREADY_ALLOWED": true, "SEAL_KEY_NOT_REGISTERED": true, "APPROVER_REQUIRED": true,
	"INVALID_REQUEST": true, "ACTION_NOT_GRANTABLE": true, "SELF_APPROVAL": true,
	"WIDENING_NOT_ALLOWED": true, "EMPTY_GRANT": true, "NOT_PENDING": true,
	"GRANT_LIMIT": true, "TOO_MANY_PENDING": true, "RATE_LIMITED": true,
	"REQUEST_COOLDOWN": true, "UNKNOWN_AGENT": true, "AUDIT_WRITE_FAILED": true,
	"STORE_WRITE_FAILED": true, "REVOKE_NOT_DURABLE": true, "AGENT_DELETE_ACL_FAILED": true,
	"CREDENTIAL_CHANGED": true, "ALWAYS_NOT_ALLOWED": true, "ACL_WRITE_FAILED": true,
	"SEAL_KEY_EXISTS": true, "SEAL_KEY_CONFLICT": true, "SEAL_KEY_NOT_SHOWN": true,
	// Machines.
	"MACHINE_TLS_REQUIRED": true, "MACHINE_REQUEST_INVALID": true, "CALLER_FACTS_INVALID": true, "MACHINE_UNKNOWN": true,
	"MACHINE_NOT_CONFIRMED": true, "MACHINE_ADDRESS": true, "NOT_RECOGNIZED": true, "IDENTITY_CHANGED": true,
	"CALLER_UNCLEAR": true, "AGENT_IN_AGENT": true, "RULE_INVALID": true, "RULE_EXISTS": true, "RULE_NOT_FOUND": true,
	"OPERATION_NOT_AVAILABLE": true, "MACHINE_RATE_LIMITED": true, "ENROL_CODE_INVALID": true, "ENROL_CODE_USED": true,
	"ENROL_FINGERPRINT_MISMATCH": true, "ENROL_NOT_PENDING": true, "ENROL_ADDRESS_NEW": true, "MACHINE_EXISTS": true,
	"MACHINE_ID_MISMATCH": true, "MACHINE_NOT_FOUND": true, "IDENTITY_NOT_FOUND": true, "SAVE_FAILED": true,
}

// denialHint returns the hint for a denial. The server's next_step is used
// only when both the code and the step are known; anything else (unknown,
// malformed or missing) gets the ask_user hint.
func denialHint(code, step string) string {
	if !knownDenialCodes[code] {
		return nextStepHints["ask_user"]
	}
	if code == "ALREADY_ALLOWED" && step == "none" {
		return alreadyAllowedHint
	}
	return nextStepHint(step)
}

// serverDenial is a structured denial body. Other fields the server sends
// (remediation, approve_command, ...) are deliberately not read: clients
// show only their own text for what to do next (ruleHint builds it from the
// rule fields).
type serverDenial struct {
	Error    string `json:"error"`
	Code     string `json:"code"`
	Detail   string `json:"detail"`
	NextStep string `json:"next_step"`
	ruleInfo
	lookInfo
}

// parseServerDenial decodes body and reports whether it is a structured
// denial (has a non-empty code). Legacy servers send no code.
func parseServerDenial(body []byte) (serverDenial, bool) {
	var d serverDenial
	if json.Unmarshal(body, &d) != nil || d.Code == "" {
		return d, false
	}
	return d, true
}

// formatDenial renders a structured denial as "[CODE] detail" plus a
// "next: <hint>" line prefixed by indent. Malformed codes are dropped and
// server text is cleaned. Used by every CLI and MCP denial formatter.
func formatDenial(d serverDenial, indent string) string {
	return formatDenialForPath(d, indent, "")
}

// formatDenialForPath is formatDenial for a known secret path, so a
// request_use hint names the exact phoenix request command.
func formatDenialForPath(d serverDenial, indent, path string) string {
	text := d.Detail
	if text == "" {
		text = d.Error
	}
	msg := cleanServerText(text)
	if code := cleanCode(d.Code); code != "" {
		msg = fmt.Sprintf("[%s] %s", code, msg)
	}
	for _, line := range ruleHint(d.ruleInfo) {
		msg += "\n" + indent + line
	}
	return fmt.Sprintf("%s\n%snext: %s", msg, indent, d.hint(d.Code, d.NextStep, path))
}

// displayRef cleans a ref taken from a server response map key before it
// is printed.
func displayRef(ref string) string {
	return cleanServerText(ref)
}

// maxServerTextRunes caps server-supplied text shown to users and agents.
const maxServerTextRunes = 300

// cleanServerText makes server-supplied text safe to print: it drops control
// characters (including terminal escape sequences), Unicode format characters
// (bidi overrides, zero-width), and caps the length.
func cleanServerText(s string) string {
	return cleanTextMax(s, maxServerTextRunes)
}

// maxPathRunes matches the grant store's longest allowed path, so a path
// is never shortened: two paths that differ only near the end must look
// different when a human approves them.
const maxPathRunes = 512

// cleanPath is cleanServerText for secret paths: same character filtering,
// but no truncation below the longest valid path.
func cleanPath(s string) string {
	return cleanTextMax(s, maxPathRunes)
}

// cleanTextMax drops control and Unicode format characters and caps the
// text at max runes, adding "..." when it cuts.
func cleanTextMax(s string, max int) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			continue
		}
		if n == max {
			b.WriteString("...")
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

// cleanCode keeps a denial code only if it looks like one (A-Z, 0-9, _).
func cleanCode(code string) string {
	if code == "" || len(code) > 64 {
		return ""
	}
	for _, r := range code {
		if !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_') {
			return ""
		}
	}
	return code
}

// formatRefError renders one failed ref from a /v1/resolve response:
// "[CODE] message (next: hint)". Servers without error_codes still get
// the legacy message.
func formatRefError(ref, msg string, codes map[string]refDenial) string {
	msg = cleanServerText(msg)
	d, ok := codes[ref]
	if !ok {
		return msg
	}
	if code := cleanCode(d.Code); code != "" {
		msg = fmt.Sprintf("[%s] %s", code, msg)
	}
	msg = fmt.Sprintf("%s (next: %s)", msg, d.hint(d.Code, d.NextStep, ref))
	// Each rule line on its own, so a command in it can be copied whole.
	for _, line := range ruleHint(d.ruleInfo) {
		msg += "\n  " + line
	}
	return msg
}
