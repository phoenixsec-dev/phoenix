// Package policy implements attestation policy evaluation for Phoenix.
//
// A policy adds checks on top of the ACL for secrets matching a path
// pattern: the caller's source IP (source_ip) and sealed delivery
// (require_sealed, allow_unseal). Everything here is something the server
// can check itself; rules that trusted what the caller said were removed
// (see removed.go).
//
// Policies are keyed by secret path patterns (using the same glob syntax
// as ACL rules) and evaluated after ACL authorization succeeds.
//
// Policy file format (JSON):
//
//	{
//	  "attestation": {
//	    "openclaw/*": {
//	      "source_ip": ["192.0.2.11", "10.0.0.0/24"],
//	      "require_sealed": true
//	    },
//	    "cloud/root-token": {
//	      "request_only": true
//	    }
//	  }
//	}
package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"sync"

	"github.com/phoenixsec/phoenix/internal/fsutil"
	"github.com/phoenixsec/phoenix/internal/removed"
)

// Rule defines attestation requirements for secrets matching a path pattern.
type Rule struct {
	AllowedIPs []string `json:"source_ip,omitempty"` // exact IPs or CIDRs

	// Sealed response requirements
	RequireSealed bool `json:"require_sealed,omitempty"` // deny if no valid seal key presented
	AllowUnseal   bool `json:"allow_unseal,omitempty"`   // gate for MCP unseal tool

	// RequestOnly makes the matching secrets readable by an agent only
	// through an approved access request (a Once or timed grant): no standing
	// permission reads them, *:admin included. Unlike the other fields it
	// holds whenever ANY rule matching the path sets it, not only the most
	// specific one, so a narrower rule can never undo it. Taking it away
	// always needs a person (api/changes.go).
	RequestOnly bool `json:"request_only,omitempty"`

	// Hidden leaves the matching secrets out of every list, search and count
	// an agent gets (hidden.go). It limits no read and no request. Like
	// RequestOnly it holds whenever ANY matching rule sets it.
	Hidden bool `json:"hidden,omitempty"`
}

// RequestContext contains attestation evidence extracted from an HTTP request.
type RequestContext struct {
	SourceIP string

	// Seal key validation (set when X-Phoenix-Seal-Key is present and validated)
	SealKeyPresented bool

	// Session identity (set when authenticated via session token)
	SessionID   string
	SessionRole string
}

// Engine loads and evaluates attestation policies. Its rules can be changed
// while the server runs (live.go); all methods are safe for concurrent use.
type Engine struct {
	mu sync.RWMutex
	// rules maps path patterns to their attestation requirements.
	rules map[string]Rule

	// The file the rules came from, "" when there is none. diskSum is what it
	// held when Phoenix last read or wrote it, so a hand edit is noticed.
	path    string
	diskSum string
	dirty   bool // the last save failed; RetrySaves tries again
	// writeFile saves the file; tests replace it to fail.
	writeFile func(path string, data []byte, perm os.FileMode) error
}

// policyFile is the top-level JSON structure.
type policyFile struct {
	Attestation map[string]Rule `json:"attestation"`
}

// NewEngine creates a policy engine with no rules (all requests pass).
func NewEngine() *Engine {
	return &Engine{rules: make(map[string]Rule)}
}

// LoadFile loads attestation policies from a JSON file.
func LoadFile(path string) (*Engine, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading policy file: %w", err)
	}
	e, err := Load(data)
	if err != nil {
		return nil, err
	}
	// The real file, so that saving does not replace a symlink to it.
	e.path, e.diskSum = fsutil.RealPath(path), fileSum(data)
	return e, nil
}

// Load parses attestation policies from JSON bytes.
func Load(data []byte) (*Engine, error) {
	// Treat empty/whitespace-only as no rules
	if len(strings.TrimSpace(string(data))) == 0 {
		return NewEngine(), nil
	}

	if err := removed.Error("policy file", removed.Find(data, removedRuleFields)); err != nil {
		return nil, err
	}

	// Parse top-level once to tell "{}" from a file with a policy in it.
	var top map[string]json.RawMessage
	if err := strictUnmarshal(data, &top); err != nil {
		return nil, fmt.Errorf("parsing policy JSON: %w", err)
	}

	if _, ok := top["attestation"]; ok {
		var pf policyFile
		if err := strictUnmarshal(data, &pf); err != nil {
			return nil, fmt.Errorf("parsing policy JSON: %w", err)
		}
		if pf.Attestation == nil {
			pf.Attestation = make(map[string]Rule)
		}
		// A request_only or hidden rule on a pattern the matcher reads
		// literally (cloud/*/token) would do nothing: refuse it. Older rules
		// keep loading as they always did.
		for pattern, r := range pf.Attestation {
			if !r.RequestOnly && !r.Hidden {
				continue
			}
			if err := checkPattern(pattern); err != nil {
				name := "request_only"
				if !r.RequestOnly {
					name = "hidden"
				}
				return nil, fmt.Errorf("%s rule %q: %w", name, pattern, err)
			}
		}
		return &Engine{rules: pf.Attestation}, nil
	}

	// "{}" is valid and means no rules.
	if len(top) == 0 {
		return NewEngine(), nil
	}

	return nil, fmt.Errorf(`parsing policy JSON: expected top-level "attestation" object`)
}

func strictUnmarshal(data []byte, v interface{}) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return fmt.Errorf("unexpected trailing JSON content")
	}
	return nil
}

// Evaluate checks whether the request context satisfies attestation
// requirements for the given secret path. Returns nil if allowed.
func (e *Engine) Evaluate(secretPath string, ctx *RequestContext) error {
	rule, pattern := e.RuleFor(secretPath)
	if rule == nil {
		return nil // no policy = allow
	}

	// Check source_ip
	if len(rule.AllowedIPs) > 0 {
		if !matchIP(ctx.SourceIP, rule.AllowedIPs) {
			return &DeniedError{
				Pattern: pattern,
				Reason:  fmt.Sprintf("source IP %s not in allowed list", ctx.SourceIP),
				Kind:    KindSourceAddress,
			}
		}
	}

	// Check sealed response requirement
	if rule.RequireSealed && !ctx.SealKeyPresented {
		return &DeniedError{
			Pattern:        pattern,
			Reason:         "sealed response required but no valid seal key presented",
			SealedRequired: true,
			Kind:           KindSealedOnly,
		}
	}

	return nil
}

// RequestOnly reports whether any rule matching secretPath makes it
// request-only, and the most specific such pattern. Every matching rule
// counts, not only the one RuleFor picks, so a narrower rule without the flag
// can't open a request-only secret again.
func (e *Engine) RequestOnly(secretPath string) (pattern string, ok bool) {
	if e == nil {
		return "", false
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return overlayIn(e.rules, secretPath, func(r Rule) bool { return r.RequestOnly })
}

// overlayIn reports whether any rule matching secretPath has a flag that
// every matching rule can set (request_only, hidden), and the most specific
// such pattern.
func overlayIn(rules map[string]Rule, secretPath string, set func(Rule) bool) (string, bool) {
	best, bestSpec := "", -1
	for pattern, rule := range rules {
		if !set(rule) || !matchPath(pattern, secretPath) {
			continue
		}
		if spec := specificity(pattern); spec > bestSpec || (spec == bestSpec && pattern < best) {
			best, bestSpec = pattern, spec
		}
	}
	return best, bestSpec >= 0
}

// DropsRequestOnly lists the patterns that are request-only in before and
// not in after: the change would let standing permissions read them again.
func DropsRequestOnly(before, after map[string]Rule) []string {
	var out []string
	for pattern, r := range before {
		if r.RequestOnly && !after[pattern].RequestOnly {
			out = append(out, pattern)
		}
	}
	slices.Sort(out)
	return out
}

// DeadEnds refuses rules that make a path request-only where
// access_requests.deny_paths says it may never be requested: nobody but a
// person on the dashboard could ever read such a secret, which is never what
// was meant. The error names both patterns and what to change.
func DeadEnds(rules map[string]Rule, denyPaths []string) error {
	var patterns []string
	for pattern, r := range rules {
		if r.RequestOnly {
			patterns = append(patterns, pattern)
		}
	}
	slices.Sort(patterns)
	for _, p := range patterns {
		for _, d := range denyPaths {
			if globsOverlap(p, d) {
				return fmt.Errorf("the rule on %q is request_only, but access_requests.deny_paths has %q, so no agent could ever ask for those secrets and nobody could read them: "+
					"take %q out of deny_paths in the config file (restart after), or take request_only off the rule", p, d, d)
			}
		}
	}
	return nil
}

// DeadEnds is the package DeadEnds over the rules in force.
func (e *Engine) DeadEnds(denyPaths []string) error {
	return DeadEnds(e.Rules(), denyPaths)
}

// globsOverlap reports whether some secret path matches both patterns (the
// glob forms ValidatePathGlob allows: exact, prefix/*, prefix/**, *).
func globsOverlap(a, b string) bool {
	if a == "*" || a == "**" || b == "*" || b == "**" {
		return true
	}
	ab, ak := globForm(a)
	bb, bk := globForm(b)
	if ak > bk { // order so ak <= bk: exact < one level < any depth
		ab, ak, b, bb, bk = bb, bk, a, ab, ak
	}
	switch {
	case ak == globExact:
		return matchPath(b, ab)
	case ak == globOne && bk == globOne:
		return ab == bb
	case ak == globOne: // a = ab/*, b = bb/**: bb itself, or anything under it
		return isUnder(ab, bb) || isChild(bb, ab)
	}
	// both any depth: one contains the other
	return isUnder(ab, bb) || isUnder(bb, ab)
}

const (
	globExact = iota
	globOne
	globDeep
)

// globForm splits a pattern into its literal base and kind.
func globForm(p string) (string, int) {
	if b, ok := strings.CutSuffix(p, "/**"); ok {
		return b, globDeep
	}
	if b, ok := strings.CutSuffix(p, "/*"); ok {
		return b, globOne
	}
	return p, globExact
}

// isUnder reports whether path is base or below it.
func isUnder(path, base string) bool { return path == base || strings.HasPrefix(path, base+"/") }

// isChild reports whether path is a direct child of base.
func isChild(path, base string) bool {
	rest, ok := strings.CutPrefix(path, base+"/")
	return ok && rest != "" && !strings.Contains(rest, "/")
}

// SourceBlocked reports whether the rule for secretPath limits it to source
// addresses that sourceIP is not one of, and that rule's pattern. It looks at
// where a read comes from only, never at how the value is delivered: access
// requests use it to refuse up front what no approval could make work.
func (e *Engine) SourceBlocked(secretPath, sourceIP string) (pattern string, blocked bool) {
	rule, pattern := e.RuleFor(secretPath)
	if rule == nil || len(rule.AllowedIPs) == 0 {
		return "", false
	}
	return pattern, !matchIP(sourceIP, rule.AllowedIPs)
}

// RuleFor returns the attestation rule and pattern matching a secret path
// (the address and sealing checks), or nil if none matches. Rules that say
// only request_only or hidden are left out: RequestOnly and Hidden report those.
func (e *Engine) RuleFor(secretPath string) (*Rule, string) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.matchRule(secretPath)
}

// Rules returns all configured rules (for display/debugging).
func (e *Engine) Rules() map[string]Rule {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return cloneRules(e.rules)
}

// cloneRules copies a rule map so nobody shares it.
func cloneRules(rules map[string]Rule) map[string]Rule {
	out := make(map[string]Rule, len(rules))
	for k, v := range rules {
		v.AllowedIPs = slices.Clone(v.AllowedIPs)
		out[k] = v
	}
	return out
}

// overlayOnly reports whether a rule says nothing but request_only or hidden.
// Such a rule is an overlay (RequestOnly and Hidden read it), never the rule
// the address and sealing checks use: picked as most specific, it would undo a
// wider rule's source_ip or require_sealed.
func (r Rule) overlayOnly() bool {
	return (r.RequestOnly || r.Hidden) && len(r.AllowedIPs) == 0 && !r.RequireSealed && !r.AllowUnseal
}

// matchRule finds the most specific rule matching the secret path, leaving
// out request_only and hidden overlays (overlayOnly). Caller holds the read lock.
// More specific = longer pattern prefix before wildcard.
// Ties are broken lexicographically by pattern to ensure deterministic
// evaluation regardless of map iteration order.
func (e *Engine) matchRule(secretPath string) (*Rule, string) {
	var bestRule *Rule
	var bestPattern string
	bestSpecificity := -1

	for pattern, rule := range e.rules {
		if !rule.overlayOnly() && matchPath(pattern, secretPath) {
			spec := specificity(pattern)
			if spec > bestSpecificity || (spec == bestSpecificity && pattern < bestPattern) {
				r := rule // copy
				bestRule = &r
				bestPattern = pattern
				bestSpecificity = spec
			}
		}
	}
	return bestRule, bestPattern
}

// DeniedError is returned when attestation policy denies a request.
type DeniedError struct {
	Pattern string
	Reason  string
	// SealedRequired is true when the only unmet requirement is require_sealed,
	// so the API can tell the caller to use sealed delivery (phoenix exec).
	SealedRequired bool
	// Kind names the kind of rule that was not met (KindSourceAddress,
	// KindSealedOnly), so a denial can say it in plain words.
	Kind string
}

// Kinds of rule a DeniedError can name.
const (
	KindSourceAddress = "source_address" // source_ip: only certain machine addresses
	KindSealedOnly    = "sealed_only"    // require_sealed: only sealed delivery
)

func (e *DeniedError) Error() string {
	return fmt.Sprintf("attestation denied by policy %q: %s", e.Pattern, e.Reason)
}

// matchPath checks whether a secret path matches a glob pattern.
// Supports: "*" (match all), "ns/*" (single level), "ns/**" (recursive),
// and exact match.
func matchPath(pattern, path string) bool {
	if pattern == "*" || pattern == "**" {
		return true
	}
	if strings.HasSuffix(pattern, "/**") {
		prefix := strings.TrimSuffix(pattern, "/**")
		return strings.HasPrefix(path, prefix+"/") || path == prefix
	}
	if strings.HasSuffix(pattern, "/*") {
		prefix := strings.TrimSuffix(pattern, "/*")
		if !strings.HasPrefix(path, prefix+"/") {
			return false
		}
		rest := strings.TrimPrefix(path, prefix+"/")
		return !strings.Contains(rest, "/")
	}
	return pattern == path
}

// specificity returns a score for pattern matching priority.
// Longer literal prefixes = more specific.
func specificity(pattern string) int {
	pattern = strings.TrimSuffix(pattern, "/**")
	pattern = strings.TrimSuffix(pattern, "/*")
	pattern = strings.TrimSuffix(pattern, "*")
	return len(pattern)
}

// matchIP checks if the source IP is in the allowed list.
// Supports both individual IPs and CIDR notation.
func matchIP(sourceIP string, allowed []string) bool {
	ip := net.ParseIP(sourceIP)
	if ip == nil {
		return false
	}
	for _, entry := range allowed {
		if strings.Contains(entry, "/") {
			_, cidr, err := net.ParseCIDR(entry)
			if err == nil && cidr.Contains(ip) {
				return true
			}
		} else {
			if net.ParseIP(entry) != nil && entry == sourceIP {
				return true
			}
		}
	}
	return false
}
