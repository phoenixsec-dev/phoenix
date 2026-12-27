package policy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/phoenixsec/phoenix/internal/config"
	"github.com/phoenixsec/phoenix/internal/fsutil"
)

// Live changes to the rules for secrets: one path's rule is set or removed
// while the server runs, and saved to the file the server loaded. Each change
// is checked as the next start would check the file (Load), and refuses to
// overwrite a hand edit Phoenix has not loaded yet.

var (
	// ErrNoFile means the server loaded no policy file, so there is nowhere to
	// save a rule.
	ErrNoFile = errors.New(`this server has no policy file, so rules can't be saved: set "path" inside "policy" in the config file (an empty file with {"attestation": {}} will do) and restart once; after that rules change live`)
	// ErrEditedOnDisk means the policy file was changed on disk since Phoenix
	// read or wrote it.
	ErrEditedOnDisk = errors.New("the policy file was changed on disk since Phoenix read it (a hand edit?), so Phoenix did not overwrite it. Load it with: phoenix reload policy (it is checked first), or undo the edit, then try again")
	// ErrChangedSince means the rule is no longer what the change was made
	// against.
	ErrChangedSince = errors.New("the rule changed since this change was worked out")
	// ErrNotSavedYet means an earlier change is still waiting to be saved.
	ErrNotSavedYet = errors.New("there are rule changes Phoenix could not save yet (a full disk?); free the disk and try again in a minute")
	// ErrNothingToLoad means the file holds what is in force already.
	ErrNothingToLoad = errors.New("the policy file has not changed since Phoenix read it: nothing to load")
	// ErrFileMoved means the file changed again between check and load.
	ErrFileMoved = errors.New("the policy file changed again since it was checked; check it again")
)

// fileSum identifies a file's content.
func fileSum(data []byte) string {
	s := sha256.Sum256(data)
	return hex.EncodeToString(s[:])
}

// Path is the file the rules are saved to, "" when there is none.
func (e *Engine) Path() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.path
}

// Rule returns the rule set on exactly pattern, or nil.
func (e *Engine) Rule(pattern string) *Rule {
	e.mu.RLock()
	defer e.mu.RUnlock()
	r, ok := e.rules[pattern]
	if !ok {
		return nil
	}
	r.AllowedIPs = slices.Clone(r.AllowedIPs)
	return &r
}

// SameRule reports whether two rules (nil = none) say the same thing.
func SameRule(x, y *Rule) bool {
	if x == nil || y == nil {
		return x == nil && y == nil
	}
	a, b := slices.Clone(x.AllowedIPs), slices.Clone(y.AllowedIPs)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(slices.Compact(a), slices.Compact(b)) && x.RequireSealed == y.RequireSealed && x.AllowUnseal == y.AllowUnseal && x.RequestOnly == y.RequestOnly && x.Hidden == y.Hidden
}

// CheckChange checks a rule someone wants to set on pattern. nil (remove) is
// always fine. It is stricter than Load: a source address that is neither an
// IP nor a CIDR is refused rather than quietly matching nothing.
func CheckChange(pattern string, r *Rule) error {
	if r == nil {
		// Removing: any rule the file holds can go, also one written before
		// these checks.
		if pattern == "" {
			return errors.New("a rule needs a path pattern")
		}
		return nil
	}
	if err := checkPattern(pattern); err != nil {
		return err
	}
	if len(r.AllowedIPs) == 0 && !r.RequireSealed && !r.AllowUnseal && !r.RequestOnly && !r.Hidden {
		return errors.New("this rule limits nothing: give source_ip, require_sealed, request_only, hidden or allow_unseal, or remove the rule instead")
	}
	for _, ip := range r.AllowedIPs {
		if strings.Contains(ip, "/") {
			if _, _, err := net.ParseCIDR(ip); err != nil {
				return fmt.Errorf("source_ip %q is not a CIDR range such as 192.0.2.0/24", ip)
			}
		} else if net.ParseIP(ip) == nil {
			return fmt.Errorf("source_ip %q is not an IP address", ip)
		}
	}
	return nil
}

// WithSourceIPs is before with ips added to its allowed source addresses
// (each once). It refuses a rule that has no address limit: adding one there
// would shut every other machine out, which is a set, not an add.
func WithSourceIPs(pattern string, before *Rule, ips []string) (*Rule, error) {
	if before == nil || len(before.AllowedIPs) == 0 {
		return nil, fmt.Errorf("the rule on exactly %q does not limit source addresses, so there is nothing to add to; use set to make one", pattern)
	}
	after := *before
	after.AllowedIPs = slices.Clone(before.AllowedIPs)
	for _, ip := range ips {
		if !slices.Contains(after.AllowedIPs, ip) {
			after.AllowedIPs = append(after.AllowedIPs, ip)
		}
	}
	return &after, nil
}

// CheckPattern reports whether a live change would accept p as a rule's
// pattern. A denial offers its fix command only for such a pattern: a rule
// loaded from a hand-written file may hold one the live route refuses.
func CheckPattern(p string) error { return checkPattern(p) }

// checkPattern refuses a path pattern the rules can't match the way they look,
// with the check access request patterns use (one wildcard, at the end).
func checkPattern(p string) error {
	if len(p) > 512 {
		return errors.New("path pattern is too long")
	}
	// A pattern must read as what it matches: no spaces, no control or
	// invisible characters (Unicode ones included).
	for _, r := range p {
		if unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return fmt.Errorf("path pattern %q has a space or an invisible character", p)
		}
	}
	return config.ValidatePathGlob(p)
}

// Describe says in words what changes on pattern, such as
// "rule app/*: source_ip none -> 192.0.2.1; require_sealed off -> on".
func Describe(pattern string, before, after *Rule) string {
	switch {
	case before == nil && after == nil:
		return "rule " + pattern + ": nothing changes"
	case before == nil:
		return "rule " + pattern + " added: " + ruleText(after)
	case after == nil:
		return "rule " + pattern + " removed (was " + ruleText(before) + ")"
	}
	var parts []string
	if !slices.Equal(before.AllowedIPs, after.AllowedIPs) {
		parts = append(parts, "source_ip "+ips(before.AllowedIPs)+" -> "+ips(after.AllowedIPs))
	}
	if before.RequireSealed != after.RequireSealed {
		parts = append(parts, "require_sealed "+onOff(before.RequireSealed)+" -> "+onOff(after.RequireSealed))
	}
	if before.AllowUnseal != after.AllowUnseal {
		parts = append(parts, "allow_unseal "+onOff(before.AllowUnseal)+" -> "+onOff(after.AllowUnseal))
	}
	if before.RequestOnly != after.RequestOnly {
		parts = append(parts, "request_only "+onOff(before.RequestOnly)+" -> "+onOff(after.RequestOnly))
	}
	if before.Hidden != after.Hidden {
		parts = append(parts, "hidden "+onOff(before.Hidden)+" -> "+onOff(after.Hidden))
	}
	if len(parts) == 0 {
		return "rule " + pattern + ": nothing changes"
	}
	return "rule " + pattern + ": " + strings.Join(parts, "; ")
}

func ruleText(r *Rule) string {
	parts := []string{"source_ip " + ips(r.AllowedIPs)}
	if r.RequireSealed {
		parts = append(parts, "require_sealed")
	}
	if r.AllowUnseal {
		parts = append(parts, "allow_unseal")
	}
	if r.RequestOnly {
		parts = append(parts, "request_only")
	}
	if r.Hidden {
		parts = append(parts, "hidden")
	}
	return strings.Join(parts, ", ")
}

func ips(list []string) string {
	if len(list) == 0 {
		return "any"
	}
	return strings.Join(list, ",")
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

// encode writes the rules the way they are saved.
func encode(rules map[string]Rule) ([]byte, error) {
	data, err := json.MarshalIndent(policyFile{Attestation: rules}, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// editedLocked reports ErrEditedOnDisk when the file is not what Phoenix last
// read or wrote. Caller holds the lock.
func (e *Engine) editedLocked() error {
	data, err := os.ReadFile(e.path)
	if err != nil {
		return fmt.Errorf("reading policy file: %w", err)
	}
	if fileSum(data) != e.diskSum {
		return ErrEditedOnDisk
	}
	return nil
}

// EditedOnDisk reports ErrEditedOnDisk when the policy file was changed since
// Phoenix read or wrote it, ErrNoFile when there is none, else nil.
func (e *Engine) EditedOnDisk() error {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.path == "" {
		return ErrNoFile
	}
	return e.editedLocked()
}

// saveLocked writes the rules in force. Caller holds the lock.
func (e *Engine) saveLocked() error {
	data, err := encode(e.rules)
	if err != nil {
		return err
	}
	write := e.writeFile
	if write == nil {
		write = fsutil.WriteFileAtomicStrict
	}
	e.dirty = true
	if err := write(e.path, data, 0600); err != nil {
		if errors.Is(err, fsutil.ErrDirSyncFailed) {
			e.diskSum = fileSum(data)
		}
		return fmt.Errorf("writing policy file: %w", err)
	}
	e.diskSum, e.dirty = fileSum(data), false
	return nil
}

// ErrNotSaved wraps a save that failed after a rule change. InForce says
// whether the change still applies (only a change that only tightens) or was
// taken back.
type ErrNotSaved struct {
	InForce bool
	Err     error
}

func (e *ErrNotSaved) Error() string {
	if e.InForce {
		return "the rule is in force, but saving it is not confirmed yet; Phoenix keeps trying: " + e.Err.Error()
	}
	return "the rule could not be saved, so it was taken back and nothing changed: " + e.Err.Error()
}

func (e *ErrNotSaved) Unwrap() error { return e.Err }

// SetRule sets the rule on exactly pattern to after (nil removes it), if it is
// still before. A change answered with an error may take access away, never
// give it: when the save fails, a change that only tightens stays in force and
// is saved later (RetrySaves); anything else is taken back.
//
// Only the start-up check applies here, so an undo can restore any rule the
// file could hold; new rules get the stricter CheckChange first (the API).
func (e *Engine) SetRule(pattern string, before, after *Rule) error {
	if pattern == "" {
		return errors.New("a rule needs a path pattern")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.path == "" {
		return ErrNoFile
	}
	cur, had := e.rules[pattern]
	var curp *Rule
	if had {
		curp = &cur
	}
	if !SameRule(curp, before) {
		return ErrChangedSince
	}
	if err := e.editedLocked(); err != nil {
		return err
	}
	next := cloneRules(e.rules)
	if after == nil {
		delete(next, pattern)
	} else {
		r := *after
		r.AllowedIPs = slices.Clone(r.AllowedIPs)
		next[pattern] = r
	}
	data, err := encode(next)
	if err != nil {
		return err
	}
	if _, err := Load(data); err != nil {
		return fmt.Errorf("the server would refuse this policy file at its next start: %w", err)
	}
	old, wasDirty := e.rules, e.dirty
	e.rules = next
	err = e.saveLocked()
	switch {
	case err == nil:
		return nil
	case errors.Is(err, fsutil.ErrDirSyncFailed):
		// The new file is in place; only the disk's confirmation is missing.
		log.Printf("WARNING: rule %q changed, but the disk did not confirm the save: %v", pattern, err)
		return &ErrNotSaved{InForce: true, Err: err}
	}
	// The old file is intact. Always back to it: a new rule can replace a
	// stricter one on a wider pattern (the most specific rule wins), so no
	// kind of rule change is safe to keep unsaved.
	// An earlier change the disk did not confirm still needs its retry.
	e.rules, e.dirty = old, wasDirty
	return &ErrNotSaved{Err: err}
}

// ReadFileForReload reads the policy file and checks it as a start would. It
// returns the rules and the file's sum, for Reload.
func (e *Engine) ReadFileForReload() (rules map[string]Rule, sum string, err error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.readForReloadLocked()
}

func (e *Engine) readForReloadLocked() (map[string]Rule, string, error) {
	if e.path == "" {
		return nil, "", ErrNoFile
	}
	if e.dirty {
		return nil, "", ErrNotSavedYet
	}
	data, err := os.ReadFile(e.path)
	if err != nil {
		return nil, "", fmt.Errorf("reading policy file: %w", err)
	}
	sum := fileSum(data)
	if sum == e.diskSum {
		return nil, "", ErrNothingToLoad
	}
	loaded, err := Load(data)
	if err != nil {
		return nil, "", fmt.Errorf("the file would not load at a start either, so it was not loaded: %w", err)
	}
	return loaded.rules, sum, nil
}

// Reload puts the file on disk in force, if it is still the one with sum, and
// returns the rules before and after. check, when not nil, sees the rules
// before and after first, under the lock, and an error from it loads nothing.
func (e *Engine) Reload(sum string, check func(old, loaded map[string]Rule) error) (old, loaded map[string]Rule, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	rules, got, err := e.readForReloadLocked()
	if err != nil {
		return nil, nil, err
	}
	if got != sum {
		return nil, nil, ErrFileMoved
	}
	old = cloneRules(e.rules)
	if check != nil {
		if err := check(old, cloneRules(rules)); err != nil {
			return nil, nil, err
		}
	}
	e.rules, e.diskSum = rules, got
	return old, cloneRules(rules), nil
}

// DescribeReload says in words what a reload changes.
func DescribeReload(old, loaded map[string]Rule) string {
	var keys []string
	for k := range old {
		keys = append(keys, k)
	}
	for k := range loaded {
		if _, ok := old[k]; !ok {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	var parts []string
	for _, k := range keys {
		var b, a *Rule
		if r, ok := old[k]; ok {
			b = &r
		}
		if r, ok := loaded[k]; ok {
			a = &r
		}
		if !SameRule(b, a) {
			parts = append(parts, Describe(k, b, a))
		}
	}
	if len(parts) == 0 {
		return "no rule changed (only formatting)"
	}
	for i := range parts {
		parts[i] = strings.ReplaceAll(parts[i], "\n", `\n`) // one line each
	}
	return strings.Join(parts, "\n")
}

// RetrySaves saves again, every interval until ctx ends, a change that could
// not be saved: a rule tightened on a full disk must not loosen at a restart.
func (e *Engine) RetrySaves(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			e.mu.Lock()
			if e.dirty && e.path != "" {
				err := e.editedLocked() // never over a hand edit
				if err == nil {
					err = e.saveLocked()
				}
				if err != nil {
					log.Printf("WARNING: policy rule changes are still not saved, will retry: %v", err)
				}
			}
			e.mu.Unlock()
		}
	}
}
