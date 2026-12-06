package acl

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"reflect"
	"slices"
	"sort"
	"strings"

	"github.com/phoenixsec/phoenix/internal/fsutil"
)

// Live permission changes: an admin (or a person approving an agent's request)
// changes one identity's rules while the server runs. The token, the serial,
// the labels and the sessions stay as they are. Rules that came from an
// "always" answer are left alone: the Requests page owns those.
//
// Every change is checked as the next start would check the file (parseACL),
// refuses to overwrite a hand edit Phoenix has not loaded, and keeps at least
// one identity that can still change permissions.

// ActionAsk lets an identity ask for a change to "agents" (permissions) or
// "policy" (rules for secrets). A person approves it on the dashboard. admin
// on the same path makes the change at once instead.
const ActionAsk Action = "ask"

// PathAgents and PathPolicy are the rule paths that hold the rights to change
// permissions and policy rules. PathAudit and PathStatus hold the rights to
// read the audit log and the server status: admin, or list for reading only.
const (
	PathAgents = "agents"
	PathPolicy = "policy"
	PathAudit  = "audit"
	PathStatus = "status"
)

var (
	// ErrEditedOnDisk means the ACL file changed on disk since Phoenix read or
	// wrote it, most likely by hand. A live change would overwrite that edit.
	ErrEditedOnDisk = errors.New("the ACL file was changed on disk since Phoenix read it (a hand edit?), so Phoenix did not overwrite it. Load it with: phoenix reload acl (it is checked first), or undo the edit, then try again")
	// ErrChangedSince means the rules are no longer what the change was made
	// against: someone else changed them in between.
	ErrChangedSince = errors.New("the permissions changed since this change was worked out")
	// ErrLastManager means the change would leave nobody with a token who can
	// change permissions (admin on "agents").
	ErrLastManager = errors.New("refused: afterwards no identity with a token could change permissions (admin on \"agents\"); give another one that right first")
	// ErrNotSavedYet means earlier changes are still waiting to be saved, so the
	// file on disk is not what is in force and cannot be reloaded over it.
	ErrNotSavedYet = errors.New("there are access list changes Phoenix could not save yet (a full disk?); free the disk and try again in a minute")
	// ErrNothingToLoad means the file on disk is what is in force already.
	ErrNothingToLoad = errors.New("the ACL file has not changed since Phoenix read it: nothing to load")
)

// fileSum identifies a file's content.
func fileSum(data []byte) string {
	s := sha256.Sum256(data)
	return hex.EncodeToString(s[:])
}

// editedLocked reports ErrEditedOnDisk when the file is not what Phoenix last
// read or wrote. Caller holds the mutex.
func (a *ACL) editedLocked() error {
	if a.path == "" {
		return nil
	}
	data, err := os.ReadFile(a.path)
	switch {
	case errors.Is(err, os.ErrNotExist) && a.diskSum == "":
		return nil // never written yet
	case errors.Is(err, os.ErrNotExist):
		return ErrEditedOnDisk // removed by hand
	case err != nil:
		return fmt.Errorf("reading ACL file: %w", err)
	case fileSum(data) != a.diskSum:
		return ErrEditedOnDisk
	}
	return nil
}

// handEditedLocked is editedLocked for a writer about to save: only a hand
// edit stops it. A file that can't be read is left to the save itself, which
// fails (or not) as it always did. Caller holds the mutex.
func (a *ACL) handEditedLocked() error {
	if err := a.editedLocked(); errors.Is(err, ErrEditedOnDisk) {
		return err
	}
	return nil
}

// EditedOnDisk reports ErrEditedOnDisk when the ACL file was changed since
// Phoenix read or wrote it, nil when not.
func (a *ACL) EditedOnDisk() error {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.editedLocked()
}

// splitAlways separates rules made by "always" answers from the others.
func splitAlways(perms []Permission) (editable, always []Permission) {
	editable, always = []Permission{}, []Permission{}
	for _, p := range perms {
		if p.Always != nil {
			always = append(always, p)
		} else {
			editable = append(editable, p)
		}
	}
	return editable, always
}

// PermissionsAndSerial is Permissions with the identity's serial, read in one
// go, so a change is bound to the identity whose rules it saw.
func (a *ACL) PermissionsAndSerial(name string) (editable, always []Permission, serial string, err error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	agent, ok := a.config.Agents[name]
	if !ok {
		return nil, nil, "", ErrAgentNotFound
	}
	editable, always = splitAlways(clonePerms(agent.Permissions))
	return editable, always, agent.Serial, nil
}

// Permissions returns an identity's rules: those a change may touch, and
// those an "always" answer made, which only the Requests page removes.
func (a *ACL) Permissions(name string) (editable, always []Permission, err error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	agent, ok := a.config.Agents[name]
	if !ok {
		return nil, nil, ErrAgentNotFound
	}
	editable, always = splitAlways(clonePerms(agent.Permissions))
	return editable, always, nil
}

// clonePerms copies rules so nobody shares their slices.
func clonePerms(perms []Permission) []Permission {
	out := make([]Permission, len(perms))
	for i, p := range perms {
		out[i] = Permission{Path: p.Path, Actions: slices.Clone(p.Actions), Always: p.Always}
	}
	return out
}

// SamePermissions reports whether two rule lists say the same thing, ignoring
// order and repeats.
func SamePermissions(x, y []Permission) bool {
	return slices.Equal(pairs(x), pairs(y))
}

// pairs lists every "path\x00action" a rule list names, sorted, no repeats.
func pairs(perms []Permission) []string {
	var out []string
	for _, p := range perms {
		for _, act := range p.Actions {
			out = append(out, p.Path+"\x00"+string(act))
		}
	}
	sort.Strings(out)
	return slices.Compact(out)
}

// Widens reports whether after names any path and action that before did not
// already allow in so many words. It errs towards yes: a rule on another
// pattern that happens to cover the same secrets still counts as wider, so the
// answer can only send a change to a person when it need not, never the other
// way round.
func Widens(before, after []Permission) bool {
	had := map[string]bool{}
	for _, k := range pairs(before) {
		had[k] = true
	}
	// A wildcard covers a read right (audit, status) only with admin: their
	// list counts only when written on exactly that path (AuthorizeExact).
	exactOnly := func(path string, act Action) bool {
		return act != ActionAdmin && (path == PathAudit || path == PathStatus)
	}
	covered := func(path string, act Action) bool {
		for _, p := range []string{path, "*", "**"} {
			if had[p+"\x00"+string(ActionAdmin)] {
				return true
			}
			if had[p+"\x00"+string(act)] && (p == path || !exactOnly(path, act)) {
				return true
			}
		}
		return false
	}
	for _, p := range after {
		for _, act := range p.Actions {
			if !covered(p.Path, act) {
				return true
			}
		}
	}
	return false
}

// CanManage reports whether an agent with these rules may change permissions
// live (admin on "agents").
func CanManage(perms []Permission) bool {
	return Agent{Permissions: perms}.authorize(PathAgents, ActionAdmin) == nil
}

// wellFormedHash reports whether a stored token hash is one crypto.HashToken
// makes, so that some token can match it.
func wellFormedHash(h string) bool {
	b64, ok := strings.CutPrefix(h, "sha256:")
	raw, err := base64.StdEncoding.DecodeString(b64)
	// Tokens are checked by comparing the stored text, so it must be exactly
	// what HashToken writes, not just something that decodes.
	return ok && err == nil && len(raw) == sha256.Size && base64.StdEncoding.EncodeToString(raw) == b64
}

// managers counts identities with a usable token that may change permissions
// live. A hash no token can match does not count.
func managers(cfg *ACLConfig) int {
	n := 0
	for _, agent := range cfg.Agents {
		if wellFormedHash(agent.TokenHash) && CanManage(agent.Permissions) {
			n++
		}
	}
	return n
}

// checkCandidate runs the start-up parse on cfg as it would be saved, and
// refuses one that leaves nobody who can change permissions when before had
// somebody.
func checkCandidate(before, cfg *ACLConfig) error {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling ACL: %w", err)
	}
	if _, err := parseACL(data); err != nil {
		return fmt.Errorf("the server would refuse this access list at its next start: %w", err)
	}
	if managers(before) > 0 && managers(cfg) == 0 {
		return ErrLastManager
	}
	return nil
}

// withAgent is a shallow copy of cfg with one identity replaced.
func withAgent(cfg *ACLConfig, name string, agent Agent) *ACLConfig {
	out := &ACLConfig{Agents: make(map[string]Agent, len(cfg.Agents))}
	for k, v := range cfg.Agents {
		out.Agents[k] = v
	}
	out.Agents[name] = agent
	return out
}

// LeavesNoManagerIn is LeavesNoManager on a config the caller holds (the cond
// of ReplaceAgentIf).
func LeavesNoManagerIn(cfg *ACLConfig, name string, perms []Permission) bool {
	agent, ok := cfg.Agents[name]
	if !ok {
		return false
	}
	agent.Permissions = perms
	return managers(cfg) > 0 && managers(withAgent(cfg, name, agent)) == 0
}

// SplitAlways separates rules made by "always" answers from the others.
func SplitAlways(perms []Permission) (editable, always []Permission) { return splitAlways(perms) }

// EnsureSerials gives every identity that has none a serial and saves that,
// so a change can be bound to the identity it is about (identities from
// v0.24.0 and older get theirs at the first save otherwise).
func (a *ACL) EnsureSerials() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	missing := a.unsavedSerials // given out before, but that save failed
	for _, agent := range a.config.Agents {
		missing = missing || agent.Serial == ""
	}
	if !missing || a.path == "" {
		if missing {
			a.fillSerialsLocked()
		}
		return nil
	}
	return a.saveLocked()
}

// LeavesNoManager reports whether giving name perms would leave no identity
// with a usable token that can change permissions, where there is one now.
func (a *ACL) LeavesNoManager(name string, perms []Permission) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	agent, ok := a.config.Agents[name]
	if !ok {
		return false
	}
	agent.Permissions = perms
	return managers(a.config) > 0 && managers(withAgent(a.config, name, agent)) == 0
}

// ErrNotSaved wraps a save that failed after a permission change. InForce says
// whether the change still applies now (true only for a change that took
// access away, which is never undone) or was taken back.
type ErrNotSaved struct {
	InForce bool
	Err     error
}

func (e *ErrNotSaved) Error() string {
	if e.InForce {
		return "the change is in force, but saving it is not confirmed yet; Phoenix keeps trying: " + e.Err.Error()
	}
	return "the change could not be saved, so it was taken back and nothing changed: " + e.Err.Error()
}

func (e *ErrNotSaved) Unwrap() error { return e.Err }

// SetPermissions replaces the rules of name that a change may touch with
// after, if they are still before. The token, sessions, labels, seal key and
// "always" rules stay.
//
// A change answered with an error may take access away, but never gives any:
// when the save fails, a change that only removes stays in force (and is saved
// later, see RetrySaves); anything else is taken back (ErrNotSaved).
//
// check, if not nil, sees the identity under the same lock first and can
// refuse (that it is still the same identity, for one).
func (a *ACL) SetPermissions(name string, before, after []Permission, check func(Agent) error) error {
	if err := ValidatePermissions(after); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	old, ok := a.config.Agents[name]
	if !ok {
		return ErrAgentNotFound
	}
	if check != nil {
		if err := check(old); err != nil {
			return err
		}
	}
	editable, always := splitAlways(old.Permissions)
	if !SamePermissions(editable, before) {
		return ErrChangedSince
	}
	if err := a.editedLocked(); err != nil {
		return err
	}
	updated := old
	updated.Permissions = append(clonePerms(always), clonePerms(after)...)
	if err := checkCandidate(a.config, withAgent(a.config, name, updated)); err != nil {
		return err
	}
	a.config.Agents[name] = updated
	if a.path == "" {
		return nil
	}
	err := a.saveLocked()
	switch {
	case err == nil:
		return nil
	case errors.Is(err, fsutil.ErrDirSyncFailed):
		// The new file is in place; only the disk's confirmation is
		// missing. Saying it was taken back would be wrong: a restart loads it.
		log.Printf("WARNING: permissions of %q changed, but the disk did not confirm the save: %v", name, err)
		return &ErrNotSaved{InForce: true, Err: err}
	case errors.Is(err, ErrEditedOnDisk):
		// Checked above under the same lock; only a race with an editor.
	case !Widens(editable, after):
		// Only takes away: keep it; RetrySaves writes it.
		log.Printf("WARNING: permissions of %q changed but not saved yet, will retry: %v", name, err)
		return &ErrNotSaved{InForce: true, Err: err}
	}
	// The old file is intact (the rename did not happen): back to it.
	old.Serial = a.config.Agents[name].Serial // the save may have given it one
	a.config.Agents[name] = old
	return &ErrNotSaved{Err: err}
}

// Snapshot is a copy of the access list as it is now, for comparing before and
// after a reload. It holds token hashes: never show or log it whole.
func (a *ACL) Snapshot() *ACLConfig {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return deepCopy(a.config)
}

// deepCopy copies a config through JSON, so nothing is shared.
func deepCopy(cfg *ACLConfig) *ACLConfig {
	data, _ := json.Marshal(cfg) // plain data: cannot fail
	var out ACLConfig
	_ = json.Unmarshal(data, &out)
	if out.Agents == nil {
		out.Agents = map[string]Agent{}
	}
	return &out
}

// ReadFileForReload reads the file on disk and checks it as the next start
// would. It returns the file's sum, to be passed to Reload, so that what was
// checked (and perhaps approved) is exactly what gets loaded.
func (a *ACL) ReadFileForReload() (cfg *ACLConfig, sum string, err error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.readForReloadLocked()
}

func (a *ACL) readForReloadLocked() (*ACLConfig, string, error) {
	if a.path == "" {
		return nil, "", errors.New("this access list has no file")
	}
	// Changes Phoenix could not save yet do not block it: only a file that
	// differs from what Phoenix wrote loads, as a restart would load it, and
	// the summary lists every token it brings back.
	data, err := os.ReadFile(a.path)
	if err != nil {
		return nil, "", fmt.Errorf("reading ACL file: %w", err)
	}
	sum := fileSum(data)
	if sum == a.diskSum {
		return nil, "", ErrNothingToLoad
	}
	cfg, err := parseACL(data)
	if err != nil {
		return nil, "", fmt.Errorf("the file would not load at a start either, so it was not loaded: %w", err)
	}
	if managers(a.config) > 0 && managers(cfg) == 0 {
		return nil, "", ErrLastManager
	}
	return cfg, sum, nil
}

// ErrFileMoved means the file changed again between being checked and being
// loaded.
var ErrFileMoved = errors.New("the ACL file changed again since it was checked; check it again")

// Reload puts the file on disk in force, if it is still the one with sum. The
// old and new lists are returned for the log. Sessions and grants of a token
// the file changed stop working by themselves: they are bound to the token.
func (a *ACL) Reload(sum string) (old, loaded *ACLConfig, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	cfg, got, err := a.readForReloadLocked()
	if err != nil {
		return nil, nil, err
	}
	if got != sum {
		return nil, nil, ErrFileMoved
	}
	return a.installLocked(cfg, got)
}

// InstallReload puts in force cfg, the file with checksum sum as
// ReadFileForReload read and checked it, without reading the file again: so a
// caller that acted on that check (revoked grants for it) loads exactly that.
// A newer edit on disk then simply waits for the next reload.
//
// check, if not nil, sees the access list in force under the same lock just
// before the swap, and can refuse it: what the caller decided from an earlier
// look must still hold when the file goes in.
func (a *ACL) InstallReload(cfg *ACLConfig, sum string, check func(current *ACLConfig) error) (old, loaded *ACLConfig, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if sum == a.diskSum {
		return nil, nil, ErrNothingToLoad
	}
	if check != nil {
		if err := check(a.config); err != nil {
			return nil, nil, err
		}
	}
	return a.installLocked(deepCopy(cfg), sum)
}

func (a *ACL) installLocked(cfg *ACLConfig, sum string) (old, loaded *ACLConfig, err error) {
	got := sum
	old = deepCopy(a.config)
	a.config, a.diskSum = cfg, got
	a.dirty, a.unsaved, a.unsavedSerials, a.unsavedTokens = false, nil, false, nil // the file is what is in force now
	return old, deepCopy(cfg), nil
}

// DescribeReload says in words what a reload changes, without token hashes
// or other ids: identities added (with all their rules) and removed, and for
// the others every change to rules, token, seal key, serial and labels.
func DescribeReload(old, loaded *ACLConfig) string {
	var parts []string
	names := map[string]bool{}
	for n := range old.Agents {
		names[n] = true
	}
	for n := range loaded.Agents {
		names[n] = true
	}
	sorted := make([]string, 0, len(names))
	for n := range names {
		sorted = append(sorted, n)
	}
	sort.Strings(sorted)
	for _, n := range sorted {
		o, had := old.Agents[n]
		l, has := loaded.Agents[n]
		switch {
		case !had:
			token := "no token"
			if l.TokenHash != "" {
				token = "a token"
			}
			rules := DescribePermissions(nil, l.Permissions)
			if rules == "" {
				rules = "no rules"
			}
			parts = append(parts, fmt.Sprintf("new identity %s with %s: %s", n, token, rules))
		case !has:
			parts = append(parts, "removed "+n)
		default:
			var what []string
			oe, oa := splitAlways(o.Permissions)
			le, la := splitAlways(l.Permissions)
			if d := DescribePermissions(oe, le); d != "" {
				what = append(what, d)
			}
			if d := DescribePermissions(oa, la); d != "" || alwaysIDs(oa) != alwaysIDs(la) {
				if d == "" {
					d = "the requests they came from changed"
				}
				what = append(what, "rules from Always answers: "+d)
			}
			switch {
			case o.TokenHash != l.TokenHash && l.TokenHash == "":
				what = append(what, "token taken away")
			case o.TokenHash != l.TokenHash:
				what = append(what, "new token")
			case o.CredentialID != l.CredentialID:
				what = append(what, "token issue changed (its sessions end)")
			}
			if o.sealKey() != l.sealKey() || o.SealPublicKey != l.SealPublicKey || !reflect.DeepEqual(o.AskedSealKey, l.AskedSealKey) {
				what = append(what, "seal key changed")
			}
			if o.Serial != l.Serial {
				what = append(what, "identity serial changed (machine sockets allowed as it stop working)")
			}
			if !reflect.DeepEqual(o.Labels, l.Labels) {
				what = append(what, "labels changed")
			}
			if len(what) > 0 {
				parts = append(parts, n+": "+strings.Join(what, ", "))
			}
		}
	}
	if len(parts) == 0 {
		return "no identity changed (only formatting)"
	}
	// One line each: a line break in a name or path is shown as \n.
	for i := range parts {
		parts[i] = strings.ReplaceAll(parts[i], "\n", `\n`)
	}
	return strings.Join(parts, "\n")
}

// SameAlways reports whether two lists of rules from Always answers are the
// same, origins included.
func SameAlways(x, y []Permission) bool { return alwaysIDs(x) == alwaysIDs(y) && SamePermissions(x, y) }

// alwaysIDs lists which answers "always" rules came from, to notice them
// changing even when their paths and actions do not.
func alwaysIDs(perms []Permission) string {
	var ids []string
	for _, p := range perms {
		if p.Always != nil {
			ids = append(ids, fmt.Sprintf("%s\x00%+v", p.Path, *p.Always)) // the whole origin
		}
	}
	sort.Strings(ids)
	return strings.Join(ids, "\x01")
}

// TokenChanged lists the identities whose token (or its issue) differs
// between old and loaded, in either direction: changed, taken away, or given
// (back). Their grants and sessions are ended, so loading a file and then the
// old one again never revives one.
func TokenChanged(old, loaded *ACLConfig) []string {
	names := map[string]bool{}
	for n, o := range old.Agents {
		if l := loaded.Agents[n]; (o.TokenHash != "" || l.TokenHash != "") && l.TokenIssue() != o.TokenIssue() {
			names[n] = true
		}
	}
	for n, l := range loaded.Agents {
		if o, had := old.Agents[n]; l.TokenHash != "" && (!had || o.TokenIssue() != l.TokenIssue()) {
			names[n] = true
		}
	}
	out := make([]string, 0, len(names))
	for n := range names {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// DescribePermissions says what changes from before to after, such as
// "added read_value on infra/**; removed write on app/*". "" when nothing.
func DescribePermissions(before, after []Permission) string {
	b, a := pairs(before), pairs(after)
	var added, removed []string
	for _, k := range a {
		if _, ok := slices.BinarySearch(b, k); !ok {
			added = append(added, k)
		}
	}
	for _, k := range b {
		if _, ok := slices.BinarySearch(a, k); !ok {
			removed = append(removed, k)
		}
	}
	var parts []string
	if len(added) > 0 {
		parts = append(parts, "added "+joinPairs(added))
	}
	if len(removed) > 0 {
		parts = append(parts, "removed "+joinPairs(removed))
	}
	return strings.Join(parts, "; ")
}

// joinPairs writes "path\x00action" pairs as "read_value, write on app/*".
func joinPairs(ps []string) string {
	byPath := map[string][]string{}
	var order []string
	for _, k := range ps {
		path, act, _ := strings.Cut(k, "\x00")
		if _, ok := byPath[path]; !ok {
			order = append(order, path)
		}
		byPath[path] = append(byPath[path], act)
	}
	out := make([]string, len(order))
	for i, path := range order {
		out[i] = strings.Join(byPath[path], ", ") + " on " + path
	}
	return strings.Join(out, ", ")
}
