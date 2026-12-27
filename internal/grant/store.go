package grant

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"maps"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/phoenixsec/phoenix/internal/fsutil"
)

// Write protocol (plan section 5), used by every transition:
//
//  1. Copy the published state and apply the change to the copy.
//  2. Append the audit "attempt" line. If that fails, change nothing.
//  3. Save the copy to grants.json (temp write, fsync, rename, dir fsync).
//     The copy carries the committed audit event in audit_pending.
//  4. Only now publish the copy (swap it in) and return success.
//  5. Append the committed audit line; on success drop it from audit_pending
//     on the next save. On failure Tick retries it (at-least-once).
//
// Published state is never modified in place: every change builds new maps
// and new record copies. That lets Match read a snapshot without holding the
// transition lock while it scans.

const fileVersion = 1

// approveMaybeOnDiskMsg is the STORE_WRITE_FAILED message for the one case
// where a failed approve may still be on disk (see commit).
const approveMaybeOnDiskMsg = "could not confirm the approval was saved, and undoing it on disk also failed: " +
	"the approval may still be on disk and could take effect after a restart. " +
	"Check the grants list and revoke it if it is not wanted"

// Defaults used when Options leaves a duration at zero.
const (
	DefaultRequestTTL  = time.Hour
	DefaultGrantTTL    = time.Hour
	DefaultMaxGrantTTL = 8 * time.Hour
)

const (
	quarantineNone   = ""
	quarantineOK     = "quarantined"       // corrupt file renamed aside, started empty
	quarantineFailed = "quarantine_failed" // could not rename it: writes refused
)

// Options configures a Store. Only Path is required.
type Options struct {
	Path  string    // grants.json location
	FS    FS        // nil = OSFS{}
	Audit AuditSink // nil = discard
	Now   func() time.Time
	// AgentExists reports whether the name is still in the ACL. Called under
	// the store lock at create/approve and outside it at Match. nil = always.
	// It must not call back into the Store.
	AgentExists func(name string) bool
	// TokenCurrent reports whether the agent still has the token, and the
	// same issue of it, that made the request. Approve asks it under the store
	// lock just before it commits, so an approval checked before a token was
	// replaced does not commit after. nil = always. It must not call back
	// into the Store.
	TokenCurrent func(Request) bool
	// Always puts what an answer adds on the agent's record: the standing
	// access of an "always", and a key a request brings. nil = both are refused.
	Always AlwaysRules
	Logf   func(format string, args ...any) // nil = log.Printf

	RequestTTL      time.Duration // how long a request stays pending
	DefaultGrantTTL time.Duration // TTL when the agent does not ask for one
	MaxGrantTTL     time.Duration // ceiling for requested TTLs at create time
}

// state is the whole contents of grants.json (see stateFile for its layout on
// disk). Files written before short-lived tokens were removed also carry
// "tombstones" (deleted agents); it is ignored.
type state struct {
	Version      int
	Requests     map[string]*Request
	Grants       map[string]*Grant
	AuditPending []Event
}

// stateFile is state as saved. Grants limited by uses sit in their own map: a
// server from before uses were counted ignores that map and so never honours
// one of them, instead of reading "one use" as "any number of uses".
type stateFile struct {
	Version       int                 `json:"version"`
	Requests      map[string]*Request `json:"requests"`
	Grants        map[string]*Grant   `json:"grants"`
	LimitedGrants map[string]*Grant   `json:"limited_grants,omitempty"`
	AuditPending  []Event             `json:"audit_pending"`
}

// encodeState is the bytes of grants.json for st.
func encodeState(st *state) ([]byte, error) {
	f := stateFile{Version: st.Version, Requests: st.Requests, AuditPending: st.AuditPending, Grants: map[string]*Grant{}}
	for id, g := range st.Grants {
		if g.MaxUses == 0 {
			f.Grants[id] = g
			continue
		}
		if f.LimitedGrants == nil {
			f.LimitedGrants = map[string]*Grant{}
		}
		f.LimitedGrants[id] = g
	}
	return json.MarshalIndent(f, "", "  ")
}

func emptyState() *state {
	return &state{
		Version:  fileVersion,
		Requests: map[string]*Request{},
		Grants:   map[string]*Grant{},
	}
}

// clone copies the maps and the pending slice, sharing the (immutable) records.
func (st *state) clone() *state {
	n := &state{
		Version:      fileVersion,
		Requests:     make(map[string]*Request, len(st.Requests)),
		Grants:       make(map[string]*Grant, len(st.Grants)),
		AuditPending: slices.Clone(st.AuditPending),
	}
	for k, v := range st.Requests {
		n.Requests[k] = v
	}
	for k, v := range st.Grants {
		n.Grants[k] = v
	}
	return n
}

type usageDelta struct {
	last  time.Time
	count int64
}

// Store holds requests and grants. Create one with Open; all methods are
// safe for concurrent use.
type Store struct {
	socketCurrent func(Origin, string, string) bool
	opts          Options
	fs            FS
	sink          AuditSink
	now           func() time.Time
	logf          func(string, ...any)
	exist         func(string) bool

	mu         sync.Mutex // serializes every transition and Tick
	auditDirty bool       // audit_pending shrank in memory; next save clears it on disk

	pubMu         sync.RWMutex // guards the fields below (short holds only)
	cur           *state
	writeFailed   error  // last failed save that left memory ahead of disk; nil after a good save
	quarantine    string // quarantineNone / quarantineOK / quarantineFailed
	quarantinedTo string

	otherKeys map[string]otherKeyNote // refused keys not saved on their request yet (under mu)

	usageMu sync.Mutex
	usage   map[string]usageDelta
}

// Open loads grants.json (or starts empty when it does not exist), expires
// anything stale, saves, and re-emits audit events left in audit_pending.
// A corrupt or unreadable file never stops the server: it is renamed to
// grants.json.corrupt-<unix> and the store starts empty and degraded. If
// that rename fails, the original is left untouched and all writes are
// refused. The only error is a missing Path.
func Open(opts Options) (*Store, error) {
	if opts.Path == "" {
		return nil, errors.New("grant store path is required")
	}
	if opts.FS == nil {
		opts.FS = OSFS{}
	}
	if opts.Audit == nil {
		opts.Audit = discardSink{}
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Logf == nil {
		opts.Logf = log.Printf
	}
	if opts.AgentExists == nil {
		opts.AgentExists = func(string) bool { return true }
	}
	if opts.RequestTTL <= 0 {
		opts.RequestTTL = DefaultRequestTTL
	}
	if opts.DefaultGrantTTL <= 0 {
		opts.DefaultGrantTTL = DefaultGrantTTL
	}
	if opts.MaxGrantTTL <= 0 {
		opts.MaxGrantTTL = DefaultMaxGrantTTL
	}
	s := &Store{
		opts:  opts,
		fs:    opts.FS,
		sink:  opts.Audit,
		now:   func() time.Time { return opts.Now().UTC() },
		logf:  opts.Logf,
		exist: opts.AgentExists,
		usage: map[string]usageDelta{},

		otherKeys: map[string]otherKeyNote{},
	}
	s.cur = s.load()
	s.reconcileAlways()
	s.Tick()
	return s, nil
}

// load reads and validates grants.json, quarantining it when it is bad.
func (s *Store) load() *state {
	data, err := s.fs.ReadFile(s.opts.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return emptyState()
	}
	if err == nil {
		var st *state
		if st, err = decodeState(data); err == nil {
			return st
		}
	}
	dest := fmt.Sprintf("%s.corrupt-%d", s.opts.Path, s.now().Unix())
	if rerr := s.fs.Rename(s.opts.Path, dest); rerr != nil {
		s.quarantine = quarantineFailed
		s.logf("ERROR: grant store %s is unreadable or corrupt (%v) and could not be moved aside (%v); "+
			"access requests are disabled and the file is left untouched until an operator fixes it",
			s.opts.Path, err, rerr)
		return emptyState()
	}
	s.quarantine = quarantineOK
	s.quarantinedTo = dest
	s.logf("ERROR: grant store %s is unreadable or corrupt (%v); moved to %s and started with zero grants",
		s.opts.Path, err, dest)
	return emptyState()
}

// decodeState parses grants.json and checks its basic shape.
func decodeState(data []byte) (*state, error) {
	var f stateFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, err
	}
	if f.Version != fileVersion {
		return nil, fmt.Errorf("unsupported grants file version %d", f.Version)
	}
	// Every grants file has both. Another Phoenix file configured here by
	// mistake may also say version 1, and would be replaced by the next save.
	if f.Requests == nil || f.Grants == nil {
		return nil, errors.New("not a grants file: no requests or grants")
	}
	st := state{Version: f.Version, Requests: f.Requests, Grants: f.Grants, AuditPending: f.AuditPending}
	for id, g := range st.Grants {
		if g != nil && g.MaxUses != 0 {
			return nil, fmt.Errorf("malformed grant record %q: use limit outside limited_grants", id)
		}
	}
	for id, g := range f.LimitedGrants {
		if g == nil || st.Grants[id] != nil || !g.usesConsistent() {
			return nil, fmt.Errorf("malformed limited grant record %q", id)
		}
		st.Grants[id] = g
	}
	for id, r := range st.Requests {
		if r == nil || r.ID != id || r.Agent == "" || len(r.Paths) == 0 {
			return nil, fmt.Errorf("malformed request record %q", id)
		}
	}
	for id, g := range st.Grants {
		if g == nil || g.ID != id || g.Agent == "" || len(g.Paths) == 0 || g.ExpiresAt.IsZero() {
			return nil, fmt.Errorf("malformed grant record %q", id)
		}
	}
	return &st, nil
}

// --- published state and health ---------------------------------------------

func (s *Store) snapshot() *state {
	s.pubMu.RLock()
	defer s.pubMu.RUnlock()
	return s.cur
}

func (s *Store) publish(next *state) {
	s.pubMu.Lock()
	s.cur = next
	s.pubMu.Unlock()
}

func (s *Store) setWriteFailed(err error) {
	s.pubMu.Lock()
	s.writeFailed = err
	s.pubMu.Unlock()
}

// degraded reports whether new requests, approvals and grant use are off.
func (s *Store) degraded() bool {
	s.pubMu.RLock()
	defer s.pubMu.RUnlock()
	return s.writeFailed != nil || s.quarantine != quarantineNone
}

func (s *Store) writesRefused() bool {
	s.pubMu.RLock()
	defer s.pubMu.RUnlock()
	return s.quarantine == quarantineFailed
}

// Health is what /v1/status shows for the grant store.
type Health struct {
	Degraded      bool   // no new requests/approvals and no grant-backed access
	Reason        string // short operator-facing explanation when Degraded
	WritesRefused bool   // corrupt file could not be moved aside; nothing is written
	QuarantinedTo string // where a corrupt grants.json was moved, if it was
	AuditPending  int    // committed events not yet in the audit log (>0 = audit degraded)
}

// Health reports the store's degraded state for status pages.
func (s *Store) Health() Health {
	s.pubMu.RLock()
	defer s.pubMu.RUnlock()
	h := Health{QuarantinedTo: s.quarantinedTo, AuditPending: len(s.cur.AuditPending)}
	switch {
	case s.quarantine == quarantineFailed:
		h.Degraded, h.WritesRefused = true, true
		h.Reason = "grants file is corrupt and could not be moved aside; fix it and restart"
	case s.quarantine == quarantineOK:
		h.Degraded = true
		h.Reason = "grants file was corrupt and moved to " + s.quarantinedTo + "; restart after review"
	case s.writeFailed != nil:
		h.Degraded = true
		h.Reason = "last save of the grants file failed: " + s.writeFailed.Error()
	}
	return h
}

// --- write protocol ---------------------------------------------------------

func (s *Store) newEvent(name string, phase Phase, agent, actor, ip string) Event {
	return Event{ID: newID("evt_"), Name: name, Phase: phase, Time: s.now(), Agent: agent, Actor: actor, ActorIP: ip}
}

// derive makes the attempt / failed twin of a committed event.
func derive(e Event, op string, phase Phase) Event {
	e.Name = op + "." + string(phase)
	e.Phase = phase
	return e
}

func (s *Store) save(st *state) error {
	data, err := encodeState(st)
	if err != nil {
		return err
	}
	return s.fs.WriteFileAtomic(s.opts.Path, data, 0600)
}

// commit runs steps 2-5 for create / approve / deny. On a failed save nothing
// is published. If the rename already happened (dir fsync failed), disk may
// hold the unpublished change, so commit immediately writes the published
// state back over it; if that also fails the store is degraded until Tick
// manages to. (A crash in that short window can still bring the change back.)
func (s *Store) commit(next *state, op string, committed Event) error {
	if err := s.auditAttempt(op, committed); err != nil {
		return err
	}
	return s.commitAudited(next, op, committed)
}

// auditAttempt is step 2: the attempt line, whose failure aborts the change.
func (s *Store) auditAttempt(op string, committed Event) error {
	if err := s.appendAudit(derive(committed, op, PhaseAttempt)); err != nil {
		return &Error{Code: CodeAuditWriteFailed, Msg: "audit log unavailable; nothing changed", Err: err}
	}
	return nil
}

// commitAudited is commit after its attempt line was written.
func (s *Store) commitAudited(next *state, op string, committed Event) error {
	next.AuditPending = append(next.AuditPending, committed)
	if undone, err := s.saveOrUndo(next); err != nil {
		msg := "could not save the grants file; nothing changed"
		maybeSaved := false
		// Residual risk (review R1 G1, accepted): the unacknowledged
		// change is on disk and the rollback failed, so a restart
		// before Tick heals the file loads it. For approve that is a
		// grant the human did approve; tell them so they can revoke.
		if !undone && op == opApprove {
			msg = approveMaybeOnDiskMsg
			maybeSaved = true
		}
		s.appendFailed(committed, op, err)
		return &Error{Code: CodeStoreWriteFailed, Msg: msg, Err: err, MaybeSaved: maybeSaved}
	}
	s.publish(next)
	s.setWriteFailed(nil)
	s.flushAudit()
	return nil
}

// saveOrUndo saves next. When that fails after the file was already replaced,
// it writes the published state back. undone is false only if disk may still
// hold next; the store is then degraded.
func (s *Store) saveOrUndo(next *state) (undone bool, err error) {
	err = s.save(next)
	if err == nil || !errors.Is(err, fsutil.ErrDirSyncFailed) {
		return true, err
	}
	if rerr := s.save(s.snapshot()); rerr != nil {
		s.setWriteFailed(err)
		return false, err
	}
	return true, err
}

// commitRevoke runs the protocol for revoke and agent delete. A revoke always
// takes effect in memory, even when the attempt line or the save fails; a
// failed save returns REVOKE_NOT_DURABLE and degrades the store.
func (s *Store) commitRevoke(next *state, op string, attempt Event, committed []Event) error {
	if err := s.appendAudit(derive(attempt, op, PhaseAttempt)); err != nil {
		// Never let a broken audit log keep a grant alive. The committed
		// events below still go through audit_pending.
		s.logf("WARNING: grant store: audit attempt line for %s failed, revoking anyway: %v", op, err)
	}
	next.AuditPending = append(next.AuditPending, committed...)
	err := s.save(next)
	s.publish(next)
	if err != nil {
		s.setWriteFailed(err)
		s.appendFailed(attempt, op, err)
		return &Error{Code: CodeRevokeNotDurable,
			Msg: "revoked until the next restart but not saved; fix the disk, retry, or rotate the secret", Err: err}
	}
	s.setWriteFailed(nil)
	s.flushAudit()
	return nil
}

// appendAudit hands the sink a deep copy of e, never the store's own slices.
func (s *Store) appendAudit(e Event) error { return s.sink.Append(e.clone()) }

func (s *Store) appendFailed(e Event, op string, cause error) {
	f := derive(e, op, PhaseFailed)
	f.Detail = map[string]string{"error": cause.Error()}
	if err := s.appendAudit(f); err != nil {
		s.logf("WARNING: grant store: could not audit failed %s: %v", op, err)
	}
}

// flushAudit appends queued committed events in order, stopping at the first
// failure. Skipped while memory is ahead of disk (those events are not durable).
// Caller holds s.mu.
func (s *Store) flushAudit() {
	if s.degradedByWrite() {
		return
	}
	cur := s.snapshot()
	n := 0
	for _, e := range cur.AuditPending {
		if err := s.appendAudit(e); err != nil {
			s.logf("WARNING: grant store: audit append for %s failed, will retry: %v", e.Name, err)
			break
		}
		n++
	}
	if n == 0 {
		return
	}
	next := cur.clone()
	next.AuditPending = slices.Clone(cur.AuditPending[n:])
	s.publish(next)
	s.auditDirty = true
}

func (s *Store) degradedByWrite() bool {
	s.pubMu.RLock()
	defer s.pubMu.RUnlock()
	return s.writeFailed != nil
}

// --- create -----------------------------------------------------------------

// CreateInput is what the API passes to Create. Agent, SourceIP, AuthMethod
// and CredentialFP come from authentication, never from the request body.
type CreateInput struct {
	Origin
	Agent        string
	Paths        []string
	Action       string
	Reason       string
	TTL          time.Duration // 0 = DefaultGrantTTL; clamped to [1m, MaxGrantTTL]
	SourceIP     string
	AuthMethod   string // AuthBearer or AuthSocket
	CredentialFP string // token fingerprint or socket binding
	Labels       Labels // the agent's
	IssueFP      string // which issue of that token; tells A from A given out again after B
	SealKey      string // the public key sent with the request; "" = none
	// KeyRegistered: the agent has that very key, so there is nothing to register.
	// KeyRefused: it has another one, so this request is refused.
	KeyRegistered, KeyRefused bool
	// Current reports whether that token is still the agent's. Asked under the
	// lock. nil = not asked.
	Current func() bool
}

// Create files a new pending request. It returns created=true for a new
// request, or the existing request with created=false when the agent already
// has an identical pending one (same sorted paths, action and address: a grant
// can be bound to the address). While a request
// that brings a key is waiting, the same token asking with a different key is
// refused and noted on it (SEAL_KEY_CONFLICT). A key on an identical request
// that brought none makes a new request in place of the old one, so what a human
// answers always shows what a yes registers. Limits, cooldown and dedup are all
// checked under the store lock.
func (s *Store) Create(in CreateInput) (Request, bool, error) {
	if in.Agent == "" {
		return Request{}, false, newErr(CodeInvalidRequest, "agent is required")
	}
	switch in.AuthMethod {
	case AuthSocket:
		if !SocketMayAsk(in.Action) || in.SealKey != "" {
			return Request{}, false, newErr(CodeInvalidRequest, "a socket can only ask to read values with its existing key")
		}
	case AuthBearer:
		if in.CredentialFP == "" {
			return Request{}, false, newErr(CodeInvalidRequest, "credential fingerprint is required")
		}
	default:
		return Request{}, false, newErr(CodeInvalidRequest, "requests need the agent's own bearer token")
	}
	if in.Action != ActionReadValue && in.Action != ActionLook && in.Action != ActionSSHLogin {
		return Request{}, false, newErr(CodeActionNotGrantable, "only %s can be requested", ActionReadValue)
	}
	paths, err := NormalizePaths(in.Paths)
	if err != nil {
		return Request{}, false, err
	}
	reason, err := CleanText(in.Reason, MaxReasonLen)
	if err != nil {
		return Request{}, false, err
	}
	if reason == "" {
		return Request{}, false, newErr(CodeInvalidRequest, "a reason is required")
	}
	ttl := in.TTL
	switch {
	case ttl < 0:
		return Request{}, false, newErr(CodeInvalidRequest, "ttl must be positive")
	case ttl == 0:
		ttl = s.opts.DefaultGrantTTL
	}
	ttl = min(max(ttl, MinGrantTTL), s.opts.MaxGrantTTL)

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.degraded() {
		return Request{}, false, newErr(CodeRequestsDegraded, "access requests are temporarily unavailable")
	}
	if !s.exist(in.Agent) {
		return Request{}, false, newErr(CodeUnknownAgent, "agent no longer exists")
	}
	if in.AuthMethod == AuthSocket && !s.live(in.Origin, in.Agent, in.CredentialFP) {
		return Request{}, false, socketChanged()
	}
	if in.Current != nil && !in.Current() {
		// Replaced while this call was waiting here. Below it would take the
		// new token's requests for stale ones.
		return Request{}, false, newErr(CodeCredentialChanged, "this agent's token was replaced; ask again with the new one")
	}
	now := s.now()
	cur := s.snapshot()

	var same *Request
	var agentPending, allPending, recent, stale, replaced, otherKey []*Request
	newKey := in.SealKey
	if in.KeyRegistered {
		newKey = ""
	}
	var cooldownUntil time.Time
	for _, r := range cur.Requests {
		pending := r.Status == StatusPending && now.Before(r.ExpiresAt) && !s.socketEnded(r)
		if pending && r.Agent == in.Agent && r.AuthMethod == AuthBearer && s.staleBearer(r, in) {
			// Made with a token the agent no longer has. It can never be
			// approved, so it must not answer or crowd out the new one.
			stale = append(stale, r)
			pending = false
		}
		if pending {
			allPending = append(allPending, r)
		}
		if r.Agent != in.Agent {
			continue
		}
		if pending && (r.AuthMethod != in.AuthMethod || r.AuthMethod == AuthSocket && r.CredentialFP != in.CredentialFP) {
			agentPending = append(agentPending, r)
		} else if pending {
			identical := r.Action == in.Action && r.SourceIP == in.SourceIP && slices.Equal(r.Paths, paths)
			if keyConflict(r, in, paths) {
				otherKey = append(otherKey, r)
			}
			switch {
			case identical && r.SealKey == "" && newKey != "":
				replaced = append(replaced, r)
			case identical:
				same = r
				agentPending = append(agentPending, r)
			default:
				agentPending = append(agentPending, r)
			}
		}
		if now.Before(r.CreatedAt.Add(time.Hour)) {
			recent = append(recent, r)
		}
		// A no to using a secret is also a no to seeing it. Not the other way
		// round: asking only to use it is what a refused look should lead to.
		sameAsk := r.Action == in.Action || (r.Action == ActionReadValue && in.Action == ActionLook)
		if r.Status == StatusDenied && sameAsk && overlaps(r.Paths, paths) {
			if until := r.DecidedAt.Add(DenyCooldown); now.Before(until) && until.After(cooldownUntil) {
				cooldownUntil = until
			}
		}
	}
	shown := s.noteOtherKey(otherKey, in)
	if len(otherKey) > 0 {
		msg := "a request from this agent is already waiting with a different key, so this one was refused and the human sees that. "
		if !shown {
			msg = "a request from this agent is already waiting with a different key, so this one was refused. The human may not see that yet: tell them. "
		}
		return Request{}, false, newErr(CodeSealKeyConflict, "%s", msg+"If two copies of this agent share a token, they must use the same key file")
	}
	cur = s.snapshot() // a note may have been saved
	if same != nil {
		return same.clone(now), false, nil // identical pending request
	}
	if !cooldownUntil.IsZero() {
		return Request{}, false, &Error{Code: CodeRequestCooldown, RetryAfter: cooldownUntil.Sub(now),
			Msg: "a human recently denied one of these paths; ask the user before requesting again"}
	}
	if len(agentPending) >= MaxPendingPerAgent {
		return Request{}, false, &Error{Code: CodeTooManyPending, RetryAfter: firstExpiry(agentPending).Sub(now),
			Msg: fmt.Sprintf("at most %d pending requests per agent", MaxPendingPerAgent)}
	}
	if len(allPending)-len(replaced) >= MaxPendingTotal {
		return Request{}, false, &Error{Code: CodeTooManyPending, RetryAfter: firstExpiry(allPending).Sub(now),
			Msg: "too many pending requests"}
	}
	if len(recent) >= MaxCreatesPerHour {
		oldest := recent[0].CreatedAt
		for _, r := range recent {
			if r.CreatedAt.Before(oldest) {
				oldest = r.CreatedAt
			}
		}
		return Request{}, false, &Error{Code: CodeRateLimited, RetryAfter: oldest.Add(time.Hour).Sub(now),
			Msg: fmt.Sprintf("at most %d requests per hour", MaxCreatesPerHour)}
	}

	r := &Request{
		Origin: in.Origin, ID: newID("req_"), Agent: in.Agent, Paths: paths, Action: in.Action, Reason: reason,
		RequestedTTL: ttl, SourceIP: in.SourceIP, AuthMethod: in.AuthMethod, CredentialFP: in.CredentialFP, IssueFP: in.IssueFP,
		Status: StatusPending, CreatedAt: now, ExpiresAt: now.Add(s.opts.RequestTTL), SealKey: newKey, OfferedKey: in.SealKey,
	}
	next := cur.clone()
	next.Requests[r.ID] = r
	for i, old := range append(stale, replaced...) {
		note, cause := "the agent's token was replaced", "token_replaced"
		if i >= len(stale) {
			note, cause = "the agent asked again and brought a key", "asked_with_key"
		}
		no := *old
		no.Status, no.DecidedBy, no.DecidedAt, no.Note = StatusExpired, "system", now, note
		next.Requests[no.ID] = &no
		xe := s.newEvent(EventRequestExpired, PhaseCommitted, no.Agent, "system", "")
		xe.RequestID, xe.Paths, xe.Action = no.ID, no.Paths, no.Action
		xe.Detail = map[string]string{"cause": cause}
		next.AuditPending = append(next.AuditPending, xe)
	}
	ev := s.newEvent(EventRequestCreated, PhaseCommitted, r.Agent, r.Agent, r.SourceIP).by(in.Labels)
	ev.RequestID, ev.Paths, ev.Action = r.ID, paths, r.Action
	ev.Detail = map[string]string{"requested_ttl": ttl.String(), "auth_method": r.AuthMethod}
	if r.AuthMethod == AuthSocket {
		ev.ActorHost = r.Machine
		maps.Copy(ev.Detail, r.Origin.detail())
	}
	if r.SealKey != "" {
		ev.Detail["seal_public_key"] = r.SealKey
	}
	if err := s.commit(next, opCreate, ev); err != nil {
		return Request{}, false, err
	}
	return r.clone(now), true, nil
}

// keyConflict reports whether in (for paths) is refused because r waits with a
// different key. The registered key may still ask for other things meanwhile; a
// key that is not the registered one conflicts with everything waiting.
func keyConflict(r *Request, in CreateInput, paths []string) bool {
	offered := r.OfferedKey
	if offered == "" {
		offered = r.SealKey
	}
	switch {
	case in.SealKey == "" || in.SealKey == offered:
		return false
	case in.KeyRefused:
		return true
	case offered == "":
		return false
	}
	return !in.KeyRegistered || (r.Action == in.Action && slices.Equal(r.Paths, paths))
}

// otherKeyNote is when, and from where, a different key was refused.
type otherKeyNote struct {
	at        time.Time
	ip        string
	event     Event
	attempted bool // its audit attempt line was written
}

// NoteOtherKey marks the agent's waiting requests that in conflicts with, for a
// request that was refused for another reason. Create does it for its own.
func (s *Store) NoteOtherKey(in CreateInput) {
	paths, err := NormalizePaths(in.Paths)
	if err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.degraded() || (in.Current != nil && !in.Current()) {
		return
	}
	now := s.now()
	var waiting []*Request
	for _, r := range s.snapshot().Requests {
		if r.Status == StatusPending && now.Before(r.ExpiresAt) && r.Agent == in.Agent &&
			r.AuthMethod == in.AuthMethod && r.sameToken(in.CredentialFP, in.IssueFP) && keyConflict(r, in, paths) {
			waiting = append(waiting, r)
		}
	}
	s.noteOtherKey(waiting, in)
}

// noteOtherKey marks waiting requests whose key differs from in's, once each, so
// the human sees it and a yes given before that is refused. A note that cannot
// be saved counts at once and is saved by a later Tick; then shown is false.
// Caller holds s.mu.
func (s *Store) noteOtherKey(waiting []*Request, in CreateInput) (shown bool) {
	shown = true
	for _, r := range waiting {
		if _, unsaved := s.otherKeys[r.ID]; unsaved {
			shown = false
			continue
		}
		if !r.OtherKeyAt.IsZero() {
			continue
		}
		ev := s.newEvent(EventOtherKeyRefused, PhaseCommitted, r.Agent, r.Agent, in.SourceIP).by(in.Labels)
		ev.RequestID, ev.Paths, ev.Action = r.ID, r.Paths, r.Action
		ev.Detail = map[string]string{"seal_public_key": in.SealKey}
		note := otherKeyNote{at: s.now(), ip: in.SourceIP, event: ev}
		next := s.snapshot().clone()
		note.mark(next, r.ID)
		if err := s.commit(next, opOtherKey, ev); err != nil {
			s.logf("WARNING: grant store: noting a refused key on request %s, will retry: %v", r.ID, err)
			note.attempted = !errors.Is(err, ErrAuditWriteFailed)
			s.otherKeys[r.ID] = note
			shown = false
		}
	}
	return shown
}

// mark puts the note on a request that is still waiting and has none. It
// reports whether it did.
func (n otherKeyNote) mark(next *state, id string) bool {
	r := next.Requests[id]
	if r == nil || r.Status != StatusPending || !r.OtherKeyAt.IsZero() {
		return false
	}
	nr := *r
	nr.OtherKeyAt, nr.OtherKeyIP = n.at, n.ip
	next.Requests[id] = &nr
	return true
}

// dropSavedNotes forgets notes that are on their request now, and those of
// requests that are no longer waiting. Caller holds s.mu.
func (s *Store) dropSavedNotes() {
	cur := s.snapshot()
	for id := range s.otherKeys {
		if r := cur.Requests[id]; r == nil || r.Status != StatusPending || !r.OtherKeyAt.IsZero() {
			delete(s.otherKeys, id)
		}
	}
}

// otherKeyShown refuses a yes to a request when another key was refused
// meanwhile and the human was not shown that. Caller holds s.mu.
func (s *Store) otherKeyShown(r *Request, seen bool) error {
	_, unsaved := s.otherKeys[r.ID]
	if unsaved || (!r.OtherKeyAt.IsZero() && !seen) {
		return newErr(CodeSealKeyNotShown, "the same token also asked with a different key, and this answer did not see that; look at the request again")
	}
	return nil
}

func overlaps(a, b []string) bool {
	for _, p := range a {
		if slices.Contains(b, p) {
			return true
		}
	}
	return false
}

func firstExpiry(rs []*Request) time.Time {
	t := rs[0].ExpiresAt
	for _, r := range rs[1:] {
		if r.ExpiresAt.Before(t) {
			t = r.ExpiresAt
		}
	}
	return t
}

// --- approve / deny ---------------------------------------------------------

// ApproveInput carries the decision and the CURRENT config values the API
// re-checks at approval time. The API has already checked that Approver is
// allowed to approve and that no path matches deny_paths.
type ApproveInput struct {
	RequestID    string
	Approver     string // "dashboard@<ip>" or the approver agent's name
	ApproverIP   string
	Paths        []string      // nil = all requested paths; non-nil must be a non-empty subset
	TTL          time.Duration // 0 = requested TTL; may shorten, never lengthen
	MaxTTL       time.Duration // current max_grant_ttl (0 = store default); the grant is clamped to it
	MaxUses      int64         // uses allowed per path; 0 = any number until the time ends
	SealedOnly   bool          // current require_sealed
	BindSourceIP bool          // current bind_source_ip
	OtherKeySeen bool          // the human was shown that another key was refused
	Labels       Labels        // the approver's
}

// Approve turns a pending request into a grant. Repeating the same approval
// (same resolved paths, TTL and uses) returns the original grant, spent uses
// and all; any other call on a non-pending request is NOT_PENDING. The 10-active-grant cap is checked
// here; on GRANT_LIMIT the request stays pending.
func (s *Store) Approve(in ApproveInput) (Request, Grant, error) {
	if in.MaxUses < 0 || in.MaxUses > MaxUsesLimit {
		return Request{}, Grant{}, newErr(CodeInvalidRequest, "uses must be between 0 and %d", MaxUsesLimit)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r, paths, err := s.approvable(in.RequestID, in.Approver, in.Paths)
	if err != nil {
		return Request{}, Grant{}, err
	}
	now := s.now()
	cur := s.snapshot()
	ttl := in.TTL
	switch {
	case ttl == 0:
		ttl = r.RequestedTTL
	case ttl < MinGrantTTL:
		return Request{}, Grant{}, newErr(CodeInvalidRequest, "ttl must be at least %s", MinGrantTTL)
	case ttl > r.RequestedTTL:
		return Request{}, Grant{}, newErr(CodeWideningNotAllowed, "ttl longer than requested")
	}
	maxTTL := in.MaxTTL
	if maxTTL <= 0 {
		maxTTL = s.opts.MaxGrantTTL
	}
	ttl = min(ttl, maxTTL)

	if r.Status == StatusApproved {
		if g := cur.Grants[r.GrantID]; g != nil && slices.Equal(g.Paths, paths) && g.ExpiresAt.Sub(g.CreatedAt) == ttl && g.MaxUses == in.MaxUses {
			return r.clone(now), s.grantView(g), nil
		}
		return Request{}, Grant{}, newErr(CodeNotPending, "request is %s", r.Status)
	}
	if st := r.clone(now).Status; st != StatusPending {
		return Request{}, Grant{}, newErr(CodeNotPending, "request is %s", st)
	}
	if !s.exist(r.Agent) {
		return Request{}, Grant{}, newErr(CodeUnknownAgent, "requesting agent no longer exists")
	}
	if err := s.checkCredential(r); err != nil {
		return Request{}, Grant{}, err
	}
	if err := s.otherKeyShown(r, in.OtherKeySeen); err != nil {
		return Request{}, Grant{}, err
	}
	active := 0
	for _, g := range cur.Grants {
		if g.Agent == r.Agent && g.State(now) == GrantActive && !s.grantEnded(g) {
			active++
		}
	}
	if active >= MaxActiveGrants {
		return Request{}, Grant{}, newErr(CodeGrantLimit, "agent already has %d active grants", MaxActiveGrants)
	}

	g := &Grant{
		Origin: r.Origin, ID: newID("gnt_"), RequestID: r.ID, Agent: r.Agent, Paths: paths, Action: r.Action,
		SealedOnly: in.SealedOnly, AuthMethod: r.AuthMethod, CredentialFP: r.CredentialFP, IssueFP: r.IssueFP,
		CreatedAt: now, ExpiresAt: now.Add(ttl), ApprovedBy: in.Approver, MaxUses: in.MaxUses,
	}
	if in.BindSourceIP {
		g.BoundSourceIP = r.SourceIP
	}
	nr := *r
	nr.Status, nr.DecidedBy, nr.DeciderIP, nr.DecidedAt, nr.GrantID = StatusApproved, in.Approver, in.ApproverIP, now, g.ID
	next := cur.clone()
	next.Requests[r.ID] = &nr
	next.Grants[g.ID] = g
	ev := s.newEvent(EventRequestApproved, PhaseCommitted, r.Agent, in.Approver, in.ApproverIP).by(in.Labels)
	ev.RequestID, ev.GrantID, ev.Paths, ev.Action = r.ID, g.ID, paths, r.Action
	ev.Detail = map[string]string{"ttl": ttl.String(), "expires_at": g.ExpiresAt.Format(time.RFC3339)}
	if g.MaxUses > 0 {
		ev.Detail["max_uses"] = fmt.Sprint(g.MaxUses)
	}
	if nr.SealKey != "" {
		if s.opts.Always == nil {
			return Request{}, Grant{}, newErr(CodeInvalidRequest, "this request brings a key and keys cannot be registered here")
		}
		err = s.commitStaged(next, &nr, ev, nil)
	} else if err = s.auditAttempt(opApprove, ev); err == nil {
		// Asked again after the attempt line, which may wait on the disk: a
		// token replaced meanwhile gets nothing (commitStaged's Stage checks
		// the same, at the same point).
		if err = s.checkCredential(r); err != nil {
			s.appendFailed(ev, opApprove, err)
		} else {
			err = s.commitAudited(next, opApprove, ev)
		}
	}
	if err != nil {
		return Request{}, Grant{}, err
	}
	return nr.clone(now), s.grantView(g), nil
}

// approvable does the checks every kind of approval starts with: the store is
// writable, the request exists, nobody approves their own, and the paths are a
// non-empty part of what was asked (nil = all). It does not check that the
// request is still pending. Caller holds s.mu.
func (s *Store) approvable(id, approver string, want []string) (*Request, []string, error) {
	if approver == "" {
		return nil, nil, newErr(CodeInvalidRequest, "approver is required")
	}
	if s.degraded() {
		return nil, nil, newErr(CodeRequestsDegraded, "approvals are temporarily unavailable")
	}
	r, ok := s.snapshot().Requests[id]
	if !ok {
		return nil, nil, newErr(CodeNotFound, "request not found")
	}
	if approver == r.Agent {
		return nil, nil, newErr(CodeSelfApproval, "an agent cannot approve its own request")
	}
	if want == nil {
		return r, r.Paths, nil
	}
	if len(want) == 0 {
		return nil, nil, newErr(CodeEmptyGrant, "at least one path must stay in the grant")
	}
	paths, err := NormalizePaths(want)
	if err != nil {
		return nil, nil, err
	}
	for _, p := range paths {
		if !slices.Contains(r.Paths, p) {
			return nil, nil, newErr(CodeWideningNotAllowed, "path %q was not requested", p)
		}
	}
	return r, paths, nil
}

// DenyInput is a human's "no" on a pending request.
type DenyInput struct {
	RequestID string
	Denier    string
	DenierIP  string
	Note      string // optional, cleaned like the reason
	Labels    Labels // the denier's
}

// Deny rejects a pending request. Denying again with the same note returns the
// original result; anything else on a non-pending request is NOT_PENDING. The
// denial starts the 10-minute cooldown on its paths for that agent.
func (s *Store) Deny(in DenyInput) (Request, error) {
	if in.Denier == "" {
		return Request{}, newErr(CodeInvalidRequest, "denier is required")
	}
	note, err := CleanText(in.Note, MaxReasonLen)
	if err != nil {
		return Request{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.writesRefused() {
		return Request{}, newErr(CodeRequestsDegraded, "grant store is read-only until an operator fixes it")
	}
	now := s.now()
	cur := s.snapshot()
	r, ok := cur.Requests[in.RequestID]
	if !ok {
		return Request{}, newErr(CodeNotFound, "request not found")
	}
	if in.Denier == r.Agent {
		return Request{}, newErr(CodeSelfApproval, "an agent cannot decide its own request")
	}
	if r.Status == StatusDenied && r.Note == note {
		return r.clone(now), nil
	}
	if st := s.requestView(r, now).Status; st != StatusPending {
		return Request{}, newErr(CodeNotPending, "request is %s", st)
	}
	nr := *r
	nr.Status, nr.DecidedBy, nr.DeciderIP, nr.DecidedAt, nr.Note = StatusDenied, in.Denier, in.DenierIP, now, note
	next := cur.clone()
	next.Requests[r.ID] = &nr
	ev := s.newEvent(EventRequestDenied, PhaseCommitted, r.Agent, in.Denier, in.DenierIP).by(in.Labels)
	ev.RequestID, ev.Paths, ev.Action = r.ID, r.Paths, r.Action
	if note != "" {
		ev.Detail = map[string]string{"note": note}
	}
	if err := s.commit(next, opDeny, ev); err != nil {
		return Request{}, err
	}
	return nr.clone(now), nil
}

// --- revoke / delete agent --------------------------------------------------

// RevokeInput identifies a grant and who is pulling it back.
type RevokeInput struct {
	GrantID string
	By      string // approver identity or the owning agent's name
	IP      string
	// OwnerOnly is set when an agent revokes its own grant: a grant owned by
	// anyone else is reported as NOT_FOUND (no existence oracle). Approvers
	// leave it false; the API decides who counts as an approver.
	OwnerOnly bool
	Owner     Caller
	Labels    Labels // of By
}

// Revoke ends a grant now. It is idempotent: revoking a revoked grant returns
// it unchanged. If the save fails the grant is STILL revoked in memory (every
// later Match denies), the error is REVOKE_NOT_DURABLE, and the store stays
// degraded until a save succeeds; retrying Revoke retries the save.
func (s *Store) Revoke(in RevokeInput) (Grant, error) {
	if in.By == "" {
		return Grant{}, newErr(CodeInvalidRequest, "revoker is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	cur := s.snapshot()
	g, ok := cur.Grants[in.GrantID]
	if !ok || (in.OwnerOnly && (g.Agent != in.By || !in.Owner.Owns(g.AuthMethod, g.CredentialFP) || s.grantEnded(g))) {
		return Grant{}, newErr(CodeNotFound, "grant not found")
	}
	if s.writesRefused() {
		return Grant{}, newErr(CodeRequestsDegraded, "grant store is read-only until an operator fixes it")
	}
	if !g.RevokedAt.IsZero() {
		if s.degradedByWrite() {
			// An earlier revoke was not saved. Retry the save now.
			if err := s.save(cur); err != nil {
				s.setWriteFailed(err)
				return s.grantView(g), &Error{Code: CodeRevokeNotDurable,
					Msg: "revoked until the next restart but not saved; fix the disk, retry, or rotate the secret", Err: err}
			}
			s.setWriteFailed(nil)
			s.flushAudit()
		}
		return s.grantView(g), nil
	}
	ng := *g
	ng.RevokedAt, ng.RevokedBy = now, in.By
	next := cur.clone()
	next.Grants[g.ID] = &ng
	ev := s.newEvent(EventGrantRevoked, PhaseCommitted, g.Agent, in.By, in.IP).by(in.Labels)
	ev.RequestID, ev.GrantID, ev.Paths, ev.Action = g.RequestID, g.ID, g.Paths, g.Action
	if in.OwnerOnly && g.AuthMethod == AuthSocket {
		// Who revokes, not who asked: a rule can cover more than one program.
		ev.ActorHost = in.Owner.Machine
		ev.Detail = in.Owner.Origin.detail()
	}
	err := s.commitRevoke(next, opRevoke, ev, []Event{ev})
	return s.grantView(&ng), err
}

// DeleteAgentResult lists what DeleteAgent ended.
type DeleteAgentResult struct {
	RevokedGrants   []string
	ExpiredRequests []string
}

// DeleteAgent is step 1 and 2 of agent deletion, under the store lock:
// durably revoke the agent's active grants and expire its pending requests;
// then call removeACL to drop the ACL entry. If the save fails, everything is still revoked in memory, the
// error is REVOKE_NOT_DURABLE and removeACL is NOT called. If removeACL
// fails the grants stay revoked (fail closed). removeACL may be nil and must
// not call back into the Store.
func (s *Store) DeleteAgent(agent, by, ip string, removeACL func() error) (DeleteAgentResult, error) {
	return s.DeleteAgentBy(agent, by, ip, Labels{}, removeACL)
}

// DeleteAgentBy is DeleteAgent with the labels of who does it.
func (s *Store) DeleteAgentBy(agent, by, ip string, labels Labels, removeACL func() error) (DeleteAgentResult, error) {
	var res DeleteAgentResult
	if agent == "" || by == "" {
		return res, newErr(CodeInvalidRequest, "agent and actor are required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.writesRefused() {
		return res, newErr(CodeRequestsDegraded, "grant store is read-only; cannot record the agent deletion")
	}
	now := s.now()
	cur := s.snapshot()
	next := cur.clone()
	var events []Event
	for id, g := range cur.Grants {
		if g.Agent != agent || g.State(now) != GrantActive {
			continue
		}
		ng := *g
		ng.RevokedAt, ng.RevokedBy = now, by
		next.Grants[id] = &ng
		res.RevokedGrants = append(res.RevokedGrants, id)
		ev := s.newEvent(EventGrantRevoked, PhaseCommitted, agent, by, ip).by(labels)
		ev.RequestID, ev.GrantID, ev.Paths, ev.Action = g.RequestID, g.ID, g.Paths, g.Action
		ev.Detail = map[string]string{"cause": "agent_deleted"}
		events = append(events, ev)
	}
	for id, r := range cur.Requests {
		if r.Agent != agent || r.clone(now).Status != StatusPending {
			continue
		}
		nr := *r
		nr.Status, nr.DecidedBy, nr.DeciderIP, nr.DecidedAt, nr.Note = StatusExpired, by, ip, now, "agent deleted"
		next.Requests[id] = &nr
		res.ExpiredRequests = append(res.ExpiredRequests, id)
		ev := s.newEvent(EventRequestExpired, PhaseCommitted, agent, by, ip).by(labels)
		ev.RequestID, ev.Paths, ev.Action = r.ID, r.Paths, r.Action
		ev.Detail = map[string]string{"cause": "agent_deleted"}
		events = append(events, ev)
	}
	sort.Strings(res.RevokedGrants)
	sort.Strings(res.ExpiredRequests)
	summary := s.newEvent(EventAgentDeleted, PhaseCommitted, agent, by, ip).by(labels)
	summary.Detail = map[string]string{
		"revoked_grants":   fmt.Sprint(len(res.RevokedGrants)),
		"expired_requests": fmt.Sprint(len(res.ExpiredRequests)),
	}
	events = append(events, summary)
	if err := s.commitRevoke(next, opDeleteAgent, summary, events); err != nil {
		return res, err
	}
	if removeACL != nil {
		if err := removeACL(); err != nil {
			return res, &Error{Code: CodeDeleteACLFailed,
				Msg: "grants were revoked but the ACL entry could not be removed", Err: err}
		}
	}
	return res, nil
}

// --- match / use ------------------------------------------------------------

// Caller is the authenticated identity on a data request. The API fills it
// from authInfo; session callers must never reach Match.
type Caller struct {
	Origin
	Agent        string
	SourceIP     string
	AuthMethod   string // AuthBearer or AuthSocket
	CredentialFP string // same format as CreateInput.CredentialFP
	IssueFP      string // same format as CreateInput.IssueFP
	// Current reports whether that token is still the agent's. Spend asks it
	// under its lock, right before a use is counted. nil = not asked.
	Current func() bool
}

// MatchResult is Match's answer. Grant is a copy of the active grant that
// allows the access, or nil. When Grant is nil, Reason is ReasonGrantExpired,
// ReasonGrantUsedUp or ReasonGrantRevoked if a grant for this agent+path+action
// ended within the last 24h, else "" (plain ACL denial).
type MatchResult struct {
	Grant  *Grant
	Reason string
}

// Match finds an active grant that lets c do action on path right now. It
// checks expiry and revoke against the clock on every call (no cache), the
// credential binding, the bound IP, and that the agent still exists. It
// returns nothing while the store is degraded.
//
// The ACL lookup runs first, outside any store lock. The grant decision then
// runs entirely under the publish read-lock, which only blocks the instant a
// transition swaps in new state (never during file or audit I/O). Any revoke
// acknowledged before that point is therefore seen (review R1 G2).
func (s *Store) Match(c Caller, path, action string) MatchResult {
	return s.MatchRequest(c, path, action, "")
}

// MatchRequest restricts Match to the given approval before choosing among
// overlapping grants. An empty ID keeps the usual choice.
func (s *Store) MatchRequest(c Caller, path, action, requestID string) MatchResult {
	if c.Agent == "" || !s.exist(c.Agent) || c.AuthMethod == AuthSocket && !s.live(c.Origin, c.Agent, c.CredentialFP) {
		return MatchResult{}
	}
	s.pubMu.RLock()
	defer s.pubMu.RUnlock()
	if s.writeFailed != nil || s.quarantine != quarantineNone {
		return MatchResult{}
	}
	cur := s.cur
	now := s.now()
	var endedAt time.Time
	var reason string
	// When several active grants cover the path, prefer one that allows
	// plain delivery; otherwise the map's random order would make plain
	// reads succeed or fail at random (review P5 S2). Among those, prefer one
	// that costs no use, then the one that ends first.
	var best *Grant
	ended := func(g *Grant, end time.Time, why string) {
		if now.Sub(end) < EndedLookback && end.After(endedAt) {
			endedAt, reason = end, why
		}
	}
	for _, g := range cur.Grants {
		if requestID != "" && g.RequestID != requestID {
			continue
		}
		if g.Agent != c.Agent || !g.covers(path, action) || !c.Owns(g.AuthMethod, g.CredentialFP) {
			continue
		}
		switch g.State(now) {
		case GrantActive:
			switch {
			case !credentialMatches(g, c):
			case g.UsesLeft(path) == 0:
				// This path is spent though another of the grant's is not.
				ended(g, g.LastUsedAt, ReasonGrantUsedUp)
			case best == nil || betterMatch(g, best):
				best = g
			}
		case GrantUsed:
			ended(g, g.endedAt(), ReasonGrantUsedUp)
		case GrantRevoked:
			ended(g, g.endedAt(), ReasonGrantRevoked)
		case GrantExpired:
			ended(g, g.endedAt(), ReasonGrantExpired)
		}
	}
	if best != nil {
		v := s.grantView(best)
		return MatchResult{Grant: &v}
	}
	return MatchResult{Reason: reason}
}

// betterMatch reports whether Match should prefer grant a over b.
func betterMatch(a, b *Grant) bool {
	if a.SealedOnly != b.SealedOnly {
		return !a.SealedOnly
	}
	if (a.MaxUses == 0) != (b.MaxUses == 0) {
		return a.MaxUses == 0
	}
	if !a.ExpiresAt.Equal(b.ExpiresAt) {
		return a.ExpiresAt.Before(b.ExpiresAt)
	}
	return a.ID < b.ID
}

// credentialMatches applies the plan's credential binding table.
func credentialMatches(g *Grant, c Caller) bool {
	if c.AuthMethod != g.AuthMethod {
		return false
	}
	if g.BoundSourceIP != "" && c.SourceIP != g.BoundSourceIP {
		return false
	}
	switch g.AuthMethod {
	case AuthSocket:
		return SocketMayAsk(g.Action) && c.Owns(g.AuthMethod, g.CredentialFP)
	case AuthBearer:
		return g.CredentialFP != "" && (g.IssueFP == "" || c.IssueFP == g.IssueFP) &&
			subtle.ConstantTimeCompare([]byte(c.CredentialFP), []byte(g.CredentialFP)) == 1
	}
	return false
}

// RecordUse notes that a grant with no use limit just authorized an access
// (Spend does it for the limited ones). Counts are kept in
// memory and saved by the next Tick, so a crash can lose a few seconds of
// them; the audit log is the authoritative record.
func (s *Store) RecordUse(grantID string) {
	now := s.now()
	s.usageMu.Lock()
	d := s.usage[grantID]
	d.last, d.count = now, d.count+1
	s.usage[grantID] = d
	s.usageMu.Unlock()
}

// --- reads ------------------------------------------------------------------

// clone returns a caller-owned copy, showing a pending request past its
// window as expired (lazy expiry; Tick makes it durable).
func (r *Request) clone(now time.Time) Request {
	c := *r
	c.Paths = slices.Clone(r.Paths)
	c.GrantedPaths = slices.Clone(r.GrantedPaths)
	if c.Status == StatusPending && !now.Before(c.ExpiresAt) {
		c.Status = StatusExpired
	}
	return c
}

// grantView returns a caller-owned copy including not-yet-saved usage.
func (s *Store) grantView(g *Grant) Grant {
	c := *g
	c.Paths = slices.Clone(g.Paths)
	c.PathUses = maps.Clone(g.PathUses)
	s.usageMu.Lock()
	if d, ok := s.usage[g.ID]; ok {
		c.UseCount += d.count
		if d.last.After(c.LastUsedAt) {
			c.LastUsedAt = d.last
		}
	}
	s.usageMu.Unlock()
	return c
}

// GetRequest returns one request by ID. The API decides whether the caller
// may see it (agents only their own; 404 otherwise).
func (s *Store) GetRequest(id string) (Request, bool) {
	r, ok := s.snapshot().Requests[id]
	if !ok {
		return Request{}, false
	}
	return s.requestView(r, s.now()), true
}

// ListRequests returns requests, oldest first. agent "" means all agents;
// status "" means any status (expiry applied lazily).
func (s *Store) ListRequests(agent string, status Status) []Request {
	now := s.now()
	var out []Request
	for _, r := range s.snapshot().Requests {
		if agent != "" && r.Agent != agent {
			continue
		}
		c := s.requestView(r, now)
		if status != "" && c.Status != status {
			continue
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return byAge(out[i].CreatedAt, out[j].CreatedAt, out[i].ID, out[j].ID) })
	return out
}

// GetGrant returns one grant by ID (copy). Use Grant.State for its status.
func (s *Store) GetGrant(id string) (Grant, bool) {
	g, ok := s.snapshot().Grants[id]
	if !ok {
		return Grant{}, false
	}
	return s.currentGrant(g), true
}

// ListGrants returns grants, oldest first. agent "" means all agents; only
// active grants unless includeInactive.
func (s *Store) ListGrants(agent string, includeInactive bool) []Grant {
	now := s.now()
	var out []Grant
	for _, g := range s.snapshot().Grants {
		if agent != "" && g.Agent != agent {
			continue
		}
		v := s.currentGrant(g)
		if !includeInactive && v.State(now) != GrantActive {
			continue
		}
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return byAge(out[i].CreatedAt, out[j].CreatedAt, out[i].ID, out[j].ID) })
	return out
}

// byAge orders oldest first, ties broken by ID so lists are deterministic.
func byAge(ti, tj time.Time, idi, idj string) bool {
	if !ti.Equal(tj) {
		return ti.Before(tj)
	}
	return idi < idj
}

// --- cleanup ----------------------------------------------------------------

// Tick is the 30s cleanup step: persist expiry of pending requests and grants
// (queuing their audit events), prune records past retention, save use
// counts, retry a failed save (which ends write-degraded mode), and retry
// audit events still in audit_pending. Enforcement never waits for Tick;
// Match checks the clock itself.
func (s *Store) Tick() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.writesRefused() {
		return
	}
	now := s.now()
	cur := s.snapshot()
	next := cur.clone()
	changed := false

	for id, r := range cur.Requests {
		gone := r.Status == StatusPending && s.socketCurrent != nil && s.socketEnded(r)
		if r.Status == StatusPending && (!now.Before(r.ExpiresAt) || gone) {
			nr := *r
			nr.Status = StatusExpired
			next.Requests[id] = &nr
			ev := s.newEvent(EventRequestExpired, PhaseCommitted, r.Agent, "system", "")
			ev.RequestID, ev.Paths, ev.Action = r.ID, r.Paths, r.Action
			if gone {
				ev.Detail = map[string]string{"cause": "socket_changed"}
				nr.DecidedAt, nr.Note = now, socketExpiryNote
			}
			next.AuditPending = append(next.AuditPending, ev)
			changed = true
		}
	}
	for id, g := range cur.Grants {
		gone := g.State(now) == GrantActive && s.socketCurrent != nil && s.grantEnded(g)
		if gone || g.State(now) == GrantExpired && !g.ExpiryRecorded {
			ng := *g
			ng.ExpiryRecorded = true
			next.Grants[id] = &ng
			ev := s.newEvent(EventGrantExpired, PhaseCommitted, g.Agent, "system", "")
			ev.RequestID, ev.GrantID, ev.Paths, ev.Action = g.RequestID, g.ID, g.Paths, g.Action
			if gone {
				ev.Detail = map[string]string{"cause": "socket_changed"}
				ng.ExpiresAt = now
			}
			next.AuditPending = append(next.AuditPending, ev)
			changed = true
		}
	}
	for id, n := range s.otherKeys {
		if !n.attempted {
			if s.appendAudit(derive(n.event, opOtherKey, PhaseAttempt)) != nil {
				continue
			}
			n.attempted = true
			s.otherKeys[id] = n
		}
		if n.mark(next, id) {
			next.AuditPending = append(next.AuditPending, n.event)
			changed = true
		}
	}
	if s.prune(next, now) {
		changed = true
	}

	s.usageMu.Lock()
	taken := s.usage
	s.usage = map[string]usageDelta{}
	s.usageMu.Unlock()
	for id, d := range taken {
		if g, ok := next.Grants[id]; ok {
			ng := *g
			ng.UseCount += d.count
			if d.last.After(ng.LastUsedAt) {
				ng.LastUsedAt = d.last
			}
			next.Grants[id] = &ng
			changed = true
		}
	}

	if changed || s.auditDirty || s.degradedByWrite() {
		if err := s.save(next); err != nil {
			s.logf("ERROR: grant store: saving %s failed: %v", s.opts.Path, err)
			s.usageMu.Lock()
			for id, d := range taken {
				m := s.usage[id]
				m.count += d.count
				if d.last.After(m.last) {
					m.last = d.last
				}
				s.usage[id] = m
			}
			s.usageMu.Unlock()
			if errors.Is(err, fsutil.ErrDirSyncFailed) || s.degradedByWrite() {
				s.setWriteFailed(err)
			}
		} else {
			s.publish(next)
			s.setWriteFailed(nil)
			s.auditDirty = false
			s.dropSavedNotes()
		}
	} else {
		s.dropSavedNotes()
	}
	// Emits what is durable on disk; skipped while memory is ahead of disk.
	s.flushAudit()
}

// prune drops records past retention from next. Returns whether it removed any.
func (s *Store) prune(next *state, now time.Time) bool {
	removed := false
	for id, g := range next.Grants {
		if g.State(now) != GrantActive && !now.Before(g.endedAt().Add(Retention)) {
			delete(next.Grants, id)
			removed = true
		}
	}
	for id, r := range next.Requests {
		if r.Status == StatusPending {
			continue
		}
		end := r.DecidedAt
		if r.Status == StatusExpired && end.IsZero() {
			end = r.ExpiresAt
		}
		if g, ok := next.Grants[r.GrantID]; ok {
			end = g.endedAt()
			if g.State(now) == GrantActive {
				continue
			}
		}
		if !now.Before(end.Add(Retention)) {
			delete(next.Requests, id)
			removed = true
		}
	}
	return removed
}

// Run calls Tick every interval until ctx is done. The API starts it once.
func (s *Store) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.Tick()
		}
	}
}
