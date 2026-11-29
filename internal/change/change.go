// Package change keeps the record of live permission and policy changes:
// the changes that were applied (so one can be undone) and the changes agents
// asked for that wait for a person to approve them.
//
// It saves to one file, changes.json next to the ACL file, written atomically.
// It holds no token and no secret: only rules, names and file checksums. The
// API layer (internal/api) decides who may do what and applies the changes;
// this package only remembers them.
package change

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/phoenixsec/phoenix/internal/fsutil"
)

// Kind is what a change changes.
type Kind string

const (
	// Permissions: Target is an identity, Before/After its rules (the ones
	// not made by an "always" answer), as a JSON list.
	Permissions Kind = "permissions"
	// Policy: Target is a path pattern, Before/After its rule, or null.
	Policy Kind = "policy"
	// ReloadACL and ReloadPolicy: a hand-edited file was loaded. Before and
	// After are the file's checksums (JSON strings). They can't be undone.
	ReloadACL    Kind = "reload_acl"
	ReloadPolicy Kind = "reload_policy"
)

// Proposal is one change, worked out: what it is against and what it makes.
type Proposal struct {
	Kind    Kind            `json:"kind"`
	Target  string          `json:"target"`
	Before  json.RawMessage `json:"before"`
	After   json.RawMessage `json:"after"`
	Summary string          `json:"summary"` // in words, for people
}

// Change is a proposal that was applied.
type Change struct {
	ID string `json:"id"`
	Proposal
	By  string    `json:"by"` // the identity that made it, or asked for it
	IP  string    `json:"ip,omitempty"`
	At  time.Time `json:"at"`
	How string    `json:"how"` // HowLive, HowApproved
	// Set when a person approved the request it came from.
	RequestID  string `json:"request_id,omitempty"`
	ApprovedBy string `json:"approved_by,omitempty"`
	UndoOf     string `json:"undo_of,omitempty"` // the change this one undid
}

// How a change came to be applied.
const (
	HowLive     = "live"
	HowApproved = "approved"
)

// Status is a request's state: pending, then approved, denied, expired or
// failed (approved, but it could no longer be applied).
type Status string

const (
	Pending  Status = "pending"
	Approved Status = "approved"
	Denied   Status = "denied"
	Expired  Status = "expired"
	Failed   Status = "failed"
)

// Request is a change an agent asked for.
type Request struct {
	ID string `json:"id"`
	Proposal
	Agent     string    `json:"agent"`
	IP        string    `json:"ip,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	UndoOf    string    `json:"undo_of,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Status    Status    `json:"status"`
	DecidedBy string    `json:"decided_by,omitempty"`
	DeciderIP string    `json:"decider_ip,omitempty"`
	DecidedAt time.Time `json:"decided_at,omitzero"`
	Note      string    `json:"note,omitempty"`
	ChangeID  string    `json:"change_id,omitempty"`
}

// Limits.
const (
	RequestTTL         = 24 * time.Hour      // how long a request waits for a person
	MaxPendingPerAgent = 5                   // waiting requests one agent may have
	MaxPendingTotal    = 50                  // waiting requests in all
	MaxHistory         = 500                 // applied changes kept for undo
	Retention          = 30 * 24 * time.Hour // answered requests kept this long
)

var (
	ErrTooMany    = errors.New("too many change requests are waiting; ask a person to answer them first")
	ErrNotFound   = errors.New("no such change request")
	ErrNotPending = errors.New("this change request was already answered or has expired")
)

// fileVersion is the layout of changes.json.
const fileVersion = 1

type file struct {
	Version  int        `json:"version"`
	Requests []*Request `json:"requests"`
	Changes  []*Change  `json:"changes"`
}

// Store is the change record. All methods are safe for concurrent use.
type Store struct {
	path string
	// writeFile saves the file; tests replace it to fail.
	writeFile func(path string, data []byte, perm os.FileMode) error

	mu       sync.Mutex
	requests []*Request // oldest first
	changes  []*Change  // oldest first
	dirty    bool       // the last save failed; RetrySaves tries again
	now      func() time.Time
}

// Open reads the record at path. A missing file is an empty record. A file
// that can't be read is an error: the server refuses to start rather than
// forget what is waiting and what can be undone.
func Open(path string) (*Store, error) {
	s := &Store{path: fsutil.RealPath(path), writeFile: fsutil.WriteFileAtomicStrict, now: time.Now}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	var f file
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("%s is damaged (%v); move it away to start with an empty change record", path, err)
	}
	if f.Version != fileVersion {
		return nil, fmt.Errorf("%s was written by another version of Phoenix (layout %d); update Phoenix", path, f.Version)
	}
	s.requests, s.changes = f.Requests, f.Changes
	return s, nil
}

// newID returns prefix and 32 random hex digits.
func newID(prefix string) string {
	b := make([]byte, 16)
	_, _ = rand.Read(b) // never fails on Go 1.24+
	return prefix + hex.EncodeToString(b)
}

// saveLocked writes the record. Caller holds the mutex.
func (s *Store) saveLocked() error {
	if s.path == "" {
		return nil
	}
	data, err := json.MarshalIndent(file{Version: fileVersion, Requests: s.requests, Changes: s.changes}, "", "  ")
	if err != nil {
		return err
	}
	s.dirty = true
	if err := s.writeFile(s.path, append(data, '\n'), 0600); err != nil && !errors.Is(err, fsutil.ErrDirSyncFailed) {
		return fmt.Errorf("saving the change record: %w", err)
	}
	s.dirty = false
	return nil
}

// Ask records a change an agent asked for. Nothing is recorded on an error.
func (s *Store) Ask(p Proposal, agent, ip, reason, undoOf string) (Request, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked()
	mine, all := 0, 0
	for _, r := range s.requests {
		if r.Status == Pending {
			all++
			if r.Agent == agent {
				mine++
			}
		}
	}
	if mine >= MaxPendingPerAgent || all >= MaxPendingTotal {
		return Request{}, ErrTooMany
	}
	now := s.now().UTC()
	r := &Request{ID: newID("chr_"), Proposal: p, Agent: agent, IP: ip, Reason: reason, UndoOf: undoOf,
		CreatedAt: now, ExpiresAt: now.Add(RequestTTL), Status: Pending}
	s.requests = append(s.requests, r)
	if err := s.saveLocked(); err != nil {
		s.requests = s.requests[:len(s.requests)-1]
		return Request{}, err
	}
	return *r, nil
}

// Get returns a request by id.
func (s *Store) Get(id string) (Request, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked()
	for _, r := range s.requests {
		if r.ID == id {
			return *r, true
		}
	}
	return Request{}, false
}

// Requests lists requests, newest first: all when agent is "", else that
// agent's; only pending ones when pendingOnly.
func (s *Store) Requests(agent string, pendingOnly bool) []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked()
	var out []Request
	for i := len(s.requests) - 1; i >= 0; i-- {
		r := s.requests[i]
		if (agent == "" || r.Agent == agent) && (!pendingOnly || r.Status == Pending) {
			out = append(out, *r)
		}
	}
	return out
}

// Decision is how a person answered a request.
type Decision struct {
	Status   Status // Approved, Denied or Failed
	By, IP   string
	Note     string
	ChangeID string // the change an approval applied
}

// Decide closes a pending request. On a save error the answer stands (it is in
// force here, and saved later by RetrySaves): an approved change is applied
// already, and a request must never be approved twice.
func (s *Store) Decide(id string, d Decision) (Request, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked()
	i := slices.IndexFunc(s.requests, func(r *Request) bool { return r.ID == id })
	if i < 0 {
		return Request{}, ErrNotFound
	}
	r := s.requests[i]
	if r.Status != Pending {
		return *r, ErrNotPending
	}
	r.Status, r.DecidedBy, r.DeciderIP, r.Note, r.ChangeID = d.Status, d.By, d.IP, d.Note, d.ChangeID
	r.DecidedAt = s.now().UTC()
	err := s.saveLocked()
	return *r, err
}

// Record adds an applied change and returns it with its id and time. On a save
// error the change is still remembered (and saved later): it was applied.
func (s *Store) Record(c Change) (Change, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c.ID, c.At = newID("chg_"), s.now().UTC()
	s.changes = append(s.changes, &c)
	if n := len(s.changes) - MaxHistory; n > 0 {
		s.changes = slices.Delete(s.changes, 0, n)
	}
	return c, s.saveLocked()
}

// Find returns an applied change by id.
func (s *Store) Find(id string) (Change, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.changes {
		if c.ID == id {
			return *c, true
		}
	}
	return Change{}, false
}

// After returns the changes made after the one with id that touch the same
// thing, oldest first. Reloads of the same file count.
func (s *Store) After(id string) []Change {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := slices.IndexFunc(s.changes, func(c *Change) bool { return c.ID == id })
	if i < 0 {
		return nil
	}
	base := s.changes[i]
	reload := ReloadACL
	if base.Kind == Policy {
		reload = ReloadPolicy
	}
	var out []Change
	for _, c := range s.changes[i+1:] {
		if (c.Kind == base.Kind && c.Target == base.Target) || c.Kind == reload {
			out = append(out, *c)
		}
	}
	return out
}

// History returns the newest applied changes first, at most n.
func (s *Store) History(n int) []Change {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Change
	for i := len(s.changes) - 1; i >= 0 && len(out) < n; i-- {
		out = append(out, *s.changes[i])
	}
	return out
}

// expireLocked closes requests nobody answered in time and drops answered
// ones past Retention. It saves only when something changed; a failed save is
// retried by RetrySaves. Caller holds the mutex.
func (s *Store) expireLocked() {
	now := s.now()
	changed := false
	kept := s.requests[:0]
	for _, r := range s.requests {
		if r.Status == Pending && !now.Before(r.ExpiresAt) {
			r.Status, r.DecidedAt, r.Note = Expired, r.ExpiresAt, "nobody answered in time"
			changed = true
		}
		if r.Status != Pending && now.Sub(r.DecidedAt) > Retention {
			changed = true
			continue
		}
		kept = append(kept, r)
	}
	s.requests = kept
	if changed {
		if err := s.saveLocked(); err != nil {
			log.Printf("WARNING: %v; will retry", err)
		}
	}
}

// RetrySaves saves again, every interval until ctx ends, what could not be
// saved, and closes requests that ran out of time.
func (s *Store) RetrySaves(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.mu.Lock()
			s.expireLocked()
			if s.dirty {
				if err := s.saveLocked(); err != nil {
					log.Printf("WARNING: %v; will retry", err)
				}
			}
			s.mu.Unlock()
		}
	}
}
