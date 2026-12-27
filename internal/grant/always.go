package grant

import (
	"errors"
	"slices"
	"time"
)

// Two things an answer can add to the agent's own record in the access list:
// "always" puts read access to the exact paths asked for there, and any yes to a
// request that brings a seal key registers that key. Two files change, the
// access list and grants.json, so the order matters:
//
//  1. the audit attempt line; failure changes nothing
//  2. staged on the access list: rules nobody can read through, a key nobody
//     can use
//  3. grants.json: request approved (and the grant, when it is not "always")
//  4. what was staged becomes real
//
// So nothing is usable before the answer is saved, and what is live always has
// a saved answer behind it. If the server dies after 3, or 4 cannot be saved,
// the next start does 4. If 3 never happened, the next start throws what was
// staged away. Nothing ever becomes live but what was staged, so access a human
// removed cannot come back.

// AlwaysRules is the agents' access list, as far as answers need it.
// internal/api adapts *acl.ACL. Called under the store's lock; it must not
// call back into the Store.
type AlwaysRules interface {
	// Stage writes inactive rules for r.Agent on exactly paths (none unless the
	// answer is "always") and r.SealKey, not yet usable, when the agent has no
	// key. It fails with CREDENTIAL_CHANGED unless the agent's token is still
	// the one that asked, and with SEAL_KEY_EXISTS when it has another key.
	Stage(r Request, by string, at time.Time, paths []string) error
	// Finish makes what the request staged real, with the same token check;
	// nothing staged = nil. Rules only for an "always", and only r.SealKey. An
	// error that is not a *Error means it took effect but could not be saved.
	Finish(r Request) error
	// Drop throws away what the request staged.
	Drop(requestID string) error
	// Staged lists the requests that have something staged.
	Staged() []string
}

// AlwaysInput is a human's "always" on a pending request.
type AlwaysInput struct {
	RequestID  string
	Approver   string
	ApproverIP string
	Paths      []string // nil = all requested paths; non-nil must be a non-empty subset
	Labels     Labels   // the approver's
	// OtherKeySeen: the human was shown that another key was refused.
	OtherKeySeen bool
}

// ApproveAlways answers a pending request with standing read access to its
// exact paths. Repeating the same answer returns the original result and adds
// nothing, even when the access was removed since. Logins have no "always".
func (s *Store) ApproveAlways(in AlwaysInput) (Request, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, paths, err := s.approvable(in.RequestID, in.Approver, in.Paths)
	if err != nil {
		return Request{}, err
	}
	if s.opts.Always == nil || r.AuthMethod == AuthSocket || r.Action != ActionReadValue {
		return Request{}, newErr(CodeAlwaysNotAllowed, "this request cannot be allowed always")
	}
	now := s.now()
	if r.Status == StatusApproved && r.Always && slices.Equal(r.GrantedPaths, paths) {
		return r.clone(now), nil
	}
	if st := r.clone(now).Status; st != StatusPending {
		return Request{}, newErr(CodeNotPending, "request is %s", st)
	}
	if !s.exist(r.Agent) {
		return Request{}, newErr(CodeUnknownAgent, "requesting agent no longer exists")
	}
	if err := s.otherKeyShown(r, in.OtherKeySeen); err != nil {
		return Request{}, err
	}

	nr := *r
	nr.Status, nr.DecidedBy, nr.DeciderIP, nr.DecidedAt = StatusApproved, in.Approver, in.ApproverIP, now
	nr.Always, nr.GrantedPaths = true, paths
	ev := s.newEvent(EventRequestApproved, PhaseCommitted, r.Agent, in.Approver, in.ApproverIP).by(in.Labels)
	ev.RequestID, ev.Paths, ev.Action = r.ID, paths, r.Action
	ev.Detail = map[string]string{"always": "true"}
	next := s.snapshot().clone()
	next.Requests[r.ID] = &nr
	if err := s.commitStaged(next, &nr, ev, paths); err != nil {
		return Request{}, err
	}
	return nr.clone(now), nil
}

// commitStaged saves an answer (nr, already in next) that adds to the agent's
// record: rules on paths, the key the request brings, or both. Steps 1 to 4
// above.
func (s *Store) commitStaged(next *state, nr *Request, ev Event, paths []string) error {
	if nr.SealKey != "" {
		ev.Detail["seal_public_key"] = nr.SealKey
	}
	if err := s.auditAttempt(opApprove, ev); err != nil {
		return err
	}
	if err := s.opts.Always.Stage(nr.clone(nr.DecidedAt), nr.DecidedBy, nr.DecidedAt, paths); err != nil {
		s.appendFailed(ev, opApprove, err)
		var ge *Error
		if errors.As(err, &ge) {
			return ge
		}
		s.dropStaged(nr.ID) // it may be in the file, though not safely
		return &Error{Code: CodeACLWriteFailed, Msg: "could not save the agent's access list; nothing changed", Err: err}
	}
	if err := s.commitAudited(next, opApprove, ev); err != nil {
		s.dropStaged(nr.ID)
		return err
	}
	s.finishStaged(nr)
	return nil
}

// finishStaged switches on what an approved request staged. When that is
// refused (the token was replaced since), nothing is left waiting.
func (s *Store) finishStaged(r *Request) {
	var ge *Error
	if err := s.opts.Always.Finish(r.clone(s.now())); errors.As(err, &ge) {
		s.logf("WARNING: grant store: not finishing what request %s was given: %v", r.ID, err)
		s.dropStaged(r.ID)
	} else if err != nil {
		s.logf("ERROR: grant store: request %s was approved, but saving what it was given failed (the next start saves it): %v", r.ID, err)
	}
}

// dropStaged throws away what a request staged. A failure is only logged: it
// allows nothing, and the next start drops it.
func (s *Store) dropStaged(requestID string) {
	if err := s.opts.Always.Drop(requestID); err != nil {
		s.logf("WARNING: grant store: dropping staged access of %s: %v", requestID, err)
	}
}

// reconcileAlways runs once at Open and settles what the last run left staged:
// finished when its request was approved, thrown away otherwise (never answered,
// answered no, or not known). Finish takes only what that answer gave.
func (s *Store) reconcileAlways() {
	if s.opts.Always == nil {
		return
	}
	for _, id := range s.opts.Always.Staged() {
		if r, ok := s.cur.Requests[id]; ok && r.Status == StatusApproved && (r.Always || r.SealKey != "") {
			s.finishStaged(r)
		} else {
			s.dropStaged(id)
		}
	}
}
