package grant

import "strings"

// EndTokenGrants is for taking an agent's token away. Under the store lock it
// durably revokes the agent's active bearer grants, then calls remove. If the revoke
// cannot be saved, remove is not called (the grants are dead in memory all the
// same). Pending requests stay: approving one is refused once the token that
// asked is gone. remove must not call back into the Store.
func (s *Store) EndTokenGrants(agent, by, ip string, labels Labels, remove func() error) error {
	if agent == "" {
		return newErr(CodeInvalidRequest, "agent and actor are required")
	}
	return s.EndTokensGrants([]string{agent}, by, ip, labels, remove)
}

// EndTokensGrants is EndTokenGrants for several agents at once: all their
// grants are revoked and remove runs under one hold of the store lock, so no
// grant for them can be approved in between. A reload of the access list uses
// it, with remove putting the new file in force.
func (s *Store) EndTokensGrants(agents []string, by, ip string, labels Labels, remove func() error) error {
	if by == "" {
		return newErr(CodeInvalidRequest, "agent and actor are required")
	}
	ending := map[string]bool{}
	for _, a := range agents {
		ending[a] = true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.writesRefused() {
		return newErr(CodeRequestsDegraded, "grant store is read-only; cannot revoke the agent's grants")
	}
	now := s.now()
	cur := s.snapshot()
	next := cur.clone()
	var events []Event
	for id, g := range cur.Grants {
		if g.AuthMethod == AuthSocket || !ending[g.Agent] || g.State(now) != GrantActive {
			continue
		}
		ng := *g
		ng.RevokedAt, ng.RevokedBy = now, by
		next.Grants[id] = &ng
		ev := s.newEvent(EventGrantRevoked, PhaseCommitted, g.Agent, by, ip).by(labels)
		ev.RequestID, ev.GrantID, ev.Paths, ev.Action = g.RequestID, g.ID, g.Paths, g.Action
		ev.Detail = map[string]string{"cause": "token_removed"}
		events = append(events, ev)
	}
	// Also save when an earlier revoke is not on disk yet.
	if len(events) > 0 || s.degradedByWrite() {
		attempt := s.newEvent(EventGrantRevoked, PhaseCommitted, strings.Join(agents, ","), by, ip).by(labels)
		attempt.Detail = map[string]string{"cause": "token_removed"}
		if err := s.commitRevoke(next, opRevoke, attempt, events); err != nil {
			return err
		}
	}
	return remove()
}
