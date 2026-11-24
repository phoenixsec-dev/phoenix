package grant

// EndTokenGrants is for taking an agent's token away. Under the store lock it
// durably revokes the agent's active grants, then calls remove. If the revoke
// cannot be saved, remove is not called (the grants are dead in memory all the
// same). Pending requests stay: approving one is refused once the token that
// asked is gone. remove must not call back into the Store.
func (s *Store) EndTokenGrants(agent, by, ip string, labels Labels, remove func() error) error {
	if agent == "" || by == "" {
		return newErr(CodeInvalidRequest, "agent and actor are required")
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
		if g.Agent != agent || g.State(now) != GrantActive {
			continue
		}
		ng := *g
		ng.RevokedAt, ng.RevokedBy = now, by
		next.Grants[id] = &ng
		ev := s.newEvent(EventGrantRevoked, PhaseCommitted, agent, by, ip).by(labels)
		ev.RequestID, ev.GrantID, ev.Paths, ev.Action = g.RequestID, g.ID, g.Paths, g.Action
		ev.Detail = map[string]string{"cause": "token_removed"}
		events = append(events, ev)
	}
	// Also save when an earlier revoke is not on disk yet.
	if len(events) > 0 || s.degradedByWrite() {
		attempt := s.newEvent(EventGrantRevoked, PhaseCommitted, agent, by, ip).by(labels)
		attempt.Detail = map[string]string{"cause": "token_removed"}
		if err := s.commitRevoke(next, opRevoke, attempt, events); err != nil {
			return err
		}
	}
	return remove()
}
