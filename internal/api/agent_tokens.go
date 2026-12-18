package api

import (
	"errors"
	"log"
	"net/http"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/phoenixsec/phoenix/internal/acl"
	"github.com/phoenixsec/phoenix/internal/audit"
	"github.com/phoenixsec/phoenix/internal/fsutil"
	"github.com/phoenixsec/phoenix/internal/grant"
	"github.com/phoenixsec/phoenix/internal/session"
)

// Taking an identity's token away and giving it one. The name is in the body,
// not the address: identity names may contain a slash, and DELETE
// /v1/agents/<name> takes the rest of the address as the name.

// agentTokenRoutes registers them.
func (s *Server) agentTokenRoutes() {
	s.mux.HandleFunc("POST /v1/agent-tokens/remove", s.handleAgentTokenRemove)
	s.mux.HandleFunc("POST /v1/agent-tokens/set", s.handleAgentTokenSet)
}

// agentTokenAuth authenticates both routes and decodes the body. It returns
// who asked, or nil after answering.
func (s *Server) agentTokenAuth(w http.ResponseWriter, r *http.Request, body any) *authInfo {
	w.Header().Set("Cache-Control", "no-store")
	info, err := s.authenticate(r)
	if err != nil {
		handleAuthError(w, err)
		return nil
	}
	if s.authorize(info, "agents", acl.ActionAdmin) != nil {
		jsonError(w, "access denied: admin required", http.StatusForbidden)
		return nil
	}
	if err := decodeStrict(http.MaxBytesReader(w, r.Body, 64<<10), body); err != nil {
		jsonError(w, "invalid request body", http.StatusBadRequest)
		return nil
	}
	return info
}

// allowAgentCredentialChange rechecks the login and admin right after the
// body, under changes.mu. Reserve even absent names in the raw config: a
// Settings switch can pause approval and later restore it to the same name.
// Check before ending any grants or sessions, or recording a forced change.
func (s *Server) allowAgentCredentialChange(w http.ResponseWriter, r *http.Request, info *authInfo, action, target string) bool {
	if s.writeLoginEnded(w, r, info) {
		return false
	}
	if s.authorize(info, "agents", acl.ActionAdmin) != nil {
		jsonError(w, "access denied: admin required", http.StatusForbidden)
		return false
	}
	if cfg := s.accessCfg.Load(); cfg != nil && slices.Contains(cfg.Approvers, target) {
		s.auditDenied(r, info, action, target, clientIP(r), "protected_approver")
		jsonError(w, "this name is reserved by access_requests.approvers. Ask the server operator to edit the ACL file and reload it", http.StatusForbidden)
		return false
	}
	return true
}

// alwaysStays is what taking a token away does not take away.
const alwaysStays = "Access a human answered with Always stays on this identity, and a socket mapped to it can still use it"

// handleAgentTokenRemove: POST /v1/agent-tokens/remove. The identity, its
// permissions and its sockets stay. Its sessions and grants end.
func (s *Server) handleAgentTokenRemove(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name string `json:"name"`
	}
	info := s.agentTokenAuth(w, r, &body)
	if info == nil {
		return
	}
	s.changes.mu.Lock()
	defer s.changes.mu.Unlock()
	if !s.allowAgentCredentialChange(w, r, info, "agent.token_removed", body.Name) {
		return
	}
	actor := info.Agent
	target, ip := body.Name, clientIP(r)
	if _, err := s.acl.GetAgent(target); err != nil {
		jsonError(w, "agent not found", http.StatusNotFound)
		return
	}
	if target == actor {
		jsonError(w, "cannot remove your own token", http.StatusBadRequest)
		return
	}
	resp := func(removed bool) {
		always := []string{}
		for _, rule := range s.acl.ListAlways() {
			if rule.Agent == target && !rule.Unsaved && !slices.Contains(always, rule.Path) {
				always = append(always, rule.Path)
			}
		}
		m := map[string]any{"status": "ok", "agent": target, "removed": removed, "always": always}
		if len(always) > 0 {
			m["note"] = alwaysStays
		}
		jsonOK(w, m)
	}
	if s.acl.TokenGone(target) {
		resp(false) // nothing to do, so nothing is touched
		return
	}
	had := false
	remove := func() error {
		return s.changeAgentCredential(r, actor, target, "token_removed", func() (err error) {
			had, err = s.acl.RemoveToken(target)
			return err
		})
	}
	var err error
	if s.grants != nil {
		err = s.grants.EndTokenGrants(target, actor, ip, grantLabels(callerFor(r, actor)), remove)
	} else {
		err = remove()
	}
	var ge *grant.Error
	switch {
	case errors.Is(err, acl.ErrAgentNotFound):
		jsonError(w, "agent not found", http.StatusNotFound)
		return
	case errors.As(err, &ge):
		writeGrantError(w, err)
		return
	case errors.Is(err, acl.ErrEditedOnDisk):
		s.auditLogDenied(r, actor, "agent.token_removed", target, ip, "edited_on_disk")
		jsonError(w, "not saved: "+acl.ErrEditedOnDisk.Error()+". Its grants were revoked. Which token works now is what the file says once it is loaded; then run this again.", http.StatusConflict)
		return
	case err != nil:
		s.tokenRemovalNotSaved(w, r, actor, target, err)
		return
	}
	if had {
		s.auditLogAllowed(r, actor, "agent.token_removed", target, ip)
	}
	resp(had)
}

// handleAgentTokenSet: POST /v1/agent-tokens/set gives an identity a token,
// replacing any it has. Nothing else about it changes.
func (s *Server) handleAgentTokenSet(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name  string `json:"name"`
		Token string `json:"token"`
	}
	info := s.agentTokenAuth(w, r, &body)
	if info == nil {
		return
	}
	s.changes.mu.Lock()
	defer s.changes.mu.Unlock()
	if !s.allowAgentCredentialChange(w, r, info, "agent.token_set", body.Name) {
		return
	}
	actor := info.Agent
	if msg := unusableToken(body.Token); msg != "" {
		jsonError(w, msg, http.StatusBadRequest)
		return
	}
	err := s.changeAgentCredential(r, actor, body.Name, "token_replaced", func() error {
		if body.Name == actor {
			return s.acl.SetOwnToken(body.Name, body.Token)
		}
		return s.acl.SetToken(body.Name, body.Token)
	})
	switch {
	case errors.Is(err, acl.ErrAgentNotFound):
		jsonError(w, "agent not found", http.StatusNotFound)
	case errors.Is(err, acl.ErrTokenInUse):
		jsonError(w, "another identity already has that token: give each identity its own", http.StatusConflict)
	case errors.Is(err, acl.ErrEditedOnDisk):
		s.auditDenied(r, info, "agent.token_set", body.Name, clientIP(r), "edited_on_disk")
		jsonError(w, "not saved: "+acl.ErrEditedOnDisk.Error()+". Which token works now is what the file says once it is loaded; then run this again.", http.StatusConflict)
	case err != nil:
		log.Printf("error saving agent.token_set of %q: %v", body.Name, err)
		s.auditDenied(r, info, "agent.token_set", body.Name, clientIP(r), "not_saved")
		msg := "this could not be saved: the old token no longer works and the new one is not in force. Free the disk and run this again; after a restart before that the last saved token may work again"
		if errors.Is(err, acl.ErrOwnNotSaved) {
			msg = "this could not be saved: your old token still works and the new one does not. Free the disk and run this again"
		}
		jsonError(w, msg, http.StatusInternalServerError)
	default:
		s.auditLogAllowed(r, actor, "agent.token_set", body.Name, clientIP(r))
		jsonOK(w, map[string]any{"status": "ok", "agent": body.Name})
	}
}

// unusableToken says why a token could never log in, or "". Setting one would
// only take the working token away.
func unusableToken(tok string) string {
	switch {
	case tok == "":
		return "token is required"
	case strings.HasPrefix(tok, session.TokenPrefix):
		return "a token cannot start with " + session.TokenPrefix + ": that is for role sessions"
	case strings.ContainsFunc(tok, unicode.IsControl), strings.HasSuffix(tok, " "), !utf8.ValidString(tok):
		return "a token cannot have control characters or end with a space: no request could carry it"
	}
	return ""
}

// tokenRemovalNotSaved answers and audits the removal of a token that was not
// saved for certain. The token is dead all the same.
func (s *Server) tokenRemovalNotSaved(w http.ResponseWriter, r *http.Request, actor, target string, err error) {
	const action = "agent.token_removed"
	log.Printf("error saving %s of %q: %v", action, target, err)
	reason, msg := "not_saved", "the old token no longer works, but that was not saved: after a restart the last saved token may work again. Fix the disk and run this again"
	if errors.Is(err, fsutil.ErrDirSyncFailed) {
		reason, msg = "saved_not_synced", "the change is in use and in the file, but the disk could not confirm it: after a power cut the old token may work again. Fix the disk and run this again"
	}
	s.logAudit(s.writeAudit(r, audit.Entry{
		Agent: actor, Action: action, Path: target, Status: "allowed", IP: clientIP(r), Reason: reason,
	}))
	jsonError(w, msg, http.StatusInternalServerError)
}

// joinSorted lists values for an audit line.
func joinSorted(v []string) string {
	v = slices.Clone(v)
	slices.Sort(v)
	return strings.Join(v, ",")
}
