package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"

	"github.com/phoenixsec/phoenix/internal/acl"
	"github.com/phoenixsec/phoenix/internal/audit"
	"github.com/phoenixsec/phoenix/internal/change"
	"github.com/phoenixsec/phoenix/internal/config"
	"github.com/phoenixsec/phoenix/internal/grant"
	"github.com/phoenixsec/phoenix/internal/policy"
	"github.com/phoenixsec/phoenix/internal/settings"
)

// Live permission and policy changes (docs/permission-changes.md).
//
// Who may change what is in the ACL, on two paths:
//
//	"agents"  admin: change any identity's permissions at once
//	          ask:   ask for such a change; a person approves it on the dashboard
//	"policy"  admin / ask: the same for the rules for secrets (policy file)
//
// Three things send a change by an admin to a person anyway: the Settings
// page's "Changes by agents apply at once" switched off; an agent giving
// itself more while permission_changes.self_widen is "ask" (the default) or
// the page switched that off; and nothing else. Every applied change is one
// audit line with before and after, kept in the change record so it can be
// undone, and pings the owner when permission alerts are on.

// changeState is what the server keeps for live changes.
type changeState struct {
	store *change.Store
	cfg   config.PermissionChangesConfig
	// mu makes check-and-apply one step for every change, approval and undo,
	// so two of them can't both pass the same "still as it was" check.
	mu sync.Mutex
}

// SetChanges installs the change record and the permission_changes settings.
// Without it, changes are refused as not set up.
func (s *Server) SetChanges(st *change.Store, cfg config.PermissionChangesConfig) {
	s.changes.store, s.changes.cfg = st, cfg
}

// changeRoutes adds the routes of live changes.
func (s *Server) changeRoutes() {
	s.mux.HandleFunc("GET /v1/agents/{name}/permissions", s.handleGetPermissions)
	s.mux.HandleFunc("POST /v1/agents/{name}/permissions", s.handleChangePermissions)
	s.mux.HandleFunc("GET /v1/policy/rules", s.handleGetPolicyRules)
	s.mux.HandleFunc("POST /v1/policy/rules", s.handleChangePolicyRule)
	s.mux.HandleFunc("GET /v1/changes", s.handleListChanges)
	s.mux.HandleFunc("GET /v1/changes/requests/{id}", s.handleChangeRequestStatus)
	s.mux.HandleFunc("POST /v1/changes/{id}/undo", s.handleUndoChange)
	s.mux.HandleFunc("POST /v1/reload", s.handleReload)
}

// rightPath is the ACL path holding the right to make a kind of change.
func rightPath(k change.Kind) string {
	if k == change.Policy || k == change.ReloadPolicy {
		return acl.PathPolicy
	}
	return acl.PathAgents
}

// auditAction is the audit action of a kind of change.
func auditAction(k change.Kind) string {
	switch k {
	case change.Policy:
		return "policy.change"
	case change.ReloadACL:
		return "acl.reload"
	case change.ReloadPolicy:
		return "policy.reload"
	}
	return "permissions.change"
}

// route says whether a change by info applies now (live) or waits for a
// person, and why it waits. ok is false when info may do neither.
func (s *Server) route(info *authInfo, k change.Kind, widensSelf bool) (live bool, why string, ok bool) {
	path := rightPath(k)
	admin := s.authorize(info, path, acl.ActionAdmin) == nil
	if !admin {
		if s.authorize(info, path, acl.ActionAsk) == nil {
			return false, fmt.Sprintf("you have ask, not admin, on %q", path), true
		}
		return false, "", false
	}
	switch {
	case s.switches.Off(settings.LiveChanges):
		return false, "every change by an agent waits for a person (Settings page: \"Changes by agents apply at once\" is off)", true
	case widensSelf && !s.changes.cfg.SelfWidenLive():
		return false, "it gives you more than you have, and permission_changes.self_widen is \"ask\"", true
	case widensSelf && s.switches.Off(settings.SelfWidenLive):
		return false, "it gives you more than you have (Settings page: \"Agents give themselves more at once\" is off)", true
	}
	return true, "", true
}

// changeAuth authenticates a caller of the change routes. Session tokens and
// machine sockets are refused, as on every admin route.
func (s *Server) changeAuth(w http.ResponseWriter, r *http.Request) (*authInfo, bool) {
	info, err := s.authenticate(r)
	if err != nil {
		handleAuthError(w, err)
		return nil, false
	}
	if s.changes.store == nil {
		jsonError(w, "live changes are not set up on this server", http.StatusServiceUnavailable)
		return nil, false
	}
	return info, true
}

// refuseNoRight answers a caller with neither admin nor ask, and audits it.
func (s *Server) refuseNoRight(w http.ResponseWriter, r *http.Request, info *authInfo, k change.Kind, target string) {
	path := rightPath(k)
	s.auditDenied(r, info, auditAction(k), target, clientIP(r), "acl")
	jsonError(w, fmt.Sprintf("access denied: changing this needs admin (at once) or ask (a person approves) on %q in your ACL", path), http.StatusForbidden)
}

// forceUpdateRefusal says why POST /v1/agents?force=true may not replace
// name's permissions now, or "". That route swaps the whole identity, so without
// this it would skip what a live change has to go through: "every change asks"
// on the Settings page, and an agent giving itself more.
func (s *Server) forceUpdateRefusal(info *authInfo, name string, perms []acl.Permission) string {
	editable, always, err := s.acl.Permissions(name)
	if err != nil {
		return "" // a new identity
	}
	cur := append(editable, always...)
	if acl.SamePermissions(cur, perms) {
		return ""
	}
	live, why, _ := s.route(info, change.Permissions, name == info.Agent && acl.Widens(cur, perms))
	if live {
		return ""
	}
	return "this would change " + name + "'s permissions, and that needs a person now: " + why +
		". Use phoenix agent permissions " + name + " set ... (it asks for you), and phoenix agent set-token to replace only the token"
}

// --- reading ------------------------------------------------------------------

// permissionsView is one identity's rules as the API shows them.
type permissionsView struct {
	Agent string `json:"agent"`
	// Permissions are the rules a change works on.
	Permissions []acl.Permission `json:"permissions"`
	// Always are rules from "always" answers; only the Requests page removes them.
	Always []acl.Permission `json:"always"`
}

// handleGetPermissions: GET /v1/agents/{name}/permissions. Your own always; any
// identity's with admin or ask on "agents".
func (s *Server) handleGetPermissions(w http.ResponseWriter, r *http.Request) {
	info, ok := s.changeAuth(w, r)
	if !ok {
		return
	}
	name := r.PathValue("name")
	if name != info.Agent && s.authorize(info, acl.PathAgents, acl.ActionAsk) != nil {
		jsonError(w, "access denied: reading another identity's permissions needs admin or ask on \"agents\"", http.StatusForbidden)
		return
	}
	editable, always, err := s.acl.Permissions(name)
	if errors.Is(err, acl.ErrAgentNotFound) {
		jsonError(w, "agent not found", http.StatusNotFound)
		return
	}
	jsonOK(w, permissionsView{Agent: name, Permissions: editable, Always: always})
}

// handleGetPolicyRules: GET /v1/policy/rules, with admin or ask on "policy".
func (s *Server) handleGetPolicyRules(w http.ResponseWriter, r *http.Request) {
	info, ok := s.changeAuth(w, r)
	if !ok {
		return
	}
	if s.authorize(info, acl.PathPolicy, acl.ActionAsk) != nil {
		jsonError(w, "access denied: reading the rules needs admin or ask on \"policy\"", http.StatusForbidden)
		return
	}
	rules, file := map[string]policy.Rule{}, ""
	if s.policy != nil {
		rules, file = s.policy.Rules(), s.policy.Path()
	}
	jsonOK(w, map[string]any{"rules": rules, "file": file})
}

// --- making a change ------------------------------------------------------------

// permissionsBody is POST /v1/agents/{name}/permissions.
type permissionsBody struct {
	Op          string           `json:"op"` // add, remove or set
	Permissions []acl.Permission `json:"permissions"`
	Reason      string           `json:"reason"`
}

// strictDecode reads a JSON body, refusing unknown fields so a typo is never
// taken as "nothing to change".
func strictDecode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	err := dec.Decode(v)
	if _, more := dec.Token(); err != nil || more != io.EOF {
		msg := "invalid request body"
		if err != nil {
			msg += ": " + err.Error()
		}
		jsonError(w, msg, http.StatusBadRequest)
		return false
	}
	return true
}

// applyOp works out an identity's rules after op.
func applyOp(before []acl.Permission, op string, given []acl.Permission) ([]acl.Permission, error) {
	after := make([]acl.Permission, 0, len(before)+len(given))
	for _, p := range before {
		after = append(after, acl.Permission{Path: p.Path, Actions: append([]acl.Action(nil), p.Actions...)})
	}
	switch op {
	case "set":
		return append([]acl.Permission{}, given...), nil
	case "add":
		for _, g := range given {
			i := indexPath(after, g.Path)
			if i < 0 {
				after = append(after, acl.Permission{Path: g.Path, Actions: append([]acl.Action(nil), g.Actions...)})
				continue
			}
			for _, a := range g.Actions {
				if !hasAct(after[i].Actions, a) {
					after[i].Actions = append(after[i].Actions, a)
				}
			}
		}
		return after, nil
	case "remove":
		for _, g := range given {
			if indexPath(after, g.Path) < 0 {
				return nil, fmt.Errorf("there is no rule on %q to remove from (always rules are removed on the Requests page)", g.Path)
			}
			kept := after[:0]
			for _, p := range after {
				if p.Path == g.Path {
					if len(g.Actions) == 0 {
						continue
					}
					var left []acl.Action
					for _, a := range p.Actions {
						if !hasAct(g.Actions, a) {
							left = append(left, a)
						}
					}
					if len(left) == 0 {
						continue
					}
					p.Actions = left
				}
				kept = append(kept, p)
			}
			after = kept
		}
		return after, nil
	}
	return nil, errors.New(`op must be "add", "remove" or "set"`)
}

func indexPath(perms []acl.Permission, path string) int {
	for i, p := range perms {
		if p.Path == path {
			return i
		}
	}
	return -1
}

func hasAct(list []acl.Action, a acl.Action) bool {
	for _, x := range list {
		if x == a {
			return true
		}
	}
	return false
}

// mustJSON encodes plain data.
func mustJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v) // rules and strings: cannot fail
	return b
}

// handleChangePermissions: POST /v1/agents/{name}/permissions with
// {"op": "add"|"remove"|"set", "permissions": [...], "reason": "..."}. 200
// when applied, 202 when it waits for a person.
func (s *Server) handleChangePermissions(w http.ResponseWriter, r *http.Request) {
	info, ok := s.changeAuth(w, r)
	if !ok {
		return
	}
	name := r.PathValue("name")
	var body permissionsBody
	if !strictDecode(w, r, &body) {
		return
	}
	if body.Op == "remove" {
		for _, p := range body.Permissions {
			if strings.TrimSpace(p.Path) == "" || p.Always != nil {
				jsonError(w, "remove takes rules with a path and, if only some actions go, those actions", http.StatusBadRequest)
				return
			}
		}
	} else if err := acl.ValidatePermissions(body.Permissions); err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	if len(body.Permissions) == 0 && body.Op != "set" {
		jsonError(w, "no rules given", http.StatusBadRequest)
		return
	}
	reason, err := grant.CleanText(body.Reason, grant.MaxReasonLen)
	if err != nil {
		jsonError(w, "reason: "+err.Error(), http.StatusBadRequest)
		return
	}

	s.changes.mu.Lock()
	defer s.changes.mu.Unlock()
	before, _, err := s.acl.Permissions(name)
	if errors.Is(err, acl.ErrAgentNotFound) {
		if _, _, ok := s.route(info, change.Permissions, false); !ok {
			s.refuseNoRight(w, r, info, change.Permissions, name)
			return
		}
		jsonError(w, "agent not found (new identities are made with phoenix agent create)", http.StatusNotFound)
		return
	}
	after, err := applyOp(before, body.Op, body.Permissions)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	if _, _, ok := s.route(info, change.Permissions, false); ok && acl.SamePermissions(before, after) {
		jsonOK(w, changeReply{Status: "unchanged", Message: "nothing to change: " + name + " has exactly that already"})
		return
	}
	p := change.Proposal{Kind: change.Permissions, Target: name, Before: mustJSON(before), After: mustJSON(after),
		Summary: name + ": " + acl.DescribePermissions(before, after)}
	s.propose(w, r, info, p, name == info.Agent && acl.Widens(before, after), reason, "")
}

// policyBody is POST /v1/policy/rules.
type policyBody struct {
	Op     string       `json:"op"` // set or remove
	Path   string       `json:"path"`
	Rule   *policy.Rule `json:"rule"`
	Reason string       `json:"reason"`
}

// handleChangePolicyRule: POST /v1/policy/rules with {"op": "set", "path":
// "app/*", "rule": {...}} or {"op": "remove", "path": "app/*"}.
func (s *Server) handleChangePolicyRule(w http.ResponseWriter, r *http.Request) {
	info, ok := s.changeAuth(w, r)
	if !ok {
		return
	}
	var body policyBody
	if !strictDecode(w, r, &body) {
		return
	}
	switch {
	case body.Op == "remove" && body.Rule != nil:
		jsonError(w, "remove takes only a path", http.StatusBadRequest)
		return
	case body.Op == "set" && body.Rule == nil:
		jsonError(w, "set needs a rule", http.StatusBadRequest)
		return
	case body.Op != "set" && body.Op != "remove":
		jsonError(w, `op must be "set" or "remove"`, http.StatusBadRequest)
		return
	}
	if err := policy.CheckChange(body.Path, body.Rule); err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	reason, err := grant.CleanText(body.Reason, grant.MaxReasonLen)
	if err != nil {
		jsonError(w, "reason: "+err.Error(), http.StatusBadRequest)
		return
	}
	if _, _, ok := s.route(info, change.Policy, false); !ok {
		s.refuseNoRight(w, r, info, change.Policy, body.Path)
		return
	}
	if s.policy == nil || s.policy.Path() == "" {
		jsonError(w, policy.ErrNoFile.Error(), http.StatusConflict)
		return
	}
	s.changes.mu.Lock()
	defer s.changes.mu.Unlock()
	before := s.policy.Rule(body.Path)
	if body.Op == "remove" && before == nil {
		jsonError(w, fmt.Sprintf("there is no rule on exactly %q to remove", body.Path), http.StatusBadRequest)
		return
	}
	if policy.SameRule(before, body.Rule) {
		jsonOK(w, changeReply{Status: "unchanged", Message: "nothing to change: the rule on " + body.Path + " is exactly that already"})
		return
	}
	p := change.Proposal{Kind: change.Policy, Target: body.Path, Before: mustJSON(before), After: mustJSON(body.Rule),
		Summary: policy.Describe(body.Path, before, body.Rule)}
	s.propose(w, r, info, p, false, reason, "")
}

// changeReply is the answer to a change: applied, or waiting for a person.
type changeReply struct {
	Status  string          `json:"status"` // applied, asked, unchanged
	Message string          `json:"message"`
	Change  *change.Change  `json:"change,omitempty"`
	Request *change.Request `json:"request,omitempty"`
	Warning string          `json:"warning,omitempty"`
}

// propose applies p now or files it for a person, as route says. Caller holds
// s.changes.mu.
func (s *Server) propose(w http.ResponseWriter, r *http.Request, info *authInfo, p change.Proposal, widensSelf bool, reason, undoOf string) {
	live, why, ok := s.route(info, p.Kind, widensSelf)
	if !ok {
		s.refuseNoRight(w, r, info, p.Kind, p.Target)
		return
	}
	if s.writeLoginEnded(w, r, info) {
		return
	}
	ip := clientIP(r)
	if !live {
		// Asking must not need a file that can be written: but a request
		// for a change that could not be applied anyway helps nobody.
		if err := s.precheck(p); err != nil {
			s.auditDenied(r, info, auditAction(p.Kind), p.Target, ip, changeReason(err))
			jsonError(w, err.Error(), changeStatus(err))
			return
		}
		rq, err := s.changes.store.Ask(p, info.Agent, ip, reason, undoOf)
		if err != nil {
			code := http.StatusInternalServerError
			if errors.Is(err, change.ErrTooMany) {
				code = http.StatusTooManyRequests
			}
			s.auditDenied(r, info, auditAction(p.Kind)+".ask", p.Target, ip, changeReason(err))
			jsonError(w, err.Error(), code)
			return
		}
		md := callerAuditMetadata(r)
		if md == nil {
			md = map[string]string{}
		}
		md["request_id"], md["summary"], md["before"], md["after"] = rq.ID, p.Summary, string(p.Before), string(p.After)
		if undoOf != "" {
			md["undo_of"] = undoOf
		}
		s.logAudit(s.writeAudit(r, audit.Entry{Agent: info.Agent, Action: auditAction(p.Kind) + ".ask", Path: p.Target, Status: "allowed", IP: ip, Reason: "waits_for_person", Metadata: md}))
		s.notifyChangeAsked(rq)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		json.NewEncoder(w).Encode(changeReply{Status: "asked", Request: &rq,
			Message: fmt.Sprintf("Waiting for a person to approve it on the dashboard's Requests page (%s). Why: %s. Check with: phoenix changes status %s", rq.ID, why, rq.ID)})
		return
	}
	c, warn, err := s.apply(r, p, info.Agent, ip, change.HowLive, "", "", undoOf)
	if err != nil {
		jsonError(w, err.Error(), changeStatus(err))
		return
	}
	msg := "Done, in force now. Undo with: phoenix changes undo " + c.ID
	if c.Kind == change.ReloadACL || c.Kind == change.ReloadPolicy {
		msg = "Loaded, in force now. A reload can't be undone: edit the file back and reload again."
	}
	jsonOK(w, changeReply{Status: "applied", Change: &c, Warning: warn, Message: msg})
}

// precheck refuses a change that could not be applied now: the thing changed
// already, or the file was edited by hand. Caller holds s.changes.mu.
func (s *Server) precheck(p change.Proposal) error {
	switch p.Kind {
	case change.Permissions:
		var before []acl.Permission
		_ = json.Unmarshal(p.Before, &before)
		cur, _, err := s.acl.Permissions(p.Target)
		if err != nil {
			return err
		}
		if !acl.SamePermissions(cur, before) {
			return acl.ErrChangedSince
		}
		return s.acl.EditedOnDisk()
	case change.Policy:
		if s.policy == nil {
			return policy.ErrNoFile
		}
		var before *policy.Rule
		_ = json.Unmarshal(p.Before, &before)
		if !policy.SameRule(s.policy.Rule(p.Target), before) {
			return policy.ErrChangedSince
		}
		return s.policy.EditedOnDisk()
	}
	return nil
}

// changeReason is the audit reason for a refused change.
func changeReason(err error) string {
	switch {
	case errors.Is(err, acl.ErrEditedOnDisk), errors.Is(err, policy.ErrEditedOnDisk):
		return "edited_on_disk"
	case errors.Is(err, acl.ErrChangedSince), errors.Is(err, policy.ErrChangedSince):
		return "changed_since"
	case errors.Is(err, acl.ErrLastManager):
		return "last_manager"
	case errors.Is(err, change.ErrTooMany):
		return "too_many_requests"
	case errors.Is(err, errAuditDown):
		return "audit_down"
	}
	var ns *acl.ErrNotSaved
	var ps *policy.ErrNotSaved
	if errors.As(err, &ns) || errors.As(err, &ps) {
		return "not_saved"
	}
	return "invalid"
}

// changeStatus is the HTTP status for a refused change.
func changeStatus(err error) int {
	switch changeReason(err) {
	case "edited_on_disk", "changed_since":
		return http.StatusConflict
	case "not_saved", "audit_down":
		return http.StatusInternalServerError
	case "too_many_requests":
		return http.StatusTooManyRequests
	}
	if errors.Is(err, acl.ErrAgentNotFound) {
		return http.StatusNotFound
	}
	if errors.Is(err, policy.ErrNoFile) {
		return http.StatusConflict
	}
	return http.StatusBadRequest
}

var errAuditDown = errors.New("the audit log can't be written, so nothing was changed")

// apply makes p in force, records it, logs it and pings the owner. by is who
// made the change (or asked for it); approvedBy and requestID are set when a
// person approved it. warn is set when it applied but something after did not
// work out. Caller holds s.changes.mu.
func (s *Server) apply(r *http.Request, p change.Proposal, by, ip, how, requestID, approvedBy, undoOf string) (c change.Change, warn string, err error) {
	action := auditAction(p.Kind)
	actor := by
	if approvedBy != "" {
		actor = approvedBy // the person whose tap applied it
	}
	md := callerAuditMetadata(r)
	if md == nil {
		md = map[string]string{}
	}
	md["summary"], md["how"] = p.Summary, how
	for k, v := range map[string]string{"request_id": requestID, "approved_by": approvedBy, "asked_by": by, "undo_of": undoOf} {
		if v != "" && (k != "asked_by" || approvedBy != "") {
			md[k] = v
		}
	}
	// No change goes unlogged: the attempt is written first.
	if err := s.writeAudit(r, audit.Entry{Agent: actor, Action: action + ".attempt", Path: p.Target, Status: "allowed", IP: ip, Metadata: md}); err != nil {
		log.Printf("ERROR: audit log write failed, %s of %s refused: %v", action, p.Target, err)
		return c, "", errAuditDown
	}
	inForceUnsaved := false
	switch p.Kind {
	case change.Permissions:
		var before, after []acl.Permission
		_ = json.Unmarshal(p.Before, &before)
		_ = json.Unmarshal(p.After, &after)
		err = s.acl.SetPermissions(p.Target, before, after)
	case change.Policy:
		var before, after *policy.Rule
		_ = json.Unmarshal(p.Before, &before)
		_ = json.Unmarshal(p.After, &after)
		if s.policy == nil {
			err = policy.ErrNoFile
		} else {
			err = s.policy.SetRule(p.Target, before, after)
		}
	case change.ReloadACL:
		var sum string
		_ = json.Unmarshal(p.After, &sum)
		var old, loaded *acl.ACLConfig
		if old, loaded, err = s.acl.Reload(sum); err == nil {
			p.Summary = "loaded the hand-edited access list: " + acl.DescribeReload(old, loaded)
		}
	case change.ReloadPolicy:
		var sum string
		_ = json.Unmarshal(p.After, &sum)
		var old, loaded map[string]policy.Rule
		if s.policy == nil {
			err = policy.ErrNoFile
		} else if old, loaded, err = s.policy.Reload(sum); err == nil {
			p.Summary = "loaded the hand-edited policy file: " + policy.DescribeReload(old, loaded)
		}
	default:
		err = fmt.Errorf("unknown kind of change %q", p.Kind)
	}
	var ns *acl.ErrNotSaved
	var ps *policy.ErrNotSaved
	if (errors.As(err, &ns) && ns.InForce) || (errors.As(err, &ps) && ps.InForce) {
		inForceUnsaved, warn = true, err.Error()
		err = nil
	}
	if err != nil {
		md["error"] = err.Error()
		s.logAudit(s.writeAudit(r, audit.Entry{Agent: actor, Action: action, Path: p.Target, Status: "denied", IP: ip, Reason: changeReason(err), Metadata: md}))
		return c, "", err
	}
	md["summary"] = p.Summary
	c, rerr := s.changes.store.Record(change.Change{Proposal: p, By: by, IP: ip, How: how, RequestID: requestID, ApprovedBy: approvedBy, UndoOf: undoOf})
	if rerr != nil {
		log.Printf("WARNING: change %s applied, but the change record could not be saved yet: %v", c.ID, rerr)
		warn = strings.TrimSpace(warn + " Applied, but the change record could not be saved yet; Phoenix keeps trying. Until then a restart forgets how to undo it.")
	}
	md["change_id"] = c.ID
	if p.Kind == change.Permissions || p.Kind == change.Policy {
		md["before"], md["after"] = string(p.Before), string(p.After)
	} else {
		md["file_sum"] = strings.Trim(string(p.After), `"`)
	}
	if inForceUnsaved {
		md["saved"] = "no"
	}
	if err := s.writeAudit(r, audit.Entry{Agent: actor, Action: action, Path: p.Target, Status: "allowed", IP: ip, Metadata: md}); err != nil {
		log.Printf("WARNING: audit log write failed for %s %s (%s): %v", action, c.ID, p.Summary, err)
	}
	s.notifyChangeApplied(c)
	return c, warn, nil
}

// --- the record: list, status, undo ---------------------------------------------

// handleListChanges: GET /v1/changes[?n=50]. Admins (admin or ask on agents or
// policy) see everything; anyone else only their own requests.
func (s *Server) handleListChanges(w http.ResponseWriter, r *http.Request) {
	info, ok := s.changeAuth(w, r)
	if !ok {
		return
	}
	all := s.authorize(info, acl.PathAgents, acl.ActionAsk) == nil || s.authorize(info, acl.PathPolicy, acl.ActionAsk) == nil
	n := 50
	fmt.Sscanf(r.URL.Query().Get("n"), "%d", &n)
	n = min(max(n, 1), change.MaxHistory)
	if !all {
		jsonOK(w, map[string]any{"changes": []change.Change{}, "requests": orEmpty(s.changes.store.Requests(info.Agent, false))})
		return
	}
	jsonOK(w, map[string]any{"changes": orEmpty(s.changes.store.History(n)), "requests": orEmpty(s.changes.store.Requests("", false))})
}

func orEmpty[T any](list []T) []T {
	if list == nil {
		return []T{}
	}
	return list
}

// handleChangeRequestStatus: GET /v1/changes/requests/{id}. The agent that
// asked, or anyone who may change that kind of thing.
func (s *Server) handleChangeRequestStatus(w http.ResponseWriter, r *http.Request) {
	info, ok := s.changeAuth(w, r)
	if !ok {
		return
	}
	rq, found := s.changes.store.Get(r.PathValue("id"))
	if !found || (rq.Agent != info.Agent && s.authorize(info, rightPath(rq.Kind), acl.ActionAsk) != nil) {
		jsonError(w, "no such change request", http.StatusNotFound)
		return
	}
	jsonOK(w, map[string]any{"request": rq})
}

// handleUndoChange: POST /v1/changes/{id}/undo[ {"reason": "..."}]. Undoing is
// itself a change: the same rights apply, and it may wait for a person.
func (s *Server) handleUndoChange(w http.ResponseWriter, r *http.Request) {
	info, ok := s.changeAuth(w, r)
	if !ok {
		return
	}
	var body struct {
		Reason string `json:"reason"`
	}
	if !decodeBody(w, r, &body, true) {
		return
	}
	reason, err := grant.CleanText(body.Reason, grant.MaxReasonLen)
	if err != nil {
		jsonError(w, "reason: "+err.Error(), http.StatusBadRequest)
		return
	}
	s.changes.mu.Lock()
	defer s.changes.mu.Unlock()
	id := r.PathValue("id")
	c, found := s.changes.store.Find(id)
	if !found {
		jsonError(w, "no such change (only the newest changes are kept for undo)", http.StatusNotFound)
		return
	}
	if _, _, ok := s.route(info, c.Kind, false); !ok {
		s.refuseNoRight(w, r, info, c.Kind, c.Target)
		return
	}
	if c.Kind == change.ReloadACL || c.Kind == change.ReloadPolicy {
		jsonError(w, "a reload can't be undone: edit the file back and run phoenix reload again", http.StatusBadRequest)
		return
	}
	undo := change.Proposal{Kind: c.Kind, Target: c.Target, Before: c.After, After: c.Before}
	widensSelf := false
	switch c.Kind {
	case change.Permissions:
		var before, after []acl.Permission
		_ = json.Unmarshal(undo.Before, &before)
		_ = json.Unmarshal(undo.After, &after)
		undo.Summary = c.Target + ": " + acl.DescribePermissions(before, after)
		widensSelf = c.Target == info.Agent && acl.Widens(before, after)
	case change.Policy:
		var before, after *policy.Rule
		_ = json.Unmarshal(undo.Before, &before)
		_ = json.Unmarshal(undo.After, &after)
		undo.Summary = policy.Describe(c.Target, before, after)
	}
	if err := s.precheck(undo); errors.Is(err, acl.ErrChangedSince) || errors.Is(err, policy.ErrChangedSince) {
		s.auditDenied(r, info, auditAction(c.Kind), c.Target, clientIP(r), "changed_since")
		jsonError(w, s.changedSinceText(c), http.StatusConflict)
		return
	}
	undo.Summary = "undo " + c.ID + ": " + undo.Summary
	s.propose(w, r, info, undo, widensSelf, reason, c.ID)
}

// changedSinceText says why a change can't be undone: what changed the same
// thing after it.
func (s *Server) changedSinceText(c change.Change) string {
	msg := fmt.Sprintf("%s can't be undone: %s changed since", c.ID, c.Target)
	later := s.changes.store.After(c.ID)
	if len(later) == 0 {
		return msg + ", by something other than a live change (a hand edit loaded before this version kept a record?). Change it directly instead."
	}
	for _, l := range later {
		if l.UndoOf == c.ID {
			return fmt.Sprintf("%s was already undone, by %s (%s at %s UTC).", c.ID, l.ID, l.By, l.At.UTC().Format("2006-01-02 15:04"))
		}
	}
	l := later[len(later)-1]
	return fmt.Sprintf("%s, by %s (%s at %s UTC: %s). Undo that first, or change it directly.", msg, l.ID, l.By, l.At.UTC().Format("2006-01-02 15:04"), l.Summary)
}

// --- reloading a hand-edited file -----------------------------------------------

// handleReload: POST /v1/reload {"file": "acl"|"policy"}. Loads a file edited
// by hand, after the checks a start runs. Needs admin (or ask, then a person
// approves) on "agents" for acl and "policy" for policy.
func (s *Server) handleReload(w http.ResponseWriter, r *http.Request) {
	info, ok := s.changeAuth(w, r)
	if !ok {
		return
	}
	var body struct {
		File   string `json:"file"`
		Reason string `json:"reason"`
	}
	if !strictDecode(w, r, &body) {
		return
	}
	reason, err := grant.CleanText(body.Reason, grant.MaxReasonLen)
	if err != nil {
		jsonError(w, "reason: "+err.Error(), http.StatusBadRequest)
		return
	}
	var p change.Proposal
	widensSelf := false
	switch body.File {
	case "acl":
		p.Kind = change.ReloadACL
	case "policy":
		p.Kind = change.ReloadPolicy
	default:
		jsonError(w, `file must be "acl" or "policy"`, http.StatusBadRequest)
		return
	}
	if _, _, ok := s.route(info, p.Kind, false); !ok {
		s.refuseNoRight(w, r, info, p.Kind, body.File)
		return
	}
	s.changes.mu.Lock()
	defer s.changes.mu.Unlock()
	switch p.Kind {
	case change.ReloadACL:
		loaded, sum, err := s.acl.ReadFileForReload()
		if err != nil {
			s.auditDenied(r, info, auditAction(p.Kind), body.File, clientIP(r), reloadReason(err))
			jsonError(w, err.Error(), reloadStatus(err))
			return
		}
		old := s.acl.Snapshot()
		p.Target, p.After, p.Summary = "acl", mustJSON(sum), "load the hand-edited access list: "+acl.DescribeReload(old, loaded)
		was, had := old.Agents[info.Agent]
		now, has := loaded.Agents[info.Agent]
		widensSelf = has && (!had || acl.Widens(was.Permissions, now.Permissions))
	case change.ReloadPolicy:
		if s.policy == nil {
			jsonError(w, policy.ErrNoFile.Error(), http.StatusConflict)
			return
		}
		rules, sum, err := s.policy.ReadFileForReload()
		if err != nil {
			s.auditDenied(r, info, auditAction(p.Kind), body.File, clientIP(r), reloadReason(err))
			jsonError(w, err.Error(), reloadStatus(err))
			return
		}
		p.Target, p.After, p.Summary = "policy", mustJSON(sum), "load the hand-edited policy file: "+policy.DescribeReload(s.policy.Rules(), rules)
	}
	p.Before = mustJSON(nil)
	s.propose(w, r, info, p, widensSelf, reason, "")
}

func reloadReason(err error) string {
	switch {
	case errors.Is(err, acl.ErrNothingToLoad), errors.Is(err, policy.ErrNothingToLoad):
		return "unchanged"
	case errors.Is(err, acl.ErrLastManager):
		return "last_manager"
	case errors.Is(err, acl.ErrNotSavedYet), errors.Is(err, policy.ErrNotSavedYet):
		return "not_saved"
	}
	return "invalid"
}

func reloadStatus(err error) int {
	switch reloadReason(err) {
	case "unchanged", "not_saved":
		return http.StatusConflict
	}
	return http.StatusBadRequest
}

// --- answering on the dashboard -------------------------------------------------

// PendingChanges lists the change requests waiting for a person, oldest first.
func (s *Server) PendingChanges() []change.Request {
	if s.changes.store == nil {
		return nil
	}
	list := s.changes.store.Requests("", true)
	for i, j := 0, len(list)-1; i < j; i, j = i+1, j-1 {
		list[i], list[j] = list[j], list[i]
	}
	return list
}

// RecentChangeRequests lists answered change requests, newest first, at most n.
func (s *Server) RecentChangeRequests(n int) []change.Request {
	if s.changes.store == nil {
		return nil
	}
	var out []change.Request
	for _, rq := range s.changes.store.Requests("", false) {
		if rq.Status != change.Pending && len(out) < n {
			out = append(out, rq)
		}
	}
	return out
}

// ApproveChange applies a waiting change request as a person approved it on
// the dashboard (by is "dashboard@<ip>"). A request that can no longer be
// applied is closed as failed and the error says why.
func (s *Server) ApproveChange(id, by, ip string) (change.Change, error) {
	if s.changes.store == nil {
		return change.Change{}, errors.New("live changes are not set up on this server")
	}
	s.changes.mu.Lock()
	defer s.changes.mu.Unlock()
	rq, ok := s.changes.store.Get(id)
	if !ok {
		return change.Change{}, change.ErrNotFound
	}
	if rq.Status != change.Pending {
		return change.Change{}, change.ErrNotPending
	}
	fail := func(err error) (change.Change, error) {
		if _, derr := s.changes.store.Decide(id, change.Decision{Status: change.Failed, By: by, IP: ip, Note: err.Error()}); derr != nil {
			log.Printf("WARNING: change request %s: %v", id, derr)
		}
		return change.Change{}, err
	}
	// The agent must still be there and still hold a right to ask.
	if s.acl.Authorize(rq.Agent, rightPath(rq.Kind), acl.ActionAsk) != nil {
		return fail(fmt.Errorf("%s no longer has the right to ask for this, so it was not applied", rq.Agent))
	}
	c, warn, err := s.apply(nil, rq.Proposal, rq.Agent, ip, change.HowApproved, rq.ID, by, rq.UndoOf)
	if err != nil {
		return fail(err)
	}
	if _, err := s.changes.store.Decide(id, change.Decision{Status: change.Approved, By: by, IP: ip, ChangeID: c.ID, Note: warn}); err != nil {
		log.Printf("WARNING: change request %s approved and applied, but not saved as answered yet: %v", id, err)
	}
	return c, nil
}

// DenyChange closes a waiting change request with No.
func (s *Server) DenyChange(id, by, ip, note string) (change.Request, error) {
	if s.changes.store == nil {
		return change.Request{}, errors.New("live changes are not set up on this server")
	}
	note, _ = grant.CleanText(note, grant.MaxReasonLen)
	s.changes.mu.Lock()
	defer s.changes.mu.Unlock()
	rq, err := s.changes.store.Decide(id, change.Decision{Status: change.Denied, By: by, IP: ip, Note: note})
	if err != nil && !errors.Is(err, change.ErrNotPending) && rq.ID != "" {
		log.Printf("WARNING: change request %s answered No, but not saved yet: %v", id, err)
		err = nil
	}
	if err == nil {
		s.logAudit(s.audit.Log(audit.Entry{Agent: by, Action: auditAction(rq.Kind) + ".denied", Path: rq.Target, Status: "allowed", IP: ip,
			Metadata: map[string]string{"request_id": id, "asked_by": rq.Agent, "summary": rq.Summary}}))
	}
	return rq, err
}

// --- pings -------------------------------------------------------------------------

// changeAlerts reports whether permission change alerts go out, and the
// settings to send them with.
func (s *Server) changeAlerts() (config.AccessRequestsSettings, bool) {
	cfg := s.accessSettings()
	return cfg, cfg.NotifyURL != "" && s.switches.On(settings.PermissionAlerts)
}

// notifyChangeApplied pings the owner about an applied change, in the
// background, when permission alerts are on.
func (s *Server) notifyChangeApplied(c change.Change) {
	cfg, on := s.changeAlerts()
	if !on {
		return
	}
	body := fmt.Sprintf("%s\nBy: %s (%s)\n", notifyText(c.Summary, 300), c.By, c.How)
	if c.ApprovedBy != "" {
		body += "Approved by: " + c.ApprovedBy + "\n"
	}
	body += "Undo: phoenix changes undo " + c.ID + "\n"
	s.sendChangePing(cfg, "Phoenix: permissions changed", "/dashboard/audit", body)
}

// notifyChangeAsked pings the owner about a change waiting for them, when
// permission alerts or request alerts are on.
func (s *Server) notifyChangeAsked(rq change.Request) {
	cfg, on := s.changeAlerts()
	if !on && (cfg.NotifyURL == "" || s.switches.Off(settings.RequestAlerts)) {
		return
	}
	body := fmt.Sprintf("%s asks: %s\n", rq.Agent, notifyText(rq.Summary, 300))
	s.sendChangePing(cfg, "Phoenix: permission change request", "/dashboard/requests", body)
}

// sendChangePing posts one alert in the background; a failure is only logged.
func (s *Server) sendChangePing(cfg config.AccessRequestsSettings, title, page, body string) {
	link := ""
	if cfg.NotifyDashboardURL != "" {
		link = strings.TrimRight(cfg.NotifyDashboardURL, "/") + page
		body += link + "\n"
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), s.notifyTimeout)
		defer cancel()
		if err := s.postNotify(ctx, cfg, title, "lock", link, body); err != nil {
			log.Printf("permission changes: alert failed: %v", err)
		}
	}()
}
