package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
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
	"github.com/phoenixsec/phoenix/internal/webpush"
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

// ensureSerials saves a serial for every identity that has none (from v0.24.0
// and older), before a change or request is bound to one by it. Not needed to
// load a hand-edited file, which must work over the edit.
func (s *Server) ensureSerials(w http.ResponseWriter) bool {
	if err := s.acl.EnsureSerials(); err != nil {
		log.Printf("error saving identity serials: %v", err)
		code := http.StatusInternalServerError
		if errors.Is(err, acl.ErrEditedOnDisk) {
			code = http.StatusConflict
		}
		jsonError(w, "first the access list has to give every identity a serial, and that could not be saved: "+err.Error(), code)
		return false
	}
	return true
}

// refuseNoRight answers a caller with neither admin nor ask, and audits it.
func (s *Server) refuseNoRight(w http.ResponseWriter, r *http.Request, info *authInfo, k change.Kind, target string) {
	path := rightPath(k)
	s.auditDenied(r, info, auditAction(k), target, clientIP(r), "acl")
	jsonError(w, fmt.Sprintf("access denied: changing this needs admin (at once) or ask (a person approves) on %q in your ACL", path), http.StatusForbidden)
}

// forcedChange checks the permissions part of POST /v1/agents?force=true,
// which replaces an existing identity's token and rules in one go. It returns
// the permission change to log and record (nil when the rules stay the same or
// the identity is new), the condition the replacement must still meet under
// the ACL lock (see acl.ReplaceAgentIf), or why it is refused. The rules change
// only as a live change would: at once only where route says so, and never
// leaving nobody who can change permissions. Rules from Always answers are
// dropped, as --force always did; that counts as a rule change, recorded and
// logged. Caller holds s.changes.mu and the settings Hold.
func (s *Server) forcedChange(info *authInfo, name string, perms []acl.Permission) (p *change.Proposal, cond func(acl.Agent, *acl.ACLConfig) error, existed bool, refused string) {
	if perms == nil {
		perms = []acl.Permission{} // recorded as a list, never null
	}
	// A serial for an identity from v0.24.0 and older, to record the change
	// against. If it can't be saved, the save below fails the same way; an
	// unsaved serial only means an undo of this change is refused later.
	if err := s.acl.EnsureSerials(); err != nil {
		log.Printf("WARNING: identity serials not saved yet: %v", err)
	}
	editable, always, rawSerial, err := s.acl.PermissionsAndSerial(name)
	if err != nil {
		// A new identity, made by the create below. If one turns up under
		// the name meanwhile, it is not replaced unchecked.
		return nil, func(acl.Agent, *acl.ACLConfig) error {
			return fmt.Errorf("%w: %s was made by someone else meanwhile; run this again", acl.ErrChangedSince, name)
		}, false, ""
	}
	// --force replaces the whole list, so rules from Always answers go, as
	// they always did (that only takes access away). That is a change to the
	// rules too, recorded and logged; an undo brings back the editable rules,
	// not the Always ones.
	changed := !acl.SamePermissions(editable, perms) || len(always) > 0
	serial := serialID(rawSerial)
	if serial == "" && changed {
		return nil, nil, true, "first " + name + " needs an identity serial saved, and that could not be done now (a hand edit not loaded yet?); run phoenix reload acl or try again"
	}
	// What was checked here must still be so when it is replaced.
	unchanged := func(a acl.Agent) error {
		now, al := acl.SplitAlways(a.Permissions)
		if !acl.SameAlways(al, always) || !acl.SamePermissions(now, editable) || serialID(a.Serial) != serial {
			return fmt.Errorf("%w: %s changed meanwhile; run this again", acl.ErrChangedSince, name)
		}
		return nil
	}
	if !changed {
		return nil, func(a acl.Agent, _ *acl.ACLConfig) error { return unchanged(a) }, true, ""
	}
	live, why, _ := s.route(info, change.Permissions, name == info.Agent && acl.Widens(editable, perms))
	if !live {
		return nil, nil, true, "this would change " + name + "'s permissions, and that needs a person now: " + why +
			". Use phoenix agent permissions " + name + " set ... (it asks for you), and phoenix agent set-token to replace only the token"
	}
	if s.acl.LeavesNoManager(name, perms) {
		return nil, nil, true, acl.ErrLastManager.Error()
	}
	cond = func(a acl.Agent, cfg *acl.ACLConfig) error {
		if err := unchanged(a); err != nil {
			return err
		}
		if acl.LeavesNoManagerIn(cfg, name, perms) {
			return acl.ErrLastManager
		}
		return nil
	}
	if s.changes.store == nil {
		return nil, cond, true, "" // no change record on this server: checked, not recorded
	}
	var what []string
	if d := acl.DescribePermissions(editable, perms); d != "" {
		what = append(what, d)
	}
	if len(always) > 0 {
		// Every path by name, staged ones (no actions yet) included: the
		// record's before and after hold only the ordinary rules.
		var paths []string
		for _, a := range always {
			paths = append(paths, a.Path)
		}
		what = append(what, "dropped its rules from Always answers on "+strings.Join(paths, ", "))
	}
	return &change.Proposal{Kind: change.Permissions, Target: name, Before: mustJSON(editable), After: mustJSON(perms),
		Summary: name + ": " + strings.Join(what, "; ") + " (with a new token, by --force)",
		Base:    s.changes.store.Latest(change.Permissions, name), TargetID: serial}, cond, true, ""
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
	if name != info.Agent && s.authorize(info, acl.PathAgents, acl.ActionAdmin) != nil {
		for _, list := range [][]acl.Permission{editable, always} { // copies
			for i := range list {
				if s.policy.NamesHidden(list[i].Path) {
					list[i].Path = maskedName
				}
			}
		}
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
		rules, file = s.shownRules(info, acl.PathPolicy), s.policy.Path()
	}
	// partial does not say that something was left out, only that it may be.
	partial := s.authorize(info, acl.PathPolicy, acl.ActionAdmin) != nil
	jsonOK(w, map[string]any{"rules": rules, "file": file, "partial": partial})
}

// --- making a change ------------------------------------------------------------

// permissionsBody is POST /v1/agents/{name}/permissions.
type permissionsBody struct {
	Op string `json:"op"` // add, remove or set
	// Raw, so a set with the list left out (or null) is told apart from a
	// set with [], which clears on purpose.
	Permissions json.RawMessage `json:"permissions"`
	Reason      string          `json:"reason"`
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
	// Who may change permissions at all is settled before anything about the
	// target is looked at, so a refusal says nothing about its rules.
	if _, _, ok := s.route(info, change.Permissions, false); !ok {
		s.refuseNoRight(w, r, info, change.Permissions, name)
		return
	}
	var given []acl.Permission
	if raw := strings.TrimSpace(string(body.Permissions)); raw == "" || raw == "null" {
		jsonError(w, `give the rules in "permissions" (for set, [] clears them on purpose)`, http.StatusBadRequest)
		return
	}
	// Strictly: a misspelled field in a rule ("action") must not read as a
	// rule with no actions, which remove takes as "the whole rule".
	dec := json.NewDecoder(bytes.NewReader(body.Permissions))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&given); err != nil {
		jsonError(w, "permissions: "+err.Error(), http.StatusBadRequest)
		return
	}
	if body.Op == "remove" {
		for _, p := range given {
			if strings.TrimSpace(p.Path) == "" || p.Always != nil {
				jsonError(w, "remove takes rules with a path and, if only some actions go, those actions", http.StatusBadRequest)
				return
			}
		}
	} else if err := acl.ValidatePermissions(given); err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	if len(given) == 0 && body.Op != "set" {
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
	// Again now it is this one's turn: a right taken away meanwhile counts.
	if _, _, ok := s.route(info, change.Permissions, false); !ok {
		s.refuseNoRight(w, r, info, change.Permissions, name)
		return
	}
	if !s.ensureSerials(w) {
		return
	}
	before, _, rawSerial, err := s.acl.PermissionsAndSerial(name)
	if errors.Is(err, acl.ErrAgentNotFound) {
		jsonError(w, "agent not found (new identities are made with phoenix agent create)", http.StatusNotFound)
		return
	}
	after, err := applyOp(before, body.Op, given)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	if acl.SamePermissions(before, after) {
		jsonOK(w, changeReply{Status: "unchanged", Message: "nothing to change: " + name + " has exactly that already"})
		return
	}
	p := change.Proposal{Kind: change.Permissions, Target: name, Before: mustJSON(before), After: mustJSON(after),
		Summary: name + ": " + acl.DescribePermissions(before, after),
		Base:    s.changes.store.Latest(change.Permissions, name), TargetID: serialID(rawSerial)}
	s.propose(w, r, info, p, name == info.Agent && acl.Widens(before, after), reason, "")
}

// policyBody is POST /v1/policy/rules.
type policyBody struct {
	Op     string       `json:"op"` // set, add_source_ip or remove
	Path   string       `json:"path"`
	Rule   *policy.Rule `json:"rule"`
	Reason string       `json:"reason"`
}

// handleChangePolicyRule: POST /v1/policy/rules with {"op": "set", "path":
// "app/*", "rule": {...}}, {"op": "remove", "path": "app/*"}, or {"op":
// "add_source_ip", "path": "app/*", "rule": {"source_ip": [...]}}, which adds
// addresses to the rule on exactly that path and leaves the rest of it alone,
// so whoever asks needs not know (or list) the addresses already allowed.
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
	case body.Op == "add_source_ip" && (body.Rule == nil || len(body.Rule.AllowedIPs) == 0 || body.Rule.RequireSealed || body.Rule.AllowUnseal || body.Rule.RequestOnly || body.Rule.Hidden):
		jsonError(w, "add_source_ip takes only rule.source_ip, with at least one address", http.StatusBadRequest)
		return
	case body.Op != "set" && body.Op != "remove" && body.Op != "add_source_ip":
		jsonError(w, `op must be "set", "add_source_ip" or "remove"`, http.StatusBadRequest)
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
	if _, _, ok := s.route(info, change.Policy, false); !ok {
		s.refuseNoRight(w, r, info, change.Policy, body.Path)
		return
	}
	before := s.policy.Rule(body.Path)
	if body.Op == "add_source_ip" {
		if body.Rule, err = policy.WithSourceIPs(body.Path, before, body.Rule.AllowedIPs); err != nil {
			jsonError(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	if body.Op == "remove" && before == nil {
		jsonError(w, fmt.Sprintf("there is no rule on exactly %q to remove", body.Path), http.StatusBadRequest)
		return
	}
	if body.Rule != nil && body.Rule.RequestOnly {
		// Request-only where nobody may ask: nobody could read it.
		if err := policy.DeadEnds(map[string]policy.Rule{body.Path: *body.Rule}, s.accessSettings().DenyPaths); err != nil {
			text := err.Error()
			if s.authorize(info, acl.PathPolicy, acl.ActionAdmin) != nil {
				text = conflictText
			}
			jsonError(w, text, http.StatusBadRequest)
			return
		}
	}
	if policy.SameRule(before, body.Rule) {
		jsonOK(w, changeReply{Status: "unchanged", Message: "nothing to change: the rule on " + body.Path + " is exactly that already"})
		return
	}
	p := change.Proposal{Kind: change.Policy, Target: body.Path, Before: mustJSON(before), After: mustJSON(body.Rule),
		Summary: policy.Describe(body.Path, before, body.Rule), Base: s.changes.store.Latest(change.Policy, body.Path)}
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
	// The switches can't move between deciding live or ask and applying.
	release := s.switches.Hold()
	defer release()
	live, why, ok := s.route(info, p.Kind, widensSelf)
	if !ok {
		s.refuseNoRight(w, r, info, p.Kind, p.Target)
		return
	}
	if drops := s.dropsRequestOnly(p); live && len(drops) > 0 {
		live, why = false, "it takes request_only off "+strings.Join(drops, ", ")+", and that always needs a person"
	}
	if s.writeLoginEnded(w, r, info) {
		return
	}
	ip := clientIP(r)
	if !live {
		// Asking must not need a file that can be written: but a request
		// for a change that could not be applied anyway helps nobody.
		if err := s.precheck(p); err != nil {
			s.auditChangeRefused(r, info, auditAction(p.Kind), p.Target, undoOf, ip, changeReason(err))
			jsonError(w, err.Error(), changeStatus(err))
			return
		}
		// A reload must work over the hand edit, so it saves nothing first;
		// an identity without a serial is bound by its token issue instead.
		if p.Kind != change.ReloadACL && p.Kind != change.ReloadPolicy && !s.ensureSerials(w) {
			return
		}
		rq, err := s.changes.store.Ask(p, info.Agent, s.identityID(info.Agent), ip, reason, undoOf)
		if err != nil {
			code := http.StatusInternalServerError
			if errors.Is(err, change.ErrTooMany) {
				code = http.StatusTooManyRequests
			}
			s.auditChangeRefused(r, info, auditAction(p.Kind)+".ask", p.Target, undoOf, ip, changeReason(err))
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
		rq = s.shownRequest(info, rq)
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

// auditChangeRefused logs a change that was refused before it was tried. The
// line's path is what the caller sent: for an undo the change's id, with what
// that changed beside it.
func (s *Server) auditChangeRefused(r *http.Request, info *authInfo, action, target, undoOf, ip, reason string) {
	if undoOf == "" {
		s.auditDenied(r, info, action, target, ip, reason)
		return
	}
	md := callerAuditMetadata(r)
	if md == nil {
		md = map[string]string{}
	}
	md["target"] = target
	s.auditDeniedMetadata(info, action, undoOf, ip, reason, md)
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
	case errors.Is(err, errRequestOnlyNeedsPerson):
		return "request_only"
	case errors.Is(err, acl.ErrReplacedNotSaved), errors.Is(err, acl.ErrOwnNotSaved):
		return "not_saved"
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

// errRequestOnlyNeedsPerson refuses a live change that takes request_only off
// a rule: only a person may do that (propose routes it to one).
var errRequestOnlyNeedsPerson = errors.New("taking request_only off a rule always needs a person to approve it on the dashboard's Requests page")

// dropsRequestOnly lists the request-only rules p would take request_only
// off. Such a change is never live, whatever rights or self_widen say: apply
// refuses it live as well, so this only decides where it goes.
func (s *Server) dropsRequestOnly(p change.Proposal) []string {
	switch p.Kind {
	case change.Policy:
		var before, after *policy.Rule
		_ = json.Unmarshal(p.Before, &before)
		_ = json.Unmarshal(p.After, &after)
		if before != nil && before.RequestOnly && (after == nil || !after.RequestOnly) {
			return []string{p.Target}
		}
	case change.ReloadPolicy:
		if s.policy == nil {
			return nil
		}
		// Unreadable or bad: the reload fails anyway, and apply checks again.
		if rules, _, err := s.policy.ReadFileForReload(); err == nil {
			return policy.DropsRequestOnly(s.policy.Rules(), rules)
		}
	}
	return nil
}

var errAuditDown = errors.New("the audit log can't be written, so nothing was changed")

// apply makes p in force, records it, logs it and pings the owner. by is who
// made the change (or asked for it); approvedBy and requestID are set when a
// person approved it. warn is set when it applied but something after did not
// work out. Caller holds s.changes.mu.
func (s *Server) apply(r *http.Request, p change.Proposal, by, ip, how, requestID, approvedBy, undoOf string) (c change.Change, warn string, err error) {
	cc := s.newChangeLog(r, p, by, ip, how, requestID, approvedBy, undoOf)
	if err := s.stillCurrent(p); err != nil {
		return cc.denied(err)
	}
	if err := p.Check(); err != nil {
		return cc.denied(err)
	}
	if err := cc.attempt(); err != nil {
		return c, "", err
	}
	var ended []string // identities whose token a reload changed
	switch p.Kind {
	case change.Permissions:
		var before, after []acl.Permission
		_ = json.Unmarshal(p.Before, &before) // Check read them
		_ = json.Unmarshal(p.After, &after)
		err = s.acl.SetPermissions(p.Target, before, after, sameIdentity(p))
	case change.Policy:
		var before, after *policy.Rule
		_ = json.Unmarshal(p.Before, &before)
		_ = json.Unmarshal(p.After, &after)
		switch {
		case s.policy == nil:
			err = policy.ErrNoFile
		case how == change.HowLive && before != nil && before.RequestOnly && (after == nil || !after.RequestOnly):
			err = errRequestOnlyNeedsPerson // propose sends these to a person; never live
		default:
			if after != nil && after.RequestOnly {
				err = policy.DeadEnds(map[string]policy.Rule{p.Target: *after}, s.accessSettings().DenyPaths)
			}
			if err == nil {
				err = s.policy.SetRule(p.Target, before, after)
			}
		}
	case change.ReloadACL:
		var sum string
		_ = json.Unmarshal(p.After, &sum)
		// Grants of a token the file changes are revoked, durably, before the
		// file goes in: if that can't be done, nothing is loaded.
		var old, loaded *acl.ACLConfig
		if old, loaded, err = s.reloadACL(sum, cc.actor, ip); err == nil {
			p.Summary = "loaded the hand-edited access list: " + acl.DescribeReload(old, loaded)
			ended = acl.TokenChanged(old, loaded)
		}
	case change.ReloadPolicy:
		var sum string
		_ = json.Unmarshal(p.After, &sum)
		var old, loaded map[string]policy.Rule
		if s.policy == nil {
			err = policy.ErrNoFile
		} else if old, loaded, err = s.policy.Reload(sum, func(old, loaded map[string]policy.Rule) error {
			if how == change.HowLive && len(policy.DropsRequestOnly(old, loaded)) > 0 {
				return errRequestOnlyNeedsPerson
			}
			return policy.DeadEnds(loaded, s.accessSettings().DenyPaths)
		}); err == nil {
			p.Summary = "loaded the hand-edited policy file: " + policy.DescribeReload(old, loaded)
		}
	}
	var ns *acl.ErrNotSaved
	var ps *policy.ErrNotSaved
	inForceUnsaved, warn := false, ""
	if (errors.As(err, &ns) && ns.InForce) || (errors.As(err, &ps) && ps.InForce) {
		inForceUnsaved, warn = true, err.Error()
		err = nil
	}
	if err != nil {
		return cc.denied(err)
	}
	// A token a reload changed or removed is ended for good, as a token
	// replacement ends it: putting the old file back must not revive it.
	for _, agent := range ended {
		if s.sessions != nil {
			sessions, _ := s.sessions.ChangeCredential(agent, func() error { return nil })
			s.auditEndedSessions(r, cc.actor, ip, "acl_reloaded", sessions)
		}
	}
	cc.p.Summary = p.Summary // a reload's, now that it is known
	c, w := cc.finish(inForceUnsaved)
	return c, strings.TrimSpace(warn + " " + w), nil
}

// changeLog writes the audit lines of one change and records it. Every
// change, also one made through POST /v1/agents?force=true, goes through it.
type changeLog struct {
	s                                          *Server
	r                                          *http.Request
	p                                          change.Proposal
	by, ip, how, requestID, approvedBy, undoOf string
	actor                                      string // who the lines name
	md                                         map[string]string
	attempted                                  bool // the .attempt line was written
}

// newChangeLog starts the log of change p. by made it or asked for it;
// approvedBy is the person who approved it, if one did.
func (s *Server) newChangeLog(r *http.Request, p change.Proposal, by, ip, how, requestID, approvedBy, undoOf string) *changeLog {
	cc := &changeLog{s: s, r: r, p: p, by: by, ip: ip, how: how, requestID: requestID, approvedBy: approvedBy, undoOf: undoOf, actor: by}
	if approvedBy != "" {
		cc.actor = approvedBy // the person whose tap applied it
	}
	cc.md = callerAuditMetadata(r)
	if cc.md == nil {
		cc.md = map[string]string{}
	}
	cc.md["summary"], cc.md["how"] = p.Summary, how
	for k, v := range map[string]string{"request_id": requestID, "approved_by": approvedBy, "asked_by": by, "undo_of": undoOf} {
		if v != "" && (k != "asked_by" || approvedBy != "") {
			cc.md[k] = v
		}
	}
	if p.Kind == change.Permissions || p.Kind == change.Policy {
		// On the first line too, so it is logged even if the last one isn't.
		cc.md["before"], cc.md["after"] = string(p.Before), string(p.After)
	} else {
		cc.md["file_sum"] = strings.Trim(string(p.After), `"`)
	}
	return cc
}

// attempt writes the line before the change. No change goes unlogged: if it
// can't be written, the change must not be made.
func (cc *changeLog) attempt() error {
	action := auditAction(cc.p.Kind)
	if err := cc.s.writeAudit(cc.r, audit.Entry{Agent: cc.actor, Action: action + ".attempt", Path: cc.p.Target, Status: "allowed", IP: cc.ip, Metadata: cc.md}); err != nil {
		log.Printf("ERROR: audit log write failed, .attempt line of %s of %s not written: %v", action, cc.p.Target, err)
		return errAuditDown
	}
	cc.attempted = true
	return nil
}

// denied writes the line of a change that was refused or failed.
func (cc *changeLog) denied(err error) (change.Change, string, error) {
	cc.md["error"] = err.Error()
	cc.s.logAudit(cc.s.writeAudit(cc.r, audit.Entry{Agent: cc.actor, Action: auditAction(cc.p.Kind), Path: cc.p.Target, Status: "denied", IP: cc.ip, Reason: changeReason(err), Metadata: cc.md}))
	return change.Change{}, "", err
}

// finish records an applied change for undo, writes its line and pings the
// owner. warn says what did not work out after it applied.
func (cc *changeLog) finish(inForceUnsaved bool) (c change.Change, warn string) {
	p, s := cc.p, cc.s
	cc.md["summary"] = p.Summary
	c, rerr := s.changes.store.Record(change.Change{Proposal: p, By: cc.by, IP: cc.ip, How: cc.how, RequestID: cc.requestID, ApprovedBy: cc.approvedBy, UndoOf: cc.undoOf})
	if rerr != nil {
		log.Printf("WARNING: change %s applied, but the change record could not be saved yet: %v", c.ID, rerr)
		warn = "Applied, but the change record could not be saved yet; Phoenix keeps trying. Until then a restart forgets how to undo it."
	}
	cc.md["change_id"] = c.ID
	if p.Kind == change.ReloadACL || p.Kind == change.ReloadPolicy {
		cc.md["file_sum"] = strings.Trim(string(p.After), `"`)
	}
	if inForceUnsaved {
		cc.md["saved"] = "unconfirmed"
	}
	action := auditAction(p.Kind)
	if err := s.writeAudit(cc.r, audit.Entry{Agent: cc.actor, Action: action, Path: p.Target, Status: "allowed", IP: cc.ip, Metadata: cc.md}); err != nil {
		log.Printf("WARNING: audit log write failed for %s %s (%s): %v", action, c.ID, p.Summary, err)
		if cc.attempted {
			warn = strings.TrimSpace(warn + " The audit line saying it is done could not be written; the attempt line before it has the change.")
		} else {
			warn = strings.TrimSpace(warn + " No audit line for it could be written (is the disk full?); the server log has it.")
		}
	}
	s.notifyChangeApplied(c)
	return c, warn
}

// reloadACL puts the hand-edited ACL file with checksum sum in force. The
// grants of every identity whose token it changes, in either direction, are
// revoked durably and the file swapped in under one hold of the grant store's
// lock, so no grant for them is approved in between; if the revoke can't be
// saved, nothing is loaded. A file that is not the one checked is refused
// before anything is revoked.
func (s *Server) reloadACL(sum, actor, ip string) (old, loaded *acl.ACLConfig, err error) {
	preview, got, err := s.acl.ReadFileForReload()
	if err != nil {
		return nil, nil, err
	}
	if got != sum {
		return nil, nil, acl.ErrFileMoved
	}
	agents := acl.TokenChanged(s.acl.Snapshot(), preview)
	revoked := map[string]bool{}
	for _, a := range agents {
		revoked[a] = true
	}
	// Whose tokens the file changes is worked out again against what is in
	// force at the swap, under the ACL lock: a token set for someone else
	// meanwhile (say, after the old file was put back by hand) would
	// otherwise be undone by the file, bringing back that identity's old
	// token with grants nobody revoked. Then nothing is loaded.
	stillSame := func(current *acl.ACLConfig) error {
		for _, n := range acl.TokenChanged(current, preview) {
			if !revoked[n] {
				return fmt.Errorf("%w: the token of %s changed while the file was loading, so nothing was loaded; run phoenix reload acl again", acl.ErrChangedSince, n)
			}
		}
		return nil
	}
	// The checked file itself goes in, not one read again: once grants are
	// revoked for it, the swap can't fail on a file edited once more.
	swap := func() error {
		if s.beforeReloadSwap != nil {
			s.beforeReloadSwap()
		}
		var rerr error
		old, loaded, rerr = s.acl.InstallReload(preview, sum, stillSame)
		return rerr
	}
	if s.grants == nil || len(agents) == 0 {
		return s.acl.InstallReload(preview, sum, stillSame)
	}
	if err := s.grants.EndTokensGrants(agents, actor, ip, grant.Labels{}, swap); err != nil {
		return nil, nil, err
	}
	return old, loaded, nil
}

// stillCurrent refuses a change made against an older state of its target: a
// newer change was applied to the same thing since (also when the rules look
// the same again), or the identity was removed and made again under the name.
func (s *Server) stillCurrent(p change.Proposal) error {
	if p.Kind != change.Permissions && p.Kind != change.Policy {
		return nil // a reload is pinned to the file's checksum instead
	}
	// A newer change is in the history; "" means the base dropped out of it
	// (only the newest 500 are kept). A waiting request for a thing that
	// changed was closed when that change was recorded, so that is no newer.
	if latest := s.changes.store.Latest(p.Kind, p.Target); latest != p.Base && latest != "" {
		return fmt.Errorf("%w: %s changed since, by %s", acl.ErrChangedSince, p.Target, latest)
	}
	if p.Kind == change.Permissions && (p.TargetID == "" || p.TargetID != s.identityID(p.Target)) {
		return fmt.Errorf("%w: %s was removed and made again since (or can't be told apart from one that was)", acl.ErrChangedSince, p.Target)
	}
	return nil
}

// sameIdentity is the check SetPermissions runs under the ACL lock: the
// identity is still the one the change was made for.
func sameIdentity(p change.Proposal) func(acl.Agent) error {
	return func(a acl.Agent) error {
		if p.TargetID == "" || serialID(a.Serial) != p.TargetID {
			return fmt.Errorf("%w: %s was removed and made again since", acl.ErrChangedSince, p.Target)
		}
		return nil
	}
}

// identityID tells an identity apart from a later one under the same name: a
// hash of its serial, so the serial itself is never stored or shown. "" when
// there is no such identity (or no serial yet).
func (s *Server) identityID(name string) string {
	a, err := s.acl.GetAgent(name)
	if err != nil {
		return ""
	}
	if a.Serial == "" && a.TokenIssue() != "" {
		// No serial yet (v0.24.0 and older): the token issue tells it apart
		// until then. A new token or a serial later fails closed.
		return serialID("token-issue:" + a.TokenIssue())
	}
	return serialID(a.Serial)
}

// serialID is the hash identityID shows for a serial, "" for none.
func serialID(serial string) string {
	if serial == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("phoenix-change-identity:" + serial))
	return hex.EncodeToString(sum[:12])
}

// --- the record: list, status, undo ---------------------------------------------

// handleListChanges: GET /v1/changes[?n=50], newest first, at most n of each.
// Each change and request shows only to those with admin or ask on its own
// area (agents or policy), and to the identity that asked for it.
func (s *Server) handleListChanges(w http.ResponseWriter, r *http.Request) {
	info, ok := s.changeAuth(w, r)
	if !ok {
		return
	}
	n := 50
	fmt.Sscanf(r.URL.Query().Get("n"), "%d", &n)
	n = min(max(n, 1), change.MaxHistory)
	may := map[string]bool{}
	for _, path := range []string{acl.PathAgents, acl.PathPolicy} {
		may[path] = s.authorize(info, path, acl.ActionAsk) == nil
	}
	changes := []change.Change{}
	for _, c := range s.changes.store.History(change.MaxHistory) {
		if len(changes) < n && may[rightPath(c.Kind)] {
			c.Proposal = s.shownProposal(info, c.Proposal)
			changes = append(changes, c)
		}
	}
	// Worked out first: the filter runs under the change store's lock.
	myID := s.identityID(info.Agent)
	requests := s.changes.store.Select(func(rq *change.Request) bool {
		own := rq.Agent == info.Agent && rq.AgentID != "" && rq.AgentID == myID
		return may[rightPath(rq.Kind)] || own
	}, n)
	if requests == nil {
		requests = []change.Request{}
	}
	for i := range requests {
		requests[i] = s.shownRequest(info, requests[i])
	}
	jsonOK(w, map[string]any{"changes": changes, "requests": requests})
}

// ownRequest reports whether info is the identity that asked for rq, not a
// later one made under the same name.
func (s *Server) ownRequest(info *authInfo, rq change.Request) bool {
	return rq.Agent == info.Agent && rq.AgentID != "" && rq.AgentID == s.identityID(info.Agent)
}

// handleChangeRequestStatus: GET /v1/changes/requests/{id}. The agent that
// asked, or anyone who may change that kind of thing.
func (s *Server) handleChangeRequestStatus(w http.ResponseWriter, r *http.Request) {
	info, ok := s.changeAuth(w, r)
	if !ok {
		return
	}
	rq, found := s.changes.store.Get(r.PathValue("id"))
	if !found || (!s.ownRequest(info, rq) && s.authorize(info, rightPath(rq.Kind), acl.ActionAsk) != nil) {
		jsonError(w, "no such change request", http.StatusNotFound)
		return
	}
	rq = s.shownRequest(info, rq)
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
		s.refuseNoRight(w, r, info, c.Kind, id) // what it sent, not what that names
		return
	}
	if c.Kind == change.ReloadACL || c.Kind == change.ReloadPolicy {
		jsonError(w, "a reload can't be undone: edit the file back and run phoenix reload again", http.StatusBadRequest)
		return
	}
	// Only the newest change to a thing can be undone: one made against an
	// older state must not undo what came after, even if the rules look the
	// same again. Base pins that until it applies.
	undo := change.Proposal{Kind: c.Kind, Target: c.Target, Before: c.After, After: c.Before, Base: c.ID, TargetID: c.TargetID}
	if latest := s.changes.store.Latest(c.Kind, c.Target); latest != c.ID {
		s.auditChangeRefused(r, info, auditAction(c.Kind), c.Target, c.ID, clientIP(r), "changed_since")
		jsonError(w, s.changedSinceText(info, c), http.StatusConflict)
		return
	}
	if c.TargetID != "" && c.TargetID != s.identityID(c.Target) {
		jsonError(w, c.ID+" can't be undone: "+c.Target+" was removed and made again since", http.StatusConflict)
		return
	}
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
		s.auditChangeRefused(r, info, auditAction(c.Kind), c.Target, c.ID, clientIP(r), "changed_since")
		jsonError(w, s.changedSinceText(info, c), http.StatusConflict)
		return
	}
	undo.Summary = "undo " + c.ID + ": " + undo.Summary
	s.propose(w, r, info, undo, widensSelf, reason, c.ID)
}

// changedSinceText says why a change can't be undone: what changed the same
// thing after it.
func (s *Server) changedSinceText(info *authInfo, c change.Change) string {
	c.Proposal = s.shownProposal(info, c.Proposal)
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
	return fmt.Sprintf("%s, by %s (%s at %s UTC: %s). Undo that first, or change it directly.", msg, l.ID, l.By, l.At.UTC().Format("2006-01-02 15:04"), s.shownProposal(info, l.Proposal).Summary)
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
	if _, _, ok := s.route(info, p.Kind, false); !ok {
		s.refuseNoRight(w, r, info, p.Kind, body.File)
		return
	}
	switch p.Kind {
	case change.ReloadACL:
		loaded, sum, err := s.acl.ReadFileForReload()
		if err != nil {
			s.auditDenied(r, info, auditAction(p.Kind), body.File, clientIP(r), reloadReason(err))
			jsonError(w, s.reloadError(info, p.Kind, err), reloadStatus(err))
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
		if err == nil {
			err = policy.DeadEnds(rules, s.accessSettings().DenyPaths)
		}
		if err != nil {
			s.auditDenied(r, info, auditAction(p.Kind), body.File, clientIP(r), reloadReason(err))
			jsonError(w, s.reloadError(info, p.Kind, err), reloadStatus(err))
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
	if n <= 0 { // Select reads 0 as "all"
		return nil
	}
	return s.changes.store.Select(func(rq *change.Request) bool { return rq.Status != change.Pending }, n)
}

// ApproveChange applies a waiting change request as a person approved it on
// the dashboard (by is "dashboard@<ip>"). A request that can no longer be
// applied is closed as failed and the error says why.
//
// The request is claimed (saved as approved) before its change is applied, so
// it can't expire, be answered twice, or come back as pending after a crash
// while the change goes in.
func (s *Server) ApproveChange(id, by, ip string) (change.Change, string, error) {
	c, warn, err := s.approveChange(id, by, ip)
	return c, warn, err
}

func (s *Server) approveChange(id, by, ip string) (change.Change, string, error) {
	if s.changes.store == nil {
		return change.Change{}, "", errors.New("live changes are not set up on this server")
	}
	s.changes.mu.Lock()
	defer s.changes.mu.Unlock()
	rq, ok := s.changes.store.Get(id)
	if !ok {
		return change.Change{}, "", change.ErrNotFound
	}
	if rq.Status != change.Pending {
		return change.Change{}, "", change.ErrNotPending
	}
	refuse := func(err error) (change.Change, string, error) {
		if _, derr := s.changes.store.Decide(id, change.Decision{Status: change.Failed, By: by, IP: ip, Note: err.Error()}); derr != nil {
			log.Printf("WARNING: change request %s: %v", id, derr)
		}
		s.logAudit(s.audit.Log(audit.Entry{Agent: by, Action: auditAction(rq.Kind), Path: rq.Target, Status: "denied", IP: ip, Reason: "not_applied",
			Metadata: map[string]string{"request_id": id, "asked_by": rq.Agent, "summary": rq.Summary, "error": err.Error()}}))
		return change.Change{}, "", err
	}
	// The agent that asked must still be that identity, and still have a
	// right to ask.
	if rq.AgentID == "" || rq.AgentID != s.identityID(rq.Agent) {
		return refuse(fmt.Errorf("%s was removed and made again since it asked, so it was not applied", rq.Agent))
	}
	if s.acl.Authorize(rq.Agent, rightPath(rq.Kind), acl.ActionAsk) != nil {
		return refuse(fmt.Errorf("%s no longer has the right to ask for this, so it was not applied", rq.Agent))
	}
	if _, err := s.changes.store.Claim(id, by, ip); err != nil {
		return change.Change{}, "", fmt.Errorf("not applied: the answer could not be saved: %w", err)
	}
	c, warn, err := s.apply(nil, rq.Proposal, rq.Agent, ip, change.HowApproved, rq.ID, by, rq.UndoOf)
	if err != nil {
		s.changes.store.Fail(id, err.Error())
		return change.Change{}, "", err
	}
	return c, warn, nil
}

// ErrDenyNotSaved means a No is in force but not saved yet: a restart before
// Phoenix manages to save it brings the request back.
var ErrDenyNotSaved = errors.New("answered No, but that could not be saved yet; Phoenix keeps trying (a restart before then brings the request back)")

// DenyChange closes a waiting change request with No.
func (s *Server) DenyChange(id, by, ip, note string) (change.Request, error) {
	if s.changes.store == nil {
		return change.Request{}, errors.New("live changes are not set up on this server")
	}
	note, _ = grant.CleanText(note, grant.MaxReasonLen)
	s.changes.mu.Lock()
	defer s.changes.mu.Unlock()
	rq, err := s.changes.store.Decide(id, change.Decision{Status: change.Denied, By: by, IP: ip, Note: note})
	if errors.Is(err, change.ErrNotFound) || errors.Is(err, change.ErrNotPending) {
		return rq, err
	}
	s.logAudit(s.audit.Log(audit.Entry{Agent: by, Action: auditAction(rq.Kind) + ".denied", Path: rq.Target, Status: "allowed", IP: ip,
		Metadata: map[string]string{"request_id": id, "asked_by": rq.Agent, "summary": rq.Summary}}))
	if err != nil {
		log.Printf("WARNING: change request %s answered No, but not saved yet: %v", id, err)
		return rq, ErrDenyNotSaved
	}
	return rq, nil
}

// --- pings -------------------------------------------------------------------------

// changeAlerts reports whether permission change alerts go out, and the
// settings to send them with (Settings page switches included).
func (s *Server) changeAlerts() (config.AccessRequestsSettings, bool) {
	cfg := s.accessSettings()
	return cfg, s.switches.On(settings.PermissionAlerts)
}

// alertText is what an alert says a change does. Secret paths and addresses
// are in it only where request alerts may name secrets
// (notify_include_paths, and not switched off on the Settings page).
func alertText(cfg config.AccessRequestsSettings, p change.Proposal) string {
	if cfg.NotifyIncludePaths {
		return notifyText(p.Summary, 300)
	}
	switch p.Kind {
	case change.Permissions:
		return p.Target + "'s permissions"
	case change.Policy:
		return "a rule for secrets"
	case change.ReloadACL:
		return "the access list file, edited by hand"
	}
	return "the policy file, edited by hand"
}

// notifyChangeApplied pings the owner about an applied change, in the
// background, when permission alerts are on.
func (s *Server) notifyChangeApplied(c change.Change) {
	cfg, on := s.changeAlerts()
	if !on {
		return
	}
	s.pushSecurity(webpush.Applied)
	if cfg.NotifyURL == "" {
		return
	}
	body := fmt.Sprintf("Changed: %s\nBy: %s (%s)\n", alertText(cfg, c.Proposal), c.By, c.How)
	if c.ApprovedBy != "" {
		body += "Approved by: " + c.ApprovedBy + "\n"
	}
	if c.Kind == change.ReloadACL || c.Kind == change.ReloadPolicy {
		body += "A reload can't be undone: edit the file back and reload again.\n"
	} else {
		body += "Undo: phoenix changes undo " + c.ID + "\n"
	}
	s.sendChangePing(cfg, "Phoenix: permissions changed", "/dashboard/audit", body, false)
}

// notifyChangeAsked pings the owner about a change waiting for them, as a
// request alert: only while request alerts are on.
func (s *Server) notifyChangeAsked(rq change.Request) {
	cfg := s.accessSettings()
	if s.switches.Off(settings.RequestAlerts) {
		return
	}
	if s.push != nil {
		id := rq.ID
		s.push.Notify(webpush.Event{Action: webpush.Change, Agent: rq.Agent, ID: id, Expiry: rq.ExpiresAt, Pending: func() bool {
			current, ok := s.changes.store.Get(id)
			return ok && current.Status == change.Pending
		}})
	}
	if cfg.NotifyURL == "" {
		return
	}
	body := fmt.Sprintf("%s asks to change %s\n", rq.Agent, alertText(cfg, rq.Proposal))
	s.sendChangePing(cfg, "Phoenix: permission change request", "/dashboard/requests", body, true)
}

// sendChangePing posts one alert in the background; a failure is only logged.
// waits marks one that waits for a person (see postNotify).
func (s *Server) sendChangePing(cfg config.AccessRequestsSettings, title, page, body string, waits bool) {
	link := ""
	if cfg.NotifyDashboardURL != "" {
		link = strings.TrimRight(cfg.NotifyDashboardURL, "/") + page
		body += link + "\n"
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), s.notifyTimeout)
		defer cancel()
		if err := s.postNotify(ctx, cfg, title, "lock", link, body, waits); err != nil {
			log.Printf("permission changes: alert failed: %v", err)
		}
	}()
}
