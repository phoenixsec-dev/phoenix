package api

import (
	"errors"
	"net/http"
	"strings"

	"github.com/phoenixsec/phoenix/internal/acl"
	"github.com/phoenixsec/phoenix/internal/grant"
	"github.com/phoenixsec/phoenix/internal/settings"
)

// Use without seeing. While it is on, an agent that asks for a secret's value
// is told to use it through phoenix exec or to ask a person for a one-time
// look, instead of getting it.
//
// Who is asking comes from the identity's recorded kind. What for can only
// come from the caller: phoenix exec fetches the value into a process the agent
// started, so whatever exec sends, a hostile agent can send too. This keeps
// values out of an agent's transcript by accident; it is not a wall. What a
// caller says it is for goes in the audit line.

// What a read is for (resolveRequest.Purpose). Anything else is a look.
const (
	purposeExec     = "exec"     // phoenix exec: into a command's environment
	purposeVerify   = "verify"   // phoenix verify: checked and dropped
	purposeOpenClaw = "openclaw" // phoenix openclaw-exec-provider: to the program that runs it
	purposeLook     = "look"
)

// Reasons for a refused look, and the audit metadata of a value read.
const (
	reasonUseOrAsk     = "use_or_ask"
	reasonLookApproved = "look_approved" // a person approved a look, but this route does not hand it out

	metaReadAs      = "read_as"      // what a read said it was for
	metaWouldRefuse = "would_refuse" // = reasonUseOrAsk on a look that goes through only while this is off
)

// lookRoute hands out what a person approved to be looked at, and nothing
// else. An address of its own, so a server from before it refuses.
const lookRoute = "/v1/resolve-look"

// SetUseWithoutSeeing sets what the config file asks for. The Settings page can
// switch it on where the file does not.
func (s *Server) SetUseWithoutSeeing(on bool) { s.configUnseen = on }

// countsAsAgent reports whether an identity with these labels is an agent: any
// that is not recorded as a person or a service, so one nobody described is
// covered too.
func countsAsAgent(l acl.Labels) bool {
	switch strings.ToLower(strings.TrimSpace(l.Kind)) {
	case "person", "service":
		return false
	}
	return true
}

// useWithoutSeeing reports whether agents are refused looks right now.
func (s *Server) useWithoutSeeing() bool {
	return s.configUnseen || s.switches.On(settings.UseWithoutSeeing)
}

// mustNotSee reports whether info is refused looks right now. Ask again before
// handing a value over: reading takes time, and both the setting and what the
// identity is recorded as can change meanwhile.
func (s *Server) mustNotSee(info *authInfo) bool {
	return s.useWithoutSeeing() && (countsAsAgent(info.Labels) || countsAsAgent(s.identityOf(info.Agent).Labels))
}

// purpose is what the request says it is for. phoenix exec from before the
// field existed is known by all_or_nothing, which only it sent. A dry run hands
// out nothing, so it is a look only when it says so.
func (req resolveRequest) purpose(dryRun bool) string {
	switch req.Purpose {
	case purposeExec, purposeVerify, purposeOpenClaw:
		return req.Purpose
	case "":
		if req.AllOrNothing || dryRun {
			return purposeExec
		}
	}
	return purposeLook
}

// lookAccess decides a read at lookRoute: only an approved look that is not
// spent, whatever else the agent may read.
func (s *Server) lookAccess(info *authInfo, path, ip string) accessDecision {
	if info.UsedSession || !s.grantsOn() || !actionGrantable(s.accessSettings(), grant.ActionLook) {
		return accessDecision{Reason: reasonUseOrAsk}
	}
	m := s.grants.Match(s.grantCaller(info, ip), path, grant.ActionLook)
	switch {
	case m.Grant != nil:
		if ended := s.loginEnded(info); ended != "" {
			return accessDecision{Reason: ended}
		}
		return accessDecision{Grant: m.Grant}
	case m.Reason != "":
		return accessDecision{Reason: m.Reason}
	}
	return accessDecision{Reason: reasonUseOrAsk}
}

// guardLook turns the decision about a read into the one about a look: an
// agent's own right to use a secret does not show it. Where a look is
// approved the refusal says so, so a client knows to fetch it at lookRoute.
func (s *Server) guardLook(info *authInfo, path, ip string, dec accessDecision) accessDecision {
	if dec.Reason == "" && !s.mustNotSee(info) {
		return dec
	}
	if s.lookAccess(info, path, ip).Grant != nil {
		return accessDecision{Reason: reasonLookApproved}
	}
	if dec.Reason == "" {
		return accessDecision{Reason: reasonUseOrAsk}
	}
	return dec
}

// readMetadata is what the audit line of an allowed value read says about its
// purpose. A look that the setting would refuse is marked while it is off, so
// an operator can see who depends on looks before switching it on.
func readMetadata(info *authInfo, purpose string) map[string]string {
	switch {
	case purpose != purposeLook:
		return map[string]string{metaReadAs: purpose}
	case countsAsAgent(info.Labels):
		return map[string]string{metaWouldRefuse: reasonUseOrAsk}
	}
	return nil
}

// lookFields are the extra fields of a USE_OR_ASK refusal.
type lookFields struct {
	LookApproved    bool `json:"look_approved,omitempty"`    // fetch it at lookRoute
	LookRequestable bool `json:"look_requestable,omitempty"` // a person can be asked for one
}

// lookFieldsFor fills them in for one refused path.
func (s *Server) lookFieldsFor(info *authInfo, reason, path, ip string) lookFields {
	return lookFields{
		LookApproved:    reason == reasonLookApproved,
		LookRequestable: reason == reasonUseOrAsk && s.requestable(path, grant.ActionLook, ip) && !s.showsAnyway(info, path),
	}
}

// showsAnyway reports whether info gets the value of path without asking, so that
// a request for a look at it is refused as already allowed.
func (s *Server) showsAnyway(info *authInfo, path string) bool {
	return !info.UsedSession && !s.mustNotSee(info) && !s.requestOnly(path) && s.baseAccessReason(info, path, "read_value", acl.ActionReadValue) == ""
}

// useOrAskDetail is the refusal in words. Older clients show only this.
func useOrAskDetail(reason string) string {
	if reason == reasonLookApproved {
		return "a person approved one look at this value; a current phoenix resolve hands it out"
	}
	return "agents on this server use secrets without seeing them, and this identity counts as an agent: use it with phoenix exec, or ask a person for a one-time look"
}

// writeUseOrAsk audits and writes the refusal of one look.
func (s *Server) writeUseOrAsk(w http.ResponseWriter, r *http.Request, info *authInfo, action, path, ip, reason string) {
	s.auditDenied(r, info, action, path, ip, reason)
	f := s.lookFieldsFor(info, reason, path, ip)
	remedy := "use it: phoenix exec --redact-output --env NAME=phoenix://<path> -- <command>"
	switch {
	case f.LookApproved:
		remedy = "fetch it once: POST " + lookRoute
	case f.LookRequestable:
		remedy += "; to see it once: phoenix request <path> --look --reason \"why\""
	}
	jsonStatus(w, http.StatusForbidden, struct {
		Error       string `json:"error"`
		Code        string `json:"code"`
		Detail      string `json:"detail"`
		NextStep    string `json:"next_step"`
		Remediation string `json:"remediation"`
		lookFields
	}{"access_denied", CodeUseOrAsk, useOrAskDetail(reason), nextStepFor(CodeUseOrAsk), remedy, f})
}

// errOwnKind refuses an identity that would lift its own restriction.
var errOwnKind = errors.New("an identity that counts as an agent cannot make itself a person or service, or clear its kind: another admin identity has to")

// ownKindCheck is the condition for info changing target's labels: an identity
// that counts as an agent can't record itself as something that may see values,
// nor clear its kind on the way there. Another identity with admin on "agents"
// can, and the log has both. It runs on the labels as they are when the change
// is written, so it never undoes what somebody else just recorded; hold the
// switches meanwhile.
//
// One exception: before the setting is on, an identity nobody described yet may
// describe itself. An upgraded install gets ready that way, where the one
// administrator has no kind.
func (s *Server) ownKindCheck(info *authInfo, target string, change acl.LabelChange) func(now acl.Labels) error {
	return func(now acl.Labels) error {
		if target != info.Agent || change.Kind == nil {
			return nil
		}
		described := strings.TrimSpace(now.Kind) != ""
		exempts, clears := !countsAsAgent(acl.Labels{Kind: *change.Kind}), described && strings.TrimSpace(*change.Kind) == ""
		if !countsAsAgent(now) || !(exempts || clears) || (!described && !s.useWithoutSeeing()) {
			return nil
		}
		return errOwnKind
	}
}

// writeOwnKindRefused audits and answers errOwnKind.
func (s *Server) writeOwnKindRefused(w http.ResponseWriter, r *http.Request, info *authInfo, action string) {
	s.auditDenied(r, info, action, info.Agent, clientIP(r), "own_kind")
	jsonError(w, errOwnKind.Error(), http.StatusForbidden)
}
