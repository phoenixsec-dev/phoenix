package api

import (
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/phoenixsec/phoenix/internal/acl"
	"github.com/phoenixsec/phoenix/internal/grant"
	"github.com/phoenixsec/phoenix/internal/machine"
	"github.com/phoenixsec/phoenix/internal/recognize"
)

// Callers without a socket of their own: they come in on the machine's common
// socket, and a rule says who they are by login, program, folder or unit.

// SetCallerRules attaches the rules. Without them nobody is recognized so.
func (s *Server) SetCallerRules(r *recognize.Store) { s.callerRules = r }

// nameTagNote goes with every rule by program or folder, wherever one is shown.
const nameTagNote = "A program or a folder is a name tag, not a wall: whatever runs as that login can get this identity. For a wall give each agent a login of its own."

// recognizeCaller decides who a caller on the common socket is. It fills in the
// audit line; the refusal is nil when a rule applies.
func (s *Server) recognizeCaller(m machine.Machine, f recognize.Facts, md map[string]string) (recognize.Decision, *machineRefusal) {
	d := recognize.Judge(f, s.callerRules.For(m.ID))
	md["uid"], md["list_version"] = strconv.FormatUint(uint64(f.UID), 10), strconv.Itoa(recognize.ListVersion)
	for k, v := range map[string]string{"login": f.Login, "unit": f.Unit, "match": d.Inner.How, "program": d.Inner.Program, "folder": d.Inner.Folder, "rule": d.Rule.ID} {
		if v != "" {
			md[k] = v
		}
	}
	switch d.Outcome {
	case recognize.Allowed:
		return d, nil
	case recognize.Unclear:
		return d, &machineRefusal{status: http.StatusForbidden, code: CodeCallerUnclear, detail: "Phoenix can't tell " + d.Why + "."}
	case recognize.AgentInAgent:
		// A person could be asked here one day whether the inner one may act as
		// itself. Until then neither identity is used.
		inner, outer := agentName(d.Inner), agentName(d.Outer)
		md["outer_program"] = d.Outer.Program
		return d, &machineRefusal{status: http.StatusForbidden, code: CodeAgentInAgent,
			detail: inner + " was started by " + outer + ", which is not the same identity here. So that one agent can't use another's access, neither is used. Start " + inner + " by itself."}
	}
	return d, &machineRefusal{status: http.StatusForbidden, code: CodeNotRecognized, detail: "this caller is not recognized"}
}

// agentName is a program as a person knows it.
func agentName(a recognize.Agent) string {
	for _, p := range recognize.Programs {
		if p.ID == a.Program {
			return p.Name
		}
	}
	return a.Program
}

// ruleOrigin names who asked, and on which rule, for a request or a grant.
func ruleOrigin(m machine.Machine, f recognize.Facts, d recognize.Decision) grant.Origin {
	return grant.Origin{Machine: m.Name, Rule: d.Rule.ID, UID: f.UID, Login: f.Login,
		Program: d.Inner.Program, Folder: d.Inner.Folder, Unit: f.Unit, Match: d.Inner.How, List: strconv.Itoa(recognize.ListVersion)}
}

// ruleCurrent is socketCurrent for a caller a rule recognized: the machine still
// has that very rule and enrolment, for the same user number and identity.
func (s *Server) ruleCurrent(m machine.Machine, o grant.Origin, agent, fp string) bool {
	r, ok := s.callerRules.Rule(m.ID, o.Rule)
	if !ok || r.Identity != agent || r.Binding(m, o.UID) != fp {
		return false
	}
	_, err := s.acl.IdentityBySerial(agent, r.Serial)
	return err == nil
}

// machineRules is a machine's rules as an admin sees them.
func (s *Server) machineRules(id string) []map[string]any {
	rules := []map[string]any{}
	for _, r := range s.callerRules.For(id) {
		rules = append(rules, s.ruleView(r))
	}
	return rules
}

func (s *Server) ruleView(r recognize.Rule) map[string]any {
	_, err := s.acl.IdentityBySerial(r.Identity, r.Serial)
	return map[string]any{"id": r.ID, "login": r.Login, "program": r.Program, "folders": append([]string{}, r.Folders...),
		"unit": r.Unit, "identity": r.Identity, "identity_ok": err == nil, "name_tag": r.NameTag()}
}

// writeRuleError answers a refused change of the rules.
func writeRuleError(w http.ResponseWriter, err error) {
	var re *recognize.Error
	if !errors.As(err, &re) {
		re = &recognize.Error{Code: recognize.CodeSaveFailed, Msg: "the change could not be saved; nothing happened", Err: err}
	}
	if re.Err != nil {
		log.Printf("caller rules: %s: %v", re.Code, re.Err)
	}
	writeMachineCode(w, re.Code, re.Msg, map[string]int{recognize.CodeRuleInvalid: http.StatusBadRequest, recognize.CodeRuleExists: http.StatusConflict,
		recognize.CodeRuleNotFound: http.StatusNotFound, recognize.CodeSaveFailed: http.StatusInternalServerError}[re.Code])
}

// rulesOn answers 501 when the server keeps no rules.
func (s *Server) rulesOn(w http.ResponseWriter) bool {
	if s.callerRules == nil {
		jsonError(w, "recognizing callers by rule is not enabled on this server", http.StatusNotImplemented)
		return false
	}
	return true
}

// handleRuleAdd: POST /v1/machines/{name}/rules.
func (s *Server) handleRuleAdd(w http.ResponseWriter, r *http.Request) {
	info := s.machineAdmin(w, r)
	if info == nil || !s.rulesOn(w) {
		return
	}
	var body struct {
		Login    string   `json:"login"`
		Program  string   `json:"program"`
		Folders  []string `json:"folders"`
		Unit     string   `json:"unit"`
		Identity string   `json:"identity"`
		Before   string   `json:"before"`
	}
	if !s.machineBody(w, r, info, &body) {
		return
	}
	m, ok := s.machines.Get(r.PathValue("name"))
	if !ok {
		writeMachineCode(w, machine.CodeMachineNotFound, "there is no such machine", http.StatusNotFound)
		return
	}
	if m.Active == nil {
		writeMachineCode(w, CodeMachineNotConfirmed, "confirm this machine first", http.StatusConflict)
		return
	}
	serial, err := s.acl.EnsureSerial(body.Identity)
	if errors.Is(err, acl.ErrAgentNotFound) {
		writeMachineCode(w, CodeIdentityNotFound, "there is no such identity", http.StatusNotFound)
		return
	}
	if err != nil {
		log.Printf("caller rules: saving the serial of %q: %v", body.Identity, err)
		writeMachineCode(w, machine.CodeSaveFailed, "the identity could not be saved; nothing was allowed", http.StatusInternalServerError)
		return
	}
	rule, warned, err := s.callerRules.Add(m.ID, recognize.Rule{Login: body.Login, Program: body.Program, Folders: body.Folders,
		Unit: body.Unit, Identity: body.Identity, Serial: serial}, body.Before)
	if err != nil {
		writeRuleError(w, err)
		return
	}
	s.auditRule(r, info.Agent, "machine.recognize", m, rule)
	resp := map[string]any{"machine": m.Name, "rule": s.ruleView(rule)}
	if rule.NameTag() {
		resp["note"] = nameTagNote
	}
	machineOK(w, http.StatusCreated, resp, warned)
}

// handleRuleForget: DELETE /v1/machines/{name}/rules/{id}.
func (s *Server) handleRuleForget(w http.ResponseWriter, r *http.Request) {
	info := s.machineAdmin(w, r)
	if info == nil || !s.rulesOn(w) {
		return
	}
	m, ok := s.machines.Get(r.PathValue("name"))
	if !ok {
		writeMachineCode(w, machine.CodeMachineNotFound, "there is no such machine", http.StatusNotFound)
		return
	}
	rule, warned, err := s.callerRules.Forget(m.ID, r.PathValue("id"))
	if err != nil {
		writeRuleError(w, err)
		return
	}
	s.auditRule(r, info.Agent, "machine.forget", m, rule)
	machineOK(w, http.StatusOK, map[string]any{"machine": m.Name, "removed": rule.ID}, warned)
}

// auditRule writes the line of a changed rule, with the whole rule.
func (s *Server) auditRule(r *http.Request, actor, action string, m machine.Listed, rule recognize.Rule) {
	md := map[string]string{"machine": m.ID, "rule": rule.ID, "login": rule.Login, "identity": rule.Identity}
	for k, v := range map[string]string{"program": rule.Program, "folders": strings.Join(rule.Folders, ", "), "unit": rule.Unit} {
		if v != "" {
			md[k] = v
		}
	}
	s.auditMachine(r, actor, action, m.Name, md)
}
