package api

import (
	"errors"
	"log"
	"maps"
	"net/http"
	"slices"
	"time"

	"github.com/phoenixsec/phoenix/internal/acl"
	"github.com/phoenixsec/phoenix/internal/audit"
	"github.com/phoenixsec/phoenix/internal/machine"
	"github.com/phoenixsec/phoenix/internal/recognize"
)

// Managing machines, and the one call a machine makes without a key: redeeming
// its enrolment code.

// SetMachineStore attaches the machine store. Without one every machine key is
// unknown and the admin routes answer 501.
func (s *Server) SetMachineStore(m *machine.Store) { s.machines = m }

// machineRoutes registers the enrolment and admin routes. GET
// /v1/machine/config is not here: the gate answers it.
func (s *Server) machineRoutes() {
	s.mux.HandleFunc("POST /v1/machine/enroll", s.handleMachineEnroll)
	s.mux.HandleFunc("POST /v1/machines", s.handleMachineAdd)
	s.mux.HandleFunc("GET /v1/machines", s.handleMachineList)
	s.mux.HandleFunc("DELETE /v1/machines/{name}", s.handleMachineRemove)
	s.mux.HandleFunc("POST /v1/machines/{name}/confirm", s.handleMachineConfirm)
	s.mux.HandleFunc("PUT /v1/machines/{name}/addresses", s.handleMachineAddresses)
	s.mux.HandleFunc("PUT /v1/machines/{name}/sockets/{socket}", s.handleMachineAllow)
	s.mux.HandleFunc("DELETE /v1/machines/{name}/sockets/{socket}", s.handleMachineDisallow)
	s.mux.HandleFunc("POST /v1/machines/{name}/rules", s.handleRuleAdd)
	s.mux.HandleFunc("DELETE /v1/machines/{name}/rules/{id}", s.handleRuleForget)
}

// machineStatus maps a store error to its HTTP status.
var machineStatus = map[string]int{
	machine.CodeInvalid:             http.StatusBadRequest,
	machine.CodeEnrolInvalid:        http.StatusForbidden,
	machine.CodeEnrolUsed:           http.StatusForbidden,
	machine.CodeFingerprintMismatch: http.StatusForbidden,
	machine.CodeEnrolNotPending:     http.StatusConflict,
	machine.CodeEnrolAddressNew:     http.StatusConflict,
	machine.CodeMachineExists:       http.StatusConflict,
	machine.CodeMachineIDMismatch:   http.StatusConflict,
	machine.CodeMachineNotFound:     http.StatusNotFound,
	machine.CodeSocketNotFound:      http.StatusNotFound,
	machine.CodeSaveFailed:          http.StatusInternalServerError,
}

// writeMachineError answers a refused machine change.
func writeMachineError(w http.ResponseWriter, err error) {
	var me *machine.Error
	if !errors.As(err, &me) {
		log.Printf("machines: unexpected error: %v", err)
		writeAccessError(w, CodeInternalError, "internal error", http.StatusInternalServerError)
		return
	}
	if me.Err != nil {
		log.Printf("machines: %s: %v", me.Code, me.Err)
	}
	status := machineStatus[me.Code]
	if status == 0 {
		status = http.StatusInternalServerError
	}
	writeMachineCode(w, me.Code, me.Msg, status)
}

// writeMachineCode answers one refusal of a machine route.
func writeMachineCode(w http.ResponseWriter, code, detail string, status int) {
	errMsg := "request_failed"
	if status == http.StatusForbidden {
		errMsg = "access_denied"
	}
	jsonDenied(w, errMsg, code, detail, machineRemedy[code], status)
}

// machineRemedy is what an admin can do about a machine code.
var machineRemedy = map[string]string{
	machine.CodeInvalid:             "correct the request and send it again",
	machine.CodeEnrolInvalid:        "get a new code: phoenix machine add <name>, with --again if phoenix machine list still shows it",
	machine.CodeEnrolUsed:           "get a new code: phoenix machine add <name> --again; if nobody here used this one, somebody else did",
	machine.CodeFingerprintMismatch: "read the confirmation string on the machine's own screen; if it differs, do not confirm",
	machine.CodeEnrolNotPending:     "run phoenix-local enroll again with a fresh code, and confirm the string it shows",
	machine.CodeEnrolAddressNew:     "if the new address is right, confirm with --new-address",
	machine.CodeMachineExists:       "use --again to give it a new key, or another name",
	machine.CodeMachineIDMismatch:   "check phoenix machine list",
	machine.CodeMachineNotFound:     "check phoenix machine list",
	machine.CodeSocketNotFound:      "check phoenix machine list",
	machine.CodeSaveFailed:          "fix the server's disk, then run it again",
	CodeMachineTLSRequired:          "use the server's https address",
	CodeLocalServiceOff:             "a person switches it on again on the dashboard's Settings page",
	CodeOperationNotAvailable:       "use phoenix exec, or a token",
	CodeMachineRateLimited:          "wait, then try again",
	CodeMachineUnknown:              "enrol this machine again, or check phoenix machine list",
	CodeMachineNotConfirmed:         "an admin runs phoenix machine confirm",
	CodeMachineAddress:              "an admin runs phoenix machine addresses",
	CodeCallerFactsInvalid:          "update phoenix-local",
	CodeNotRecognized:               "an admin runs phoenix machine allow, or phoenix machine recognize",
	CodeCallerUnclear:               "start the agent again, directly and with its installed program",
	CodeAgentInAgent:                "start the agent by itself, not from another one",
	recognize.CodeRuleInvalid:       "correct the rule and send it again",
	recognize.CodeRuleExists:        "check phoenix machine list",
	recognize.CodeRuleNotFound:      "check phoenix machine list",
	CodeIdentityChanged:             "check phoenix whoami before asking again. If the identity was replaced, an admin runs phoenix machine allow again, or for a rule phoenix machine forget and recognize",
	CodeIdentityNotFound:            "check phoenix agent list",
}

// handleMachineEnroll: POST /v1/machine/enroll. A machine redeems a one-time
// code for the key it just made, of which it sends only the hash.
func (s *Server) handleMachineEnroll(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.TLS == nil {
		writeMachineCode(w, CodeMachineTLSRequired, "enrolment is only accepted over HTTPS", http.StatusBadRequest)
		return
	}
	if len(r.Header.Values("Authorization")) > 0 {
		writeMachineCode(w, machine.CodeInvalid, "enrolment takes no Authorization header", http.StatusBadRequest)
		return
	}
	ip := clientIP(r)
	if !s.machineAllowed(w, r, ip, false) {
		return
	}
	var body struct {
		Code     *string `json:"code"`
		KeyHash  *string `json:"key_hash"`
		Hostname *string `json:"hostname"`
	}
	if decodeStrict(http.MaxBytesReader(w, r.Body, 4<<10), &body) != nil || body.Code == nil || body.KeyHash == nil || body.Hostname == nil ||
		!machine.ValidKeyHash(*body.KeyHash) || !machine.ValidHostname(*body.Hostname) {
		writeMachineCode(w, machine.CodeInvalid, "send exactly code, key_hash and hostname", http.StatusBadRequest)
		return
	}
	if !s.machinesOn(w) {
		return
	}
	en, err := s.machines.Enroll(*body.Code, *body.KeyHash, *body.Hostname, ip)
	if err != nil {
		var me *machine.Error
		if errors.As(err, &me) && (me.Code == machine.CodeEnrolInvalid || me.Code == machine.CodeEnrolUsed) {
			s.machineRL.recordFailure(ip)
			s.logAudit(s.audit.Log(audit.Entry{Action: "machine.enroll", Status: "denied", Reason: me.Code, IP: ip}))
		}
		writeMachineError(w, err)
		return
	}
	if !en.Repeat {
		s.logAudit(s.audit.Log(audit.Entry{Action: "machine.enroll", Path: en.Name, Status: "allowed", IP: ip, Metadata: map[string]string{
			"machine": en.ID, "enrolment": en.EnrolmentID, "fingerprint": en.Fingerprint, "hostname": *body.Hostname,
		}}))
	}
	machineOK(w, http.StatusOK, map[string]any{"id": en.ID, "name": en.Name, "enrolment_id": en.EnrolmentID, "status": "awaiting_confirm"}, en.Warned)
}

// machinesOn answers 501 when the server has no machine store.
func (s *Server) machinesOn(w http.ResponseWriter) bool {
	if s.machines == nil {
		jsonError(w, "machines are not enabled on this server", http.StatusNotImplemented)
		return false
	}
	return true
}

// machineAdmin authenticates an admin route. It needs admin on "machines" and
// on "agents": deciding which machine acts as which identity is the same power
// as issuing tokens. It returns who asked, or nil after answering.
func (s *Server) machineAdmin(w http.ResponseWriter, r *http.Request) *authInfo {
	w.Header().Set("Cache-Control", "no-store")
	info, err := s.authenticate(r)
	if err != nil {
		handleAuthError(w, err)
		return nil
	}
	if !s.machineRights(w, info) || !s.machinesOn(w) {
		return nil
	}
	return info
}

// machineRights answers 403 unless the caller has both rights.
func (s *Server) machineRights(w http.ResponseWriter, info *authInfo) bool {
	for _, path := range []string{"machines", "agents"} {
		if s.authorize(info, path, acl.ActionAdmin) != nil {
			jsonError(w, "access denied: admin on machines and on agents required", http.StatusForbidden)
			return false
		}
	}
	return true
}

// auditMachine writes the line of one successful machine change.
func (s *Server) auditMachine(r *http.Request, actor, action, name string, md map[string]string) {
	out := callerAuditMetadata(r)
	if out == nil {
		out = map[string]string{}
	}
	maps.Copy(out, md)
	s.logAudit(s.writeAudit(r, audit.Entry{Agent: actor, Action: action, Path: name, Status: "allowed", IP: clientIP(r), Metadata: out}))
}

// machineOK answers a successful change, with the warning of one the disk
// could not confirm.
func machineOK(w http.ResponseWriter, status int, resp map[string]any, warned bool) {
	if warned {
		resp["warning"] = machine.SyncWarning
	}
	jsonStatus(w, status, resp)
}

// machineBody decodes an admin route's JSON body strictly, then checks that
// the login and its rights still stand: a slow body can outlast both.
func (s *Server) machineBody(w http.ResponseWriter, r *http.Request, info *authInfo, v any) bool {
	if err := decodeStrict(http.MaxBytesReader(w, r.Body, 64<<10), v); err != nil {
		writeMachineCode(w, machine.CodeInvalid, "invalid request body", http.StatusBadRequest)
		return false
	}
	return !s.writeLoginEnded(w, r, info) && s.machineRights(w, info)
}

// handleMachineAdd: POST /v1/machines. The code is in this answer and nowhere
// else, ever.
func (s *Server) handleMachineAdd(w http.ResponseWriter, r *http.Request) {
	info := s.machineAdmin(w, r)
	if info == nil {
		return
	}
	actor := info.Agent
	var body struct {
		Name  string `json:"name"`
		Again bool   `json:"again"`
	}
	if !s.machineBody(w, r, info, &body) {
		return
	}
	a, err := s.machines.Add(body.Name, body.Again)
	if err != nil {
		writeMachineError(w, err)
		return
	}
	md := map[string]string{"machine": a.ID, "enrolment": a.EnrolmentID}
	if body.Again {
		md["again"] = "true"
	}
	s.auditMachine(r, actor, "machine.add", a.Name, md)
	machineOK(w, http.StatusCreated, map[string]any{
		"id": a.ID, "name": a.Name, "enrolment_id": a.EnrolmentID,
		"code": machine.FormatCode(a.Code), "expires_in": int(machine.CodeTTL / time.Second),
	}, a.Warned)
}

// machineView is one machine as an admin sees it.
func (s *Server) machineView(m machine.Listed) map[string]any {
	sockets := []map[string]any{}
	for _, name := range sortedSockets(m.Machine) {
		so := m.Sockets[name]
		_, err := s.acl.IdentityBySerial(so.Identity, so.Serial)
		sockets = append(sockets, map[string]any{"name": name, "identity": so.Identity, "identity_ok": err == nil})
	}
	v := map[string]any{
		"id": m.ID, "name": m.Name, "hostname": m.Hostname, "status": m.Status(),
		"fingerprint": "", "pending_fingerprint": "",
		"address_lock": m.AddressLock, "allowed_addresses": m.AllowedAddresses,
		"sockets": sockets, "rules": s.machineRules(m.ID), "last_seen": nil,
	}
	if m.Active != nil {
		v["fingerprint"] = m.Active.Fingerprint
	}
	if m.Pending != nil {
		v["pending_fingerprint"] = m.Pending.Fingerprint
	}
	if !m.LastSeen.IsZero() {
		v["last_seen"] = m.LastSeen.Format(time.RFC3339)
	}
	return v
}

// sortedSockets returns a machine's socket names in order.
func sortedSockets(m machine.Machine) []string {
	names := slices.Sorted(maps.Keys(m.Sockets))
	if names == nil {
		names = []string{}
	}
	return names
}

// handleMachineList: GET /v1/machines.
func (s *Server) handleMachineList(w http.ResponseWriter, r *http.Request) {
	if s.machineAdmin(w, r) == nil {
		return
	}
	list, warning := s.machines.List()
	views := []map[string]any{}
	for _, m := range list {
		views = append(views, s.machineView(m))
	}
	jsonOK(w, map[string]any{"storage_warning": warning || s.callerRules.Warning(), "machines": views})
}

// handleMachineConfirm: POST /v1/machines/{name}/confirm.
func (s *Server) handleMachineConfirm(w http.ResponseWriter, r *http.Request) {
	info := s.machineAdmin(w, r)
	if info == nil {
		return
	}
	actor := info.Agent
	var body struct {
		EnrolmentID   string `json:"enrolment_id"`
		Fingerprint   string `json:"fingerprint"`
		AcceptAddress bool   `json:"accept_address"`
	}
	if !s.machineBody(w, r, info, &body) {
		return
	}
	name := r.PathValue("name")
	changed, warned, err := s.machines.Confirm(name, body.EnrolmentID, body.Fingerprint, body.AcceptAddress, actor)
	if err != nil {
		writeMachineError(w, err)
		return
	}
	md := map[string]string{"enrolment": body.EnrolmentID, "fingerprint": body.Fingerprint}
	if body.AcceptAddress {
		md["accept_address"] = "true"
	}
	if changed {
		s.auditMachine(r, actor, "machine.confirm", name, md)
	}
	machineOK(w, http.StatusOK, map[string]any{"name": name, "status": "active"}, warned)
}

// handleMachineRemove: DELETE /v1/machines/{name}?id=mch_... The id makes a
// repeated request unable to hit a newer machine of the same name.
func (s *Server) handleMachineRemove(w http.ResponseWriter, r *http.Request) {
	info := s.machineAdmin(w, r)
	if info == nil {
		return
	}
	actor := info.Agent
	name, id := r.PathValue("name"), r.URL.Query().Get("id")
	if !machine.ValidID(id) {
		writeMachineCode(w, machine.CodeInvalid, "the machine's id is required: ?id=mch_...", http.StatusBadRequest)
		return
	}
	warned, err := s.machines.Remove(name, id)
	if err != nil {
		writeMachineError(w, err)
		return
	}
	if err := s.callerRules.Drop(id); err != nil { // they count for nothing now
		log.Printf("machines: the rules of the removed machine %s stay in the file: %v", id, errors.Join(err, errors.Unwrap(err)))
	}
	s.auditMachine(r, actor, "machine.remove", name, map[string]string{"machine": id})
	machineOK(w, http.StatusOK, map[string]any{"removed": name, "id": id}, warned)
}

// handleMachineAddresses: PUT /v1/machines/{name}/addresses.
func (s *Server) handleMachineAddresses(w http.ResponseWriter, r *http.Request) {
	info := s.machineAdmin(w, r)
	if info == nil {
		return
	}
	actor := info.Agent
	var body struct {
		Addresses []string `json:"addresses"`
		Any       bool     `json:"any"`
	}
	if !s.machineBody(w, r, info, &body) {
		return
	}
	m, warned, err := s.machines.SetAddresses(r.PathValue("name"), body.Addresses, body.Any)
	if err != nil {
		writeMachineError(w, err)
		return
	}
	md := map[string]string{"machine": m.ID, "addresses": "any"}
	if m.AddressLock {
		md["addresses"] = joinSorted(m.AllowedAddresses)
	}
	s.auditMachine(r, actor, "machine.addresses", m.Name, md)
	view := machine.Listed{Machine: m}
	if now, ok := s.machines.Get(m.Name); ok && now.ID == m.ID {
		view.LastSeen = now.LastSeen
	}
	machineOK(w, http.StatusOK, s.machineView(view), warned)
}

// handleMachineAllow: PUT /v1/machines/{name}/sockets/{socket}. The mapping is
// made only once the identity's serial is on disk.
func (s *Server) handleMachineAllow(w http.ResponseWriter, r *http.Request) {
	info := s.machineAdmin(w, r)
	if info == nil {
		return
	}
	actor := info.Agent
	var body struct {
		Identity string `json:"identity"`
	}
	if !s.machineBody(w, r, info, &body) {
		return
	}
	name, socket := r.PathValue("name"), r.PathValue("socket")
	if !machine.ValidSocket(socket) {
		writeMachineCode(w, machine.CodeInvalid, "a socket name is 1 to 48 of a-z, 0-9, dot, underscore and dash, starting with a letter or digit", http.StatusBadRequest)
		return
	}
	m, ok := s.machines.Get(name)
	if !ok {
		writeMachineCode(w, machine.CodeMachineNotFound, "there is no such machine", http.StatusNotFound)
		return
	}
	serial, err := s.acl.EnsureSerial(body.Identity)
	if errors.Is(err, acl.ErrAgentNotFound) {
		writeMachineCode(w, CodeIdentityNotFound, "there is no such identity", http.StatusNotFound)
		return
	}
	if err != nil {
		log.Printf("machines: saving the serial of %q: %v", body.Identity, err)
		writeMachineCode(w, machine.CodeSaveFailed, "the identity could not be saved; nothing was allowed", http.StatusInternalServerError)
		return
	}
	warned, err := s.machines.Allow(name, m.ID, socket, body.Identity, serial)
	if err != nil {
		writeMachineError(w, err)
		return
	}
	s.auditMachine(r, actor, "machine.allow", name, map[string]string{"socket": socket, "identity": body.Identity})
	machineOK(w, http.StatusOK, map[string]any{"machine": name, "socket": socket, "identity": body.Identity}, warned)
}

// handleMachineDisallow: DELETE /v1/machines/{name}/sockets/{socket}.
func (s *Server) handleMachineDisallow(w http.ResponseWriter, r *http.Request) {
	info := s.machineAdmin(w, r)
	if info == nil {
		return
	}
	actor := info.Agent
	name, socket := r.PathValue("name"), r.PathValue("socket")
	warned, err := s.machines.Disallow(name, socket)
	if err != nil {
		writeMachineError(w, err)
		return
	}
	s.auditMachine(r, actor, "machine.disallow", name, map[string]string{"socket": socket})
	machineOK(w, http.StatusOK, map[string]any{"machine": name, "socket": socket, "removed": true}, warned)
}
