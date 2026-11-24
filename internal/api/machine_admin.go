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
	writeAccessError(w, me.Code, me.Msg, status)
}

// handleMachineEnroll: POST /v1/machine/enroll. A machine redeems a one-time
// code for the key it just made, of which it sends only the hash.
func (s *Server) handleMachineEnroll(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.TLS == nil {
		jsonDenied(w, "request_failed", CodeMachineTLSRequired, "enrolment is only accepted over HTTPS", "use the server's https address", http.StatusBadRequest)
		return
	}
	if len(r.Header.Values("Authorization")) > 0 {
		writeAccessError(w, machine.CodeInvalid, "enrolment takes no Authorization header", http.StatusBadRequest)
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
		writeAccessError(w, machine.CodeInvalid, "send exactly code, key_hash and hostname", http.StatusBadRequest)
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
	jsonOK(w, map[string]string{"id": en.ID, "name": en.Name, "enrolment_id": en.EnrolmentID, "status": "awaiting_confirm"})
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
	for _, path := range []string{"machines", "agents"} {
		if s.authorize(info, path, acl.ActionAdmin) != nil {
			jsonError(w, "access denied: admin on machines and on agents required", http.StatusForbidden)
			return nil
		}
	}
	if !s.machinesOn(w) {
		return nil
	}
	return info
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
// the login still stands: a slow body can outlast it.
func (s *Server) machineBody(w http.ResponseWriter, r *http.Request, info *authInfo, v any) bool {
	if err := decodeStrict(http.MaxBytesReader(w, r.Body, 64<<10), v); err != nil {
		writeAccessError(w, machine.CodeInvalid, "invalid request body", http.StatusBadRequest)
		return false
	}
	return !s.writeLoginEnded(w, r, info)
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
		"sockets": sockets, "last_seen": nil,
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
	jsonOK(w, map[string]any{"storage_warning": warning, "machines": views})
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
	warned, err := s.machines.Confirm(name, body.EnrolmentID, body.Fingerprint, body.AcceptAddress, actor)
	if err != nil {
		writeMachineError(w, err)
		return
	}
	md := map[string]string{"enrolment": body.EnrolmentID, "fingerprint": body.Fingerprint}
	if body.AcceptAddress {
		md["accept_address"] = "true"
	}
	s.auditMachine(r, actor, "machine.confirm", name, md)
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
		writeAccessError(w, machine.CodeInvalid, "the machine's id is required: ?id=mch_...", http.StatusBadRequest)
		return
	}
	warned, err := s.machines.Remove(name, id)
	if err != nil {
		writeMachineError(w, err)
		return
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
	machineOK(w, http.StatusOK, s.machineView(machine.Listed{Machine: m}), warned)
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
		writeAccessError(w, machine.CodeInvalid, "a socket name is 1 to 48 of a-z, 0-9, dot, underscore and dash, starting with a letter or digit", http.StatusBadRequest)
		return
	}
	if !s.machines.Exists(name) {
		writeAccessError(w, machine.CodeMachineNotFound, "there is no such machine", http.StatusNotFound)
		return
	}
	serial, err := s.acl.EnsureSerial(body.Identity)
	if errors.Is(err, acl.ErrAgentNotFound) {
		writeAccessError(w, CodeIdentityNotFound, "there is no such identity", http.StatusNotFound)
		return
	}
	if err != nil {
		log.Printf("machines: saving the serial of %q: %v", body.Identity, err)
		writeAccessError(w, machine.CodeSaveFailed, "the identity could not be saved; nothing was allowed", http.StatusInternalServerError)
		return
	}
	warned, err := s.machines.Allow(name, socket, body.Identity, serial)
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

// machineWhoami is GET /v1/whoami for a caller on a machine's socket.
func (s *Server) machineWhoami(w http.ResponseWriter, r *http.Request, info *authInfo) {
	a, err := s.acl.IdentityBySerial(info.Agent, info.Serial)
	if err != nil {
		s.auditDenied(r, info, "whoami", "", clientIP(r), reasonIdentityChanged)
		writeIdentityChanged(w)
		return
	}
	jsonOK(w, map[string]any{
		"agent": info.Agent, "auth_method": "local-service",
		"machine": info.Machine.Name, "socket": info.Socket,
		"who": info.Caller.Who, "authority": info.Caller.Authority, "attested": info.Caller.Attested,
		"acl":             aclRules(a),
		"access_requests": map[string]any{"enabled": false},
		"grants":          []any{}, "pending_requests": []any{},
		"note": "requests and grants are not available through the local service yet",
	})
}
