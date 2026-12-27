package api

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/phoenixsec/phoenix/internal/audit"
	"github.com/phoenixsec/phoenix/internal/grant"
	"github.com/phoenixsec/phoenix/internal/localops"
	"github.com/phoenixsec/phoenix/internal/machine"
	"github.com/phoenixsec/phoenix/internal/recognize"
	"github.com/phoenixsec/phoenix/internal/settings"
)

// The front gate for machine keys. A request with one never reaches the router
// unless it is one of the few in internal/localops and everything here said
// yes. Who the caller is gets worked out again on every request.

const (
	machineScheme = "PhoenixMachine"
	// machineDenialHeader marks every refusal the gate writes. The local
	// service uses it to tell "the gate refused" from "the handler answered".
	// Handlers never set it.
	machineDenialHeader = "X-Phoenix-Denial-Origin"
	machineDenialOrigin = "machine-gate"

	callerFactsHeader = "X-Phoenix-Caller"
	maxCallerFacts    = 256
)

// callerFacts is what the local service says about a caller. For one on a named
// socket uid is only for the log. For one on the common socket Seen holds what
// the rules judge, and there is no name.
type callerFacts struct {
	Socket string
	UID    uint32
	Seen   *recognize.Facts
}

type machineInfoKey struct{}

// machineInfo returns the gate's auth result for this request, or nil.
func machineInfo(r *http.Request) *authInfo {
	info, _ := r.Context().Value(machineInfoKey{}).(*authInfo)
	return info
}

// contextWithMachine is r's context with the gate's auth result.
func contextWithMachine(r *http.Request, info *authInfo) context.Context {
	return context.WithValue(r.Context(), machineInfoKey{}, info)
}

// hasMachineScheme reports whether any Authorization value is a machine key.
func hasMachineScheme(r *http.Request) bool {
	for _, v := range r.Header.Values("Authorization") {
		if strings.HasPrefix(v, machineScheme+" ") {
			return true
		}
	}
	return false
}

// machineRefusal is one refusal by the gate. Fields of the audit line are
// filled in as they become known.
type machineRefusal struct {
	status       int
	code, detail string
	metadata     map[string]string // nil: not audited
	host         string
}

// refuseMachine writes a refusal and, from the key check on, its audit line.
func (s *Server) refuseMachine(w http.ResponseWriter, r *http.Request, d machineRefusal) {
	w.Header().Set(machineDenialHeader, machineDenialOrigin)
	w.Header().Set("Cache-Control", "no-store")
	ref := ""
	if d.metadata != nil {
		b := make([]byte, 4)
		_, _ = rand.Read(b)
		ref = hex.EncodeToString(b)
		d.metadata["ref"] = ref
		s.logAudit(s.audit.Log(audit.Entry{
			Action: "machine.auth", Path: r.URL.Path, Status: "denied", Reason: d.code,
			IP: clientIP(r), Metadata: d.metadata, Caller: audit.Caller{Host: d.host},
		}))
	}
	jsonDeniedRef(w, "access_denied", d.code, d.detail, machineRemedy[d.code], nextStepFor(d.code), ref, d.status)
}

// serveMachine handles every request that presents a machine key. It never
// falls through to the router on a refusal.
func (s *Server) serveMachine(w http.ResponseWriter, r *http.Request) {
	// 1. Only over HTTPS, before anything is looked up.
	if r.TLS == nil {
		s.refuseMachine(w, r, machineRefusal{status: http.StatusBadRequest, code: CodeMachineTLSRequired,
			detail: "machine keys are only accepted over HTTPS"})
		return
	}
	// 2. One credential, one set of facts.
	auth := r.Header.Values("Authorization")
	facts := r.Header.Values(callerFactsHeader)
	if len(auth) != 1 || len(facts) > 1 {
		s.refuseMachine(w, r, machineRefusal{status: http.StatusBadRequest, code: machine.CodeInvalid,
			detail: "send exactly one Authorization header and at most one " + callerFactsHeader})
		return
	}
	// 3. Only listed operations; the same answer whoever asks.
	op, ok := localops.Match(r.Method, r.RequestURI)
	if !ok {
		s.refuseMachine(w, r, machineRefusal{status: http.StatusForbidden, code: CodeOperationNotAvailable,
			detail: "this operation is not available to a machine's local service"})
		return
	}
	// 4. Slowed down after wrong keys.
	ip := clientIP(r)
	if !s.machineAllowed(w, r, ip, true) {
		return
	}
	// 5. The key. Only the active one may carry data.
	id, key, _ := strings.Cut(strings.TrimPrefix(auth[0], machineScheme+" "), ":")
	md := map[string]string{}
	if machine.ValidID(id) {
		md["machine"] = id
	}
	var m machine.Machine
	state := machine.KeyUnknown
	if s.machines != nil {
		m, state = s.machines.Authenticate(id, key)
	}
	refuse := func(status int, code, detail string) {
		s.refuseMachine(w, r, machineRefusal{status: status, code: code, detail: detail, metadata: md, host: m.Name})
	}
	if state == machine.KeyUnknown {
		s.machineRL.recordFailure(ip)
		refuse(http.StatusUnauthorized, CodeMachineUnknown, "this machine key is not known")
		return
	}
	name := m.Name
	m.Name = "" // not logged until the address was checked
	if state == machine.KeyPending && op.Forwarded {
		refuse(http.StatusForbidden, CodeMachineNotConfirmed, "this machine is not confirmed yet")
		return
	}
	// 6. The address.
	m.Name = name
	addr, err := machine.NormalizeAddress(ip)
	allowed := err == nil && m.AddressAllowed(addr)
	if state == machine.KeyPending {
		allowed = err == nil && addr == m.Pending.EnrolAddress
	}
	if !allowed {
		refuse(http.StatusForbidden, CodeMachineAddress, "this machine key is not accepted from this address")
		return
	}
	s.machineRL.recordSuccess(ip)
	// The Settings page can switch every machine off at once. Checked once the
	// key and address are, so the refusal has an audit line naming the machine.
	if s.switches.Off(settings.LocalService) {
		refuse(http.StatusServiceUnavailable, CodeLocalServiceOff, "the local service is switched off on this server")
		return
	}
	if op.ID == localops.Config {
		// From here the last check (switches.go) covers the answer too.
		if rc, ok := r.Context().Value(callerKey{}).(*requestCaller); ok {
			rc.machine = md
			rc.caller.Host = m.Name
		}
		s.writeMachineConfig(w, m, state)
		return
	}
	// 7. What the local service says about the caller.
	f, err := parseCallerFacts(r.Header.Get(callerFactsHeader))
	if err != nil {
		refuse(http.StatusBadRequest, CodeCallerFactsInvalid, "the caller facts are not valid")
		return
	}
	// 8. Which identity the socket is, or the caller on the common one.
	var so machine.Socket
	origin, binding := grant.Origin{Machine: m.Name, Socket: f.Socket}, ""
	if f.Seen != nil {
		d, no := s.recognizeCaller(m, *f.Seen, md)
		if no != nil {
			refuse(no.status, no.code, no.detail)
			return
		}
		so = machine.Socket{Identity: d.Rule.Identity, Serial: d.Rule.Serial}
		origin, binding = ruleOrigin(m, *f.Seen, d), d.Rule.Binding(m, f.UID)
	} else {
		md["socket"], md["uid"] = f.Socket, strconv.FormatUint(uint64(f.UID), 10)
		if so, ok = m.Sockets[f.Socket]; !ok {
			refuse(http.StatusForbidden, CodeNotRecognized, "this caller is not recognized")
			return
		}
		binding = m.Binding(f.Socket)
	}
	// 9. Still that very identity.
	agent, err := s.acl.IdentityBySerial(so.Identity, so.Serial)
	if err != nil {
		refuse(http.StatusForbidden, CodeIdentityChanged, "the identity this caller was allowed as is gone or was replaced")
		return
	}
	// 10. The auth result, for the handlers and for every audit line.
	info := &authInfo{
		Agent: so.Identity, Serial: so.Serial, UsedMachine: true, Machine: m, Socket: f.Socket, Facts: f, Origin: origin, Binding: binding,
		Labels: agent.Labels,
		Caller: audit.Caller{Who: agent.Who, Authority: agent.Authority, Host: m.Name, Attested: true},
	}
	if rc, ok := r.Context().Value(callerKey{}).(*requestCaller); ok {
		rc.agent, rc.caller, rc.machine = info.Agent, info.Caller, md
	}
	s.machines.Seen(m.ID)
	if s.afterMachineAuth != nil {
		s.afterMachineAuth()
	}
	// 11.
	r = r.WithContext(contextWithMachine(r, info))
	// A future, more specific mux route below /metadata/ must never gain
	// machine access just because its path is also a valid secret name.
	if op.ID == localops.Metadata {
		s.handleSecretMetadata(w, r)
		return
	}
	s.mux.ServeHTTP(w, r)
}

// machineAllowed checks the limiter for machine credentials, which is separate
// from the one for tokens, and answers 429 when the address must wait.
func (s *Server) machineAllowed(w http.ResponseWriter, r *http.Request, ip string, gate bool) bool {
	wait := s.machineRL.wait(ip)
	if wait <= 0 {
		return true
	}
	w.Header().Set("Retry-After", strconv.Itoa(max(1, int(math.Ceil(wait.Seconds())))))
	d := machineRefusal{status: http.StatusTooManyRequests, code: CodeMachineRateLimited,
		detail: "too many wrong machine keys or enrolment codes from this address; try again later"}
	if gate {
		s.refuseMachine(w, r, d)
	} else {
		writeMachineCode(w, d.code, d.detail, d.status)
	}
	return false
}

// writeMachineConfig answers the local service asking about itself. Socket
// names are only for a confirmed machine.
func (s *Server) writeMachineConfig(w http.ResponseWriter, m machine.Machine, state machine.KeyState) {
	w.Header().Set("Cache-Control", "no-store")
	s.machines.Seen(m.ID)
	if state == machine.KeyPending {
		jsonOK(w, map[string]any{"status": "awaiting_confirm", "name": m.Name})
		return
	}
	c := map[string]any{"status": "active", "name": m.Name, "sockets": sortedSockets(m)}
	if len(s.callerRules.For(m.ID)) > 0 {
		c["recognize"] = true // callers on the common socket can be somebody
	}
	jsonOK(w, c)
}

var factsHeaderRE = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// parseCallerFacts reads the facts header strictly: every field present,
// nothing else. There are two kinds, with a version of their own.
func parseCallerFacts(h string) (callerFacts, error) {
	if seen, err := recognize.ParseFacts(h); err == nil {
		return callerFacts{UID: seen.UID, Seen: &seen}, nil
	}
	if h == "" || len(h) > maxCallerFacts || !factsHeaderRE.MatchString(h) {
		return callerFacts{}, errors.New("missing, too long or not base64url")
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(h)
	if err != nil {
		return callerFacts{}, err
	}
	var f struct {
		V      *int    `json:"v"`
		Socket *string `json:"socket"`
		UID    *uint32 `json:"uid"`
	}
	if err := decodeStrict(strings.NewReader(string(b)), &f); err != nil {
		return callerFacts{}, err
	}
	if f.V == nil || *f.V != 1 || f.Socket == nil || !machine.ValidSocket(*f.Socket) || f.UID == nil || *f.UID == math.MaxUint32 {
		return callerFacts{}, errors.New("a field is missing or not valid")
	}
	return callerFacts{Socket: *f.Socket, UID: *f.UID}, nil
}

// decodeStrict decodes one JSON value with no unknown fields and nothing after.
func decodeStrict(r io.Reader, v any) error {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

// machineAuthError is authentication refusing a machine key where only a token
// may go. The gate lets none of those requests through; this is a second lock.
type machineAuthError struct{}

func (machineAuthError) Error() string { return "not available to a machine's local service" }

var errMachineScheme = fmt.Errorf("machine key reached a handler without passing the gate")
