package grant

import (
	"strconv"
	"time"
)

// Origin names the mapping to look up. Only its credential fingerprint
// proves ownership. Bearer requests leave both names empty.
type Origin struct {
	Machine string `json:"machine,omitempty"`
	Socket  string `json:"socket,omitempty"`
	// Instead of a socket: the rule that recognized the caller, and its user
	// number. The rest only tells people what asked, at that moment.
	Rule    string `json:"rule,omitempty"`
	UID     uint32 `json:"uid,omitempty"`
	Login   string `json:"login,omitempty"`
	Program string `json:"program,omitempty"`
	Folder  string `json:"folder,omitempty"`
	Unit    string `json:"unit,omitempty"`
	Match   string `json:"match,omitempty"` // how it was recognized
	List    string `json:"list_version,omitempty"`
}

// Via says in words how a caller came in, "" for one with a token.
func (o Origin) Via() string {
	switch {
	case o.Socket != "":
		return "socket " + o.Socket + " on " + o.Machine
	case o.Rule != "":
		who := "login " + o.Login
		if o.Login == "" {
			who = "user number " + strconv.FormatUint(uint64(o.UID), 10)
		}
		if o.Program != "" {
			who = o.Program + ", " + who
		}
		return who + " on " + o.Machine
	}
	return ""
}

// detail is an origin for the audit log.
func (o Origin) detail() map[string]string {
	d := map[string]string{"machine": o.Machine}
	if o.Rule == "" {
		d["socket"] = o.Socket
		return d
	}
	d["rule"], d["uid"] = o.Rule, strconv.FormatUint(uint64(o.UID), 10)
	for k, v := range map[string]string{"login": o.Login, "program": o.Program, "folder": o.Folder, "unit": o.Unit, "match": o.Match, "list_version": o.List} {
		if v != "" {
			d[k] = v
		}
	}
	return d
}

// SetSocketCheck connects the live machine and identity stores before serving
// requests or running background cleanup. Open's initial Tick has neither.
func (s *Store) SetSocketCheck(check func(Origin, string, string) bool) {
	s.socketCurrent = check
}

// live fails closed when the server cannot verify the original socket.
func (s *Store) live(o Origin, agent, fp string) bool {
	return fp != "" && s.socketCurrent != nil && s.socketCurrent(o, agent, fp)
}

// Owns separates each socket's history from other sockets and bearer history.
// Bearers retain the agent's bearer history across token replacements.
func (c Caller) Owns(method, fp string) bool {
	if method != AuthSocket && c.AuthMethod != AuthSocket {
		return true
	}
	return method == AuthSocket && c.AuthMethod == AuthSocket && fp != "" && c.CredentialFP == fp
}

// staleBearer checks the original token when the current caller cannot
// prove token replacement itself. Live tokens and sockets share the limit.
func (s *Store) staleBearer(r *Request, in CreateInput) bool {
	if in.AuthMethod == AuthBearer {
		return !r.sameToken(in.CredentialFP, in.IssueFP)
	}
	return s.opts.TokenCurrent != nil && !s.opts.TokenCurrent(*r)
}

const socketExpiryNote = "the socket or rule, the machine or the identity changed"

// socketChanged tells a caller how to get a fresh decision.
func socketChanged() error {
	return newErr(CodeCredentialChanged, "the socket or rule, the machine or the identity changed. Ask again")
}

// socketEnded checks pending requests against today's mapping.
func (s *Store) socketEnded(r *Request) bool {
	return r.AuthMethod == AuthSocket && !s.live(r.Origin, r.Agent, r.CredentialFP)
}

// grantEnded checks grants even before the next cleanup records their expiry.
func (s *Store) grantEnded(g *Grant) bool {
	return g.AuthMethod == AuthSocket && !s.live(g.Origin, g.Agent, g.CredentialFP)
}

// SocketMayAsk reports whether action may be asked for, and used, through a
// machine's socket: secrets, never a login.
func SocketMayAsk(action string) bool { return action == ActionReadValue || action == ActionLook }

// checkCredential runs under the transition lock, including after audit I/O.
func (s *Store) checkCredential(r *Request) error {
	if r.AuthMethod == AuthSocket {
		if !SocketMayAsk(r.Action) || r.SealKey != "" || s.socketEnded(r) {
			return socketChanged()
		}
	} else if s.opts.TokenCurrent != nil && !s.opts.TokenCurrent(*r) {
		return newErr(CodeCredentialChanged, "this agent's token was replaced after it asked; it has to ask again")
	}
	return nil
}

// requestView applies mapping expiry to a caller's copy.
func (s *Store) requestView(r *Request, now time.Time) Request {
	v := r.clone(now)
	if v.Status == StatusPending && s.socketEnded(r) {
		v.Status, v.DecidedAt, v.Note = StatusExpired, now, socketExpiryNote
	}
	return v
}

// currentGrant applies mapping expiry outside the publication lock.
func (s *Store) currentGrant(g *Grant) Grant {
	v := s.grantView(g)
	if v.State(s.now()) == GrantActive && s.grantEnded(g) {
		v.ExpiryRecorded = true
	}
	return v
}
