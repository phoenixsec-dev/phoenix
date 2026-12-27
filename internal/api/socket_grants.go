package api

import "github.com/phoenixsec/phoenix/internal/grant"

// socketCurrent rechecks both stores, including for requests being approved
// after the original caller disconnected. Names alone never confer access.
func (s *Server) socketCurrent(o grant.Origin, agent, fp string) bool {
	if s.machines == nil || fp == "" {
		return false
	}
	m, ok := s.machines.Get(o.Machine)
	if ok && o.Rule != "" {
		return s.ruleCurrent(m.Machine, o, agent, fp)
	}
	if !ok || m.Binding(o.Socket) != fp {
		return false
	}
	so := m.Sockets[o.Socket]
	if so.Identity != agent {
		return false
	}
	_, err := s.acl.IdentityBySerial(agent, so.Serial)
	return err == nil
}

// socketCaller captures the binding authenticated by the gate, never a later
// lookup by name that might refer to a replacement.
func socketCaller(info *authInfo, ip string) grant.Caller {
	return grant.Caller{Agent: info.Agent, SourceIP: ip, AuthMethod: grant.AuthSocket,
		Origin: info.Origin, CredentialFP: info.Binding}
}

// socketLive checks an in-flight caller against the current mapping.
func (s *Server) socketLive(info *authInfo) bool {
	c := socketCaller(info, "")
	return s.socketCurrent(c.Origin, c.Agent, c.CredentialFP)
}

// requestHasKey excludes keys registered by a bearer request from socket use.
func (s *Server) requestHasKey(rq grant.Request) bool {
	if rq.AuthMethod != grant.AuthSocket {
		return rq.SealKey != "" || s.hasSealKey(rq.Agent)
	}
	a, err := s.acl.GetAgent(rq.Agent)
	return err == nil && a.SealPublicKey != "" && s.RequestTokenCurrent(rq)
}

// originView adds how a caller of a machine's local service came in: its socket,
// or the rule that recognized it and what it was.
func originView(v map[string]any, o grant.Origin) {
	v["machine"] = o.Machine
	if o.Rule == "" {
		v["socket"] = o.Socket
		return
	}
	v["rule"], v["uid"], v["login"], v["program"], v["folder"] = o.Rule, o.UID, o.Login, o.Program, o.Folder
}
