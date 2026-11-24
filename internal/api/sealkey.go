package api

import (
	"net/http"

	"github.com/phoenixsec/phoenix/internal/crypto"
	"github.com/phoenixsec/phoenix/internal/grant"
)

// An agent's first request can bring its seal key: the client made the pair and
// sends the public half. A yes registers it (internal/grant/always.go), for the
// token that asked. A request never replaces a key the agent already has.

const sealKeyExistsDetail = "this agent already has a different seal key, and a request never replaces one. " +
	"Use the key file it has (PHOENIX_SEAL_KEY), or an admin replaces the key with phoenix keypair generate <agent> --force"

// sealKeyOf is the agent's registered seal key in its usual spelling, or "".
func (s *Server) sealKeyOf(agent string) string {
	k, err := s.acl.GetAgentSealKey(agent)
	if err != nil || k == "" {
		return ""
	}
	if pub, err := crypto.DecodeSealKey(k); err == nil {
		return crypto.EncodeSealKey(pub)
	}
	return k
}

// hasSealKey reports whether the agent has a registered seal key.
func (s *Server) hasSealKey(agent string) bool { return s.sealKeyOf(agent) != "" }

// broughtKey is the key a new request should register: what the caller sent,
// when the agent has none. "" when it sent none or sent the one it has. An error
// is why the request is refused.
func (s *Server) broughtKey(agent, sent string) (string, *ApprovalError) {
	if sent == "" {
		return "", nil
	}
	pub, err := crypto.DecodeSealKey(sent)
	if err != nil {
		return "", &ApprovalError{CodeInvalidRequest, "seal_public_key is not a base64 X25519 public key", http.StatusBadRequest}
	}
	key := crypto.EncodeSealKey(pub)
	switch s.sealKeyOf(agent) {
	case "":
		return key, nil
	case key:
		return "", nil
	}
	return "", &ApprovalError{CodeSealKeyExists, sealKeyExistsDetail, http.StatusConflict}
}

// NewSealKey says what a yes to rq would do with the key it brings: key is the
// one that would be registered ("" when there is nothing to register, or the
// token that asked was replaced), and blocked is set when the agent has another
// one, so a yes is refused.
func (s *Server) NewSealKey(rq grant.Request) (key string, blocked bool) {
	if rq.SealKey == "" || !s.RequestTokenCurrent(rq) {
		return "", false
	}
	switch s.sealKeyOf(rq.Agent) {
	case "":
		return rq.SealKey, false
	case rq.SealKey:
		return "", false
	}
	return "", true
}

// checkNewKey refuses a yes that would register a key the answerer was not
// shown (a client from before requests could bring one), or replace one.
func (s *Server) checkNewKey(rq grant.Request, shown string) *ApprovalError {
	key, blocked := s.NewSealKey(rq)
	switch {
	case blocked:
		return &ApprovalError{CodeSealKeyExists, sealKeyExistsDetail, http.StatusConflict}
	case key != "" && key != shown:
		return &ApprovalError{CodeSealKeyNotShown, "a yes would register the key this request brings, so the answer must say which key it saw; " +
			"reload the page, or update the phoenix CLI", http.StatusConflict}
	}
	return nil
}

// keyWouldHelp reports whether a path needs sealed delivery, so an agent with no
// key has something to ask for even where its access list allows the read.
func (s *Server) keyWouldHelp(paths []string) bool {
	if s.policy == nil {
		return false
	}
	for _, p := range paths {
		if rule, _ := s.policy.RuleFor(p); rule != nil && rule.RequireSealed {
			return true
		}
	}
	return false
}
