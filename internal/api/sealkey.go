package api

import (
	"errors"
	"net/http"

	"github.com/phoenixsec/phoenix/internal/crypto"
	"github.com/phoenixsec/phoenix/internal/grant"
	"github.com/phoenixsec/phoenix/internal/policy"
	"github.com/phoenixsec/phoenix/internal/session"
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

// sealKeyFingerprint names a key without giving it: presenting a key is what
// require_sealed asks for, so a token alone must not be able to look it up. ""
// for no key.
func sealKeyFingerprint(key string) string {
	pub, err := crypto.DecodeSealKey(key)
	if err != nil {
		return ""
	}
	return session.SealKeyFingerprint(pub[:])
}

// decodeBroughtKey is the key sent with a request in its usual spelling, or ""
// when none was.
func decodeBroughtKey(sent string) (string, error) {
	if sent == "" {
		return "", nil
	}
	pub, err := crypto.DecodeSealKey(sent)
	if err != nil {
		return "", err
	}
	return crypto.EncodeSealKey(pub), crypto.CheckSealPublicKey(pub)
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

// keyWouldHelp reports whether a key is all this caller lacks for one of paths,
// so there is something to ask for even where its access list allows the read.
func (s *Server) keyWouldHelp(r *http.Request, info *authInfo, paths []string) bool {
	for _, p := range paths {
		var denied *policy.DeniedError
		if errors.As(s.attestFull(r, p, info, false), &denied) && denied.SealedRequired {
			return true
		}
	}
	return false
}
