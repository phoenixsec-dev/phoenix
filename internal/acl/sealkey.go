package acl

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/phoenixsec/phoenix/internal/crypto"
)

// A seal key can come from an admin or with an access request. One that came
// with a request is registered by the answer to it, for the exact issue of the
// token that asked: give the agent a new token and the key is gone. A request
// never replaces a key the agent has; an admin can (SetAgentSealKey).
//
// It is kept apart from an admin's key, in a field servers from before this
// ignore. To them the agent has no key, so they can neither use one that is
// still waiting for its answer to be saved, nor turn one into a key that
// outlives its token.

// ErrSealKeyExists means the agent has a different seal key already.
var ErrSealKeyExists = errors.New("agent has another seal key")

// AskedSealKey is a seal key that came with an access request. Staged, nothing
// can use it; it is written before the answer is saved and counts once the
// answer is safely on disk (always.go, internal/grant).
type AskedSealKey struct {
	PublicKey  string    `json:"public_key"`
	RequestID  string    `json:"request_id"`
	By         string    `json:"by"`
	At         time.Time `json:"at"`
	TokenIssue string    `json:"token_issue"` // the token, and the issue of it, that asked
	Staged     bool      `json:"staged,omitempty"`
}

// checkSealKey refuses what is not a base64 X25519 public key that protects
// what is sealed to it.
func checkSealKey(publicKey string) error {
	raw, err := base64.StdEncoding.DecodeString(publicKey)
	if err != nil {
		return fmt.Errorf("invalid seal key encoding: %w", err)
	}
	if len(raw) != 32 {
		return fmt.Errorf("invalid seal key size: got %d bytes, want 32", len(raw))
	}
	return crypto.CheckSealPublicKey((*[32]byte)(raw))
}

// TokenIssue names the agent's token and which issue of it this is.
func (ag Agent) TokenIssue() string {
	sum := sha256.Sum256([]byte(ag.TokenHash + ":" + ag.CredentialID))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// sealKey is the key values are sealed to now, or "". A key that came with a
// request does not outlive its token, however the token was changed.
func (ag Agent) sealKey() string {
	if ag.SealPublicKey != "" {
		return ag.SealPublicKey
	}
	if k := ag.AskedSealKey; k != nil && !k.Staged && k.TokenIssue == ag.TokenIssue() {
		return k.PublicKey
	}
	return ""
}

// stageKey puts key on the record as waiting. An agent that has that very key
// needs nothing; "" clears what the request staged before.
func (ag *Agent) stageKey(origin AlwaysOrigin, key string) error {
	has := ag.sealKey()
	if key != "" && has != "" && has != key {
		return ErrSealKeyExists
	}
	if key == "" || has == key {
		if ag.keyStagedBy(origin.RequestID) {
			ag.AskedSealKey = nil
		}
		return nil
	}
	ag.AskedSealKey = &AskedSealKey{PublicKey: key, RequestID: origin.RequestID, By: origin.By, At: origin.At, TokenIssue: ag.TokenIssue(), Staged: true}
	return nil
}

// keyStagedBy reports whether a key from that request is waiting.
func (ag Agent) keyStagedBy(requestID string) bool {
	return ag.AskedSealKey != nil && ag.AskedSealKey.Staged && ag.AskedSealKey.RequestID == requestID
}

// finishKey registers the key a request staged when it is the one named, the
// token is still the one that asked and an admin set none. Either way it is no
// longer waiting. It reports whether the record changed.
func (ag *Agent) finishKey(requestID, key string) bool {
	if !ag.keyStagedBy(requestID) {
		return false
	}
	k := *ag.AskedSealKey
	ag.AskedSealKey = nil
	if k.PublicKey == key && k.TokenIssue == ag.TokenIssue() && ag.SealPublicKey == "" {
		k.Staged = false
		ag.AskedSealKey = &k
	}
	return true
}
