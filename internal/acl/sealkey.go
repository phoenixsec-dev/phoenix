package acl

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// A seal key can come from an admin or with an access request. One that came
// with a request is registered by the answer to it, for the exact issue of the
// token that asked: give the agent a new token and the key is gone. A request
// never replaces a key the agent has; an admin can (SetAgentSealKey).
//
// A staged key is written before the answer is saved and sits in a field of its
// own, so no server, this version or an older one, seals anything to it. It is
// registered once the answer is safely on disk (always.go, internal/grant).

// ErrSealKeyExists means the agent has a different seal key already.
var ErrSealKeyExists = errors.New("agent has another seal key")

// SealKeyOrigin says which request a registered key came with.
type SealKeyOrigin struct {
	RequestID string    `json:"request_id"`
	By        string    `json:"by"`
	At        time.Time `json:"at"`
	// TokenIssue is the token, and the issue of it, the key counts for.
	TokenIssue string `json:"token_issue"`
}

// StagedSealKey is a key waiting for the answer that registers it.
type StagedSealKey struct {
	PublicKey string    `json:"public_key"`
	RequestID string    `json:"request_id"`
	By        string    `json:"by"`
	At        time.Time `json:"at"`
}

// checkSealKey refuses what is not a base64 X25519 public key.
func checkSealKey(publicKey string) error {
	raw, err := base64.StdEncoding.DecodeString(publicKey)
	if err != nil {
		return fmt.Errorf("invalid seal key encoding: %w", err)
	}
	if len(raw) != 32 {
		return fmt.Errorf("invalid seal key size: got %d bytes, want 32", len(raw))
	}
	return nil
}

// tokenIssue names the agent's token and which issue of it this is.
func (ag Agent) tokenIssue() string {
	sum := sha256.Sum256([]byte(ag.TokenHash + ":" + ag.CredentialID))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// sealKey is the key values are sealed to now, or "". A key that came with a
// request does not outlive its token, however the token was changed.
func (ag Agent) sealKey() string {
	if ag.SealKeyFrom != nil && ag.SealKeyFrom.TokenIssue != ag.tokenIssue() {
		return ""
	}
	return ag.SealPublicKey
}

// dropAskedKeys removes the keys that belong to the token being replaced.
func (ag *Agent) dropAskedKeys() {
	ag.StagedSealKey = nil
	if ag.SealKeyFrom != nil {
		ag.SealPublicKey, ag.SealKeyFrom = "", nil
	}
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
			ag.StagedSealKey = nil
		}
		return nil
	}
	ag.StagedSealKey = &StagedSealKey{PublicKey: key, RequestID: origin.RequestID, By: origin.By, At: origin.At}
	return nil
}

// keyStagedBy reports whether a key from that request is waiting.
func (ag Agent) keyStagedBy(requestID string) bool {
	return ag.StagedSealKey != nil && ag.StagedSealKey.RequestID == requestID
}

// finishKey registers the key a request staged when it is the one named and the
// agent still has none. Either way it is no longer waiting. It reports whether
// the record changed.
func (ag *Agent) finishKey(requestID, key string) bool {
	if !ag.keyStagedBy(requestID) {
		return false
	}
	k := ag.StagedSealKey
	ag.StagedSealKey = nil
	if k.PublicKey == key && ag.sealKey() == "" {
		ag.SealPublicKey = k.PublicKey
		ag.SealKeyFrom = &SealKeyOrigin{RequestID: k.RequestID, By: k.By, At: k.At, TokenIssue: ag.tokenIssue()}
	}
	return true
}
