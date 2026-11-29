package acl

import (
	"errors"
	"fmt"

	"github.com/phoenixsec/phoenix/internal/crypto"
)

// Identities without a token, and checks tied to an identity's serial. A
// machine's socket is mapped to a name and a serial, so an identity deleted
// and made again under the same name never inherits the socket.

var (
	// ErrIdentityChanged means the name is gone or belongs to a newer identity.
	ErrIdentityChanged = errors.New("identity was removed or replaced")
	// ErrTokenInUse means another identity already has that token.
	ErrTokenInUse = errors.New("another identity already has that token")
)

// AddTokenlessAgent makes an identity that no token logs in as. It is used
// through a machine's socket. A failed save leaves it out of memory too.
func (a *ACL) AddTokenlessAgent(name string, permissions []Permission, labels LabelChange) error {
	labels, err := labels.Normalized(name)
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, exists := a.config.Agents[name]; exists {
		return ErrAgentExists
	}
	if err := a.handEditedLocked(); err != nil {
		return err
	}
	a.config.Agents[name] = Agent{
		Name:        name,
		Serial:      newRandomID(),
		Labels:      labels.applyTo(Labels{}),
		Permissions: permissions,
	}
	a.unsavedSerials = true
	return a.saveOrUndo(func() { delete(a.config.Agents, name) })
}

// RemoveToken takes an identity's token away and changes nothing else. It
// reports whether there was one. A token taken away stays dead in memory even
// when the save failed, so an error means a restart may bring it back.
func (a *ACL) RemoveToken(name string) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	agent, ok := a.config.Agents[name]
	if !ok {
		return false, ErrAgentNotFound
	}
	if agent.TokenHash == "" && !a.unsavedTokens[name] {
		return false, nil
	}
	if err := a.handEditedLocked(); err != nil { // before the token ends
		return false, err
	}
	agent.TokenHash, agent.CredentialID = "", ""
	a.config.Agents[name] = agent
	if a.path == "" {
		return true, nil
	}
	err := a.saveLocked() // clears a.unsavedTokens on success
	if err != nil {
		a.tokenUnsavedLocked(name)
	}
	return true, err
}

// SetToken gives an identity a token, replacing any it has, and changes
// nothing else. Even the same token counts as newly issued. When the save
// fails the old token stays dead and the new one is dropped.
func (a *ACL) SetToken(name, token string) error { return a.setToken(name, token, false) }

// SetOwnToken is SetToken for an identity replacing its own token. When the
// save fails the old token goes on working, as in UpdateOwnAgent.
func (a *ACL) SetOwnToken(name, token string) error { return a.setToken(name, token, true) }

func (a *ACL) setToken(name, token string, own bool) error {
	if token == "" {
		return errors.New("empty token")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	agent, ok := a.config.Agents[name]
	if !ok {
		return ErrAgentNotFound
	}
	if err := a.handEditedLocked(); err != nil { // before the old token ends
		return err
	}
	hash := crypto.HashToken(token)
	if a.tokenTakenLocked(name, hash) {
		return ErrTokenInUse
	}
	old := agent
	agent.TokenHash, agent.CredentialID = hash, newRandomID()
	a.config.Agents[name] = agent
	err := a.saveOrUndo(func() {
		agent = a.config.Agents[name] // keeps the serial the save gave it
		if own {
			agent.TokenHash, agent.CredentialID = old.TokenHash, old.CredentialID
		} else {
			agent.TokenHash, agent.CredentialID = "", ""
			a.tokenUnsavedLocked(name)
		}
		a.config.Agents[name] = agent
	})
	switch {
	case err == nil:
		return nil
	case own:
		return fmt.Errorf("%w: %w", ErrOwnNotSaved, err)
	}
	return fmt.Errorf("%w: %w", ErrReplacedNotSaved, err)
}

// tokenTakenLocked reports whether an identity other than name already has
// the token hash, so giving it to name would let one token log in as either.
// Every path that sets a token asks this first. Caller holds a.mu.
func (a *ACL) tokenTakenLocked(name, hash string) bool {
	for other, o := range a.config.Agents {
		if other != name && o.TokenHash == hash {
			return true
		}
	}
	return false
}

// tokenUnsavedLocked remembers that name lost its token in memory while the
// file may still have one, so that removing the token again retries the save.
// Caller holds a.mu.
func (a *ACL) tokenUnsavedLocked(name string) {
	if a.unsavedTokens == nil {
		a.unsavedTokens = map[string]bool{}
	}
	a.unsavedTokens[name] = true
}

// HasToken reports whether the identity has a token to log in with.
func (a *ACL) HasToken(name string) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.config.Agents[name].TokenHash != ""
}

// TokenGone reports whether the identity has no token and that is saved, so
// there is nothing left to remove.
func (a *ACL) TokenGone(name string) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	agent, ok := a.config.Agents[name]
	return ok && agent.TokenHash == "" && !a.unsavedTokens[name]
}

// EnsureSerial returns the identity's serial once it is on disk, giving it one
// first if needed. An error means it may not be there, so nothing may be tied
// to it yet.
func (a *ACL) EnsureSerial(name string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	agent, ok := a.config.Agents[name]
	if !ok {
		return "", ErrAgentNotFound
	}
	for other, o := range a.config.Agents {
		if other != name && o.Serial == agent.Serial {
			a.unsavedSerials = true // the save below gives both a new one
		}
	}
	if agent.Serial == "" {
		agent.Serial = newRandomID()
		a.config.Agents[name] = agent
		a.unsavedSerials = true
	}
	if a.path != "" && a.unsavedSerials {
		if err := a.saveLocked(); err != nil {
			return "", err
		}
	}
	// Read again: the save gives a new serial to one that two identities share.
	return a.config.Agents[name].Serial, nil
}

// bySerialLocked returns the record if name still is the identity with that
// serial. Caller holds a.mu.
func (a *ACL) bySerialLocked(name, serial string) (Agent, error) {
	agent, ok := a.config.Agents[name]
	if !ok || serial == "" || agent.Serial != serial {
		return Agent{}, ErrIdentityChanged
	}
	return agent, nil
}

// IdentityBySerial returns the identity's record, or ErrIdentityChanged.
func (a *ACL) IdentityBySerial(name, serial string) (*Agent, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	agent, err := a.bySerialLocked(name, serial)
	if err != nil {
		return nil, err
	}
	agent.Labels = agent.Labels.clone()
	return &agent, nil
}

// AuthorizeSerial is Authorize that also requires the serial to match.
func (a *ACL) AuthorizeSerial(name, serial, secretPath string, action Action) error {
	a.mu.RLock()
	defer a.mu.RUnlock()
	agent, err := a.bySerialLocked(name, serial)
	if err != nil {
		return err
	}
	return agent.authorize(secretPath, action)
}

// SealKeyBySerial is the key an admin registered for the identity, when the
// serial matches. A key that came with an access request is not one: it belongs
// to the token that asked, and a machine's caller is not that token.
func (a *ACL) SealKeyBySerial(name, serial string) (string, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	agent, err := a.bySerialLocked(name, serial)
	return agent.SealPublicKey, err
}
