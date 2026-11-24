package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/phoenixsec/phoenix/internal/crypto"
	"github.com/phoenixsec/phoenix/internal/fsutil"
)

// An agent needs no setup before its first request: phoenix request (and the
// MCP tool) makes the agent's seal key here, keeps the private half in a file
// only this account can read, and sends the public half along. A yes registers
// it, and from then on this CLI uses it by itself. PHOENIX_SEAL_KEY, when set,
// names the key to use instead and nothing is made.

// keyDir is where this machine keeps agents' seal keys, one file per agent.
// PHOENIX_KEY_DIR moves it, for hosts where the home folder is read-only.
func keyDir() (string, error) {
	if d := os.Getenv("PHOENIX_KEY_DIR"); d != "" {
		return d, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", errors.New("no home folder; set PHOENIX_KEY_DIR to a folder only this agent can write")
	}
	return filepath.Join(home, ".config", "phoenix", "keys"), nil
}

var plainKeyName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._@-]{0,99}$`)

// keptKeyPath is the file agent's key is kept in. The name comes from the
// server, so one that is not a plain file name is hashed.
func keptKeyPath(agent string) (string, error) {
	dir, err := keyDir()
	if err != nil {
		return "", err
	}
	if !plainKeyName.MatchString(agent) {
		sum := sha256.Sum256([]byte(agent))
		agent = "agent-" + hex.EncodeToString(sum[:])
	}
	return filepath.Join(dir, agent+".seal.key"), nil
}

// loadKeptKey reads a kept key. The folder must not be writable by others: they
// could put their own key there.
func loadKeptKey(path string) (*[32]byte, error) {
	fi, err := os.Stat(filepath.Dir(path))
	if errors.Is(err, os.ErrNotExist) {
		return nil, crypto.ErrSealKeyFileNotFound
	}
	if err != nil {
		return nil, err
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("others can write to %s (mode %04o); make it 0700 or set PHOENIX_KEY_DIR to a folder only this agent can write",
			filepath.Dir(path), fi.Mode().Perm())
	}
	return crypto.LoadSealPrivateKey(path)
}

// makeKeptKey makes a key and keeps it at path. If another run made one first,
// that one is used: a key file is never replaced here.
func makeKeptKey(path string) (*[32]byte, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	// Before writing, so nothing is put in a folder that is refused anyway.
	if priv, err := loadKeptKey(path); !errors.Is(err, crypto.ErrSealKeyFileNotFound) {
		return priv, err
	}
	kp, err := crypto.GenerateSealKeyPair()
	if err != nil {
		return nil, err
	}
	err = fsutil.WriteFileNew(path, []byte(crypto.EncodeSealKey(&kp.PrivateKey)), 0o600)
	if err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	return loadKeptKey(path)
}

// ownIdentity is what whoami says about the agent itself.
type ownIdentity struct {
	Agent  string `json:"agent"`
	Access struct {
		Enabled bool `json:"enabled"`
		// The registered key, "" for none. Nil from a server that does not
		// take keys with requests.
		SealPublicKey *string `json:"seal_public_key"`
	} `json:"access_requests"`
}

// fetchOwnIdentity asks the server who the agent is, with the agent's own
// token. ok is false when it did not say; the call that follows reports why.
func fetchOwnIdentity() (me ownIdentity, ok bool) {
	tok := ownToken()
	if tok == "" {
		tok = currentToken()
	}
	if tok == "" || strings.HasPrefix(tok, "phxs_") {
		return me, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := sendAPIRequest(ctx, tok, "GET", "/v1/whoami", nil, false, nil)
	if err != nil {
		return me, false
	}
	defer resp.Body.Close()
	ok = resp.StatusCode == http.StatusOK && json.NewDecoder(resp.Body).Decode(&me) == nil && me.Agent != ""
	return me, ok
}

// ownSealKey is the key the agent itself (not a role session) reads with:
// PHOENIX_SEAL_KEY, or the kept one once it is the one registered. A kept key
// that nobody said yes to is not used, so a read that works plain goes on
// working.
func ownSealKey() (*[32]byte, error) {
	if os.Getenv("PHOENIX_SEAL_KEY") != "" {
		return loadSealKey()
	}
	dir, err := keyDir()
	if err != nil {
		return nil, nil // nowhere to keep one, so there is none
	}
	if files, _ := filepath.Glob(filepath.Join(dir, "*.seal.key")); len(files) == 0 {
		return nil, nil // spares everyone else the question
	}
	me, ok := fetchOwnIdentity()
	if !ok || me.Access.SealPublicKey == nil || *me.Access.SealPublicKey == "" {
		return nil, nil
	}
	path, err := keptKeyPath(me.Agent)
	if err != nil {
		return nil, err
	}
	priv, err := loadKeptKey(path)
	if errors.Is(err, crypto.ErrSealKeyFileNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if publicOf(priv) != *me.Access.SealPublicKey {
		return nil, nil
	}
	return priv, nil
}

// publicOf is the public half of a private key, as sent.
func publicOf(priv *[32]byte) string { return crypto.EncodeSealKey(crypto.DeriveSealPublicKey(priv)) }

// askKey is the key a request brings.
type askKey struct {
	public string // "" = none
	path   string // where the private half is
	note   string // for the agent: why there is none, or that it may not work
}

// keyForRequest is the key to send with a request, made now if this agent has
// none anywhere. A key that cannot be kept or read does not stop the request:
// the server says whether it needs one, and note says what is wrong here. Only a
// PHOENIX_SEAL_KEY that cannot be read does.
func keyForRequest() (askKey, error) {
	if file := os.Getenv("PHOENIX_SEAL_KEY"); file != "" {
		priv, err := loadSealKey()
		if err != nil {
			return askKey{}, fmt.Errorf("loading seal key: %w", err)
		}
		return askKey{public: publicOf(priv), path: file}, nil
	}
	me, ok := fetchOwnIdentity()
	if !ok || me.Access.SealPublicKey == nil || !me.Access.Enabled {
		return askKey{}, nil
	}
	path, err := keptKeyPath(me.Agent)
	if err != nil {
		return askKey{note: "no key: " + err.Error()}, nil
	}
	priv, err := loadKeptKey(path)
	if errors.Is(err, crypto.ErrSealKeyFileNotFound) {
		if *me.Access.SealPublicKey != "" {
			return askKey{note: "this agent's seal key is registered but not at " + path + " and PHOENIX_SEAL_KEY is not set; " +
				"phoenix exec needs it to use what is approved"}, nil
		}
		priv, err = makeKeptKey(path)
	}
	if err != nil {
		return askKey{note: fmt.Sprintf("this request brings no key: %v. Fix that, or set PHOENIX_KEY_DIR to a folder only this agent can write", err)}, nil
	}
	return askKey{public: publicOf(priv), path: path}, nil
}

// missingKeyHint is what to do when the server only hands a value over sealed
// and this command had no key.
func missingKeyHint() string {
	if os.Getenv("PHOENIX_SEAL_KEY") != "" {
		return ""
	}
	me, ok := fetchOwnIdentity()
	switch {
	case !ok || me.Access.SealPublicKey == nil:
		return "set PHOENIX_SEAL_KEY to this agent's seal key file, then run the same command again"
	case *me.Access.SealPublicKey == "":
		return "this agent has no seal key yet: ask with phoenix request <path>, which brings one"
	}
	path, err := keptKeyPath(me.Agent)
	if err != nil {
		path = "this machine"
	}
	return "this agent's seal key is not at " + path + ": set PHOENIX_SEAL_KEY to it, or copy it there. " +
		"If it is lost, an admin replaces it with phoenix keypair generate <agent> --force"
}
