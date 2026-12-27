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
	"syscall"
	"time"

	"github.com/phoenixsec/phoenix/internal/crypto"
	"github.com/phoenixsec/phoenix/internal/fsutil"
	"github.com/phoenixsec/phoenix/internal/session"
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

var plainKeyName = regexp.MustCompile(`^[a-z0-9_][a-z0-9._@-]{0,99}$`)

// keptKeyEnd is how kept keys' file names end. keypair generate ends its own in
// ".seal.key", so a kept key is never one of those, not even where file names
// ignore case.
const keptKeyEnd = "-seal.key"

// keptKeyPath is the file agent's key is kept in. The name comes from the
// server, so one that is not a plain lower-case file name is hashed: some file
// systems take Agent and agent for the same file. "+" is in no plain name, so no
// two agents share a file.
func keptKeyPath(agent string) (string, error) {
	dir, err := keyDir()
	if err != nil {
		return "", err
	}
	if !plainKeyName.MatchString(agent) {
		sum := sha256.Sum256([]byte(agent))
		agent = "+" + hex.EncodeToString(sum[:])
	}
	return filepath.Join(dir, agent+keptKeyEnd), nil
}

// loadKeptKey reads agent's kept key. The file and its folder must be ours (or
// root's), and the folder not writable by others: they could put their own key
// there. The file's owner is checked on the open file, so it cannot be swapped
// after the check, and the file must say it is agent's: anything else at that
// path (a file keypair generate wrote, or another agent's where file names
// ignore case) is refused.
func loadKeptKey(path, agent string) (*[32]byte, error) {
	if err := checkKeyDir(filepath.Dir(path)); errors.Is(err, os.ErrNotExist) {
		return nil, crypto.ErrSealKeyFileNotFound
	} else if err != nil {
		if _, serr := os.Lstat(path); errors.Is(serr, os.ErrNotExist) {
			return nil, crypto.ErrSealKeyFileNotFound // a bad folder without our file harms nobody
		}
		return nil, err
	}
	data, err := crypto.ReadSealKeyFileWith(fsutil.OpenNoFollow, path, func(fi os.FileInfo) error {
		if !trustedOwner(fi) {
			return fmt.Errorf("%s belongs to another account", path)
		}
		return nil
	})
	if errors.Is(err, syscall.ELOOP) {
		return nil, fmt.Errorf("%s is a link; a kept key must be a file of its own: %w", path, err)
	}
	if err != nil {
		return nil, err
	}
	owner, key, err := crypto.ParseKeptKey(data)
	if err == nil && owner != agent {
		err = fmt.Errorf("it is the key of %q", owner)
	}
	if err != nil {
		return nil, fmt.Errorf("%s is not this agent's kept key (%v). Leave it be: it may be another agent's", path, err)
	}
	return key, nil
}

// checkKeyDir refuses a key folder that other accounts could put a key in.
func checkKeyDir(dir string) error {
	fi, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !trustedOwner(fi) {
		return fmt.Errorf("%s belongs to another account", dir)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("others can write to %s (mode %04o)", dir, fi.Mode().Perm())
	}
	return nil
}

// ensureKeptKey returns the key kept at path, making it if there is none. If
// another run made one first, that one is used: a key file is never replaced
// here. It returns only once the key would survive a power cut, because its
// public half is sent next.
//
// It works on the folder's real path, with every link resolved: each folder
// made here is then a real folder above the key, and syncing that path up to /
// saves them all. Links on the way are the operator's to keep. The key file
// itself must not be a link.
func ensureKeptKey(path, agent string) (*[32]byte, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	dir, err := realDir(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	path = filepath.Join(dir, filepath.Base(path))
	priv, err := loadKeptKey(path, agent)
	if errors.Is(err, crypto.ErrSealKeyFileNotFound) {
		priv, err = makeKeptKey(path, agent)
	}
	if err != nil {
		return nil, err
	}
	// Every time, not only when made here: another run may have made the file or
	// a folder and not got this far.
	if err := syncAllDirs(dir); err != nil {
		return nil, fmt.Errorf("making sure the key is saved: %w. Set PHOENIX_KEY_DIR to a folder whose parent folders this account can read", err)
	}
	return priv, nil
}

// realDir is dir with every link resolved. A relative dir is taken from the real
// working folder, as the system does: "../keys" below a folder reached through a
// link is beside the folder the link points at.
func realDir(dir string) (string, error) {
	if !filepath.IsAbs(dir) {
		wd, err := os.Getwd()
		if err == nil {
			wd, err = filepath.EvalSymlinks(wd)
		}
		if err != nil {
			return "", err
		}
		dir = filepath.Join(wd, dir)
	}
	return filepath.EvalSymlinks(dir)
}

// makeKeptKey writes a new key for agent to path, or returns the one that got
// there first.
func makeKeptKey(path, agent string) (*[32]byte, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	// Before writing, so nothing is put in a folder that is refused anyway.
	if err := checkKeyDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	kp, err := crypto.GenerateSealKeyPair()
	if err != nil {
		return nil, err
	}
	err = fsutil.WriteFileNew(path, crypto.KeptKeyFile(agent, &kp.PrivateKey), 0o600)
	if err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	return loadKeptKey(path, agent)
}

// Test seams.
var (
	syncDir      = fsutil.SyncDir
	trustedOwner = fsutil.TrustedOwner
)

// syncAllDirs syncs dir and every folder above it, up to /. Then the key file's
// folder, and each folder's place in the one above, are on disk, whoever made
// them and whenever. Any folder that cannot be synced stops it.
func syncAllDirs(dir string) error {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	for {
		if err := syncDir(dir); err != nil {
			return err
		}
		up := filepath.Dir(dir)
		if up == dir {
			return nil
		}
		dir = up
	}
}

// ownIdentity is what whoami says about the agent itself.
type ownIdentity struct {
	Agent  string `json:"agent"`
	Access struct {
		Enabled bool `json:"enabled"`
		// The registered key, "" for none. Nil from a server that does not
		// take keys with requests.
		Fingerprint *string `json:"seal_key_fingerprint"`
	} `json:"access_requests"`
}

// takesKeys reports whether the server takes keys with requests.
func (me ownIdentity) takesKeys() bool { return me.Agent != "" && me.Access.Fingerprint != nil }

// fetchOwnIdentity asks the server who the agent is, with the agent's own
// token. The answer is empty when there is no such token or the server is too
// old to say.
func fetchOwnIdentity(ctx context.Context) (me ownIdentity, err error) {
	tok := ownToken()
	if tok == "" {
		tok = currentToken()
	}
	if tok == "" || strings.HasPrefix(tok, "phxs_") {
		return me, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	resp, err := sendAPIRequest(ctx, tok, "GET", "/v1/whoami", nil, false, nil)
	if err != nil {
		return me, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		if err = json.NewDecoder(resp.Body).Decode(&me); err == nil && me.Agent == "" {
			err = errors.New("the server did not say who this is")
		}
	case http.StatusNotFound: // from before whoami
	default:
		err = handleError(resp)
	}
	return me, err
}

// keepsKeys reports whether this machine keeps any key, which spares everyone
// else the question to the server. A default folder that this account may not
// look into holds no key of ours; one somebody set must be readable.
func keepsKeys() (bool, error) {
	dir, err := keyDir()
	if err != nil {
		return false, nil // nowhere to keep one, so there is none
	}
	files, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) || (errors.Is(err, os.ErrPermission) && os.Getenv("PHOENIX_KEY_DIR") == "") {
		return false, nil
	}
	for _, f := range files {
		if strings.HasSuffix(f.Name(), keptKeyEnd) {
			return true, nil
		}
	}
	return false, err
}

// ownSealKey is the key the agent itself (not a role session) reads with:
// PHOENIX_SEAL_KEY, or the kept one once it is the one registered. A kept key
// that nobody said yes to is not used, so a read that works plain goes on
// working. Not being able to find out is an error: guessing "no key" would read
// plain what should come sealed.
func ownSealKey() (*[32]byte, error) {
	if os.Getenv("PHOENIX_SEAL_KEY") != "" {
		return loadSealKey()
	}
	if any, err := keepsKeys(); err != nil || !any {
		return nil, err
	}
	me, err := fetchOwnIdentity(context.Background())
	if err != nil {
		return nil, fmt.Errorf("asking which key is registered: %w", err)
	}
	if !me.takesKeys() || *me.Access.Fingerprint == "" {
		return nil, nil
	}
	path, err := keptKeyPath(me.Agent)
	if err != nil {
		return nil, err
	}
	priv, err := loadKeptKey(path, me.Agent)
	if errors.Is(err, crypto.ErrSealKeyFileNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if fingerprintOf(publicOf(priv)) != *me.Access.Fingerprint {
		return nil, nil
	}
	return priv, nil
}

// fingerprintOf is how the server names a public key to its agent.
func fingerprintOf(public string) string {
	pub, err := crypto.DecodeSealKey(public)
	if err != nil {
		return ""
	}
	return session.SealKeyFingerprint(pub[:])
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
	if usesSocket() {
		return askKey{}, nil
	} // only an admin can register this identity's key
	if file := os.Getenv("PHOENIX_SEAL_KEY"); file != "" {
		priv, err := loadSealKey()
		if err != nil {
			return askKey{}, fmt.Errorf("loading seal key: %w", err)
		}
		return askKey{public: publicOf(priv), path: file}, nil
	}
	me, err := fetchOwnIdentity(context.Background())
	if err != nil || !me.takesKeys() || !me.Access.Enabled {
		return askKey{}, nil // the request itself says what is wrong
	}
	path, err := keptKeyPath(me.Agent)
	if err != nil {
		return askKey{note: "no key: " + err.Error()}, nil
	}
	load := ensureKeptKey
	if *me.Access.Fingerprint != "" {
		load = loadKeptKey
	}
	priv, err := load(path, me.Agent)
	if errors.Is(err, crypto.ErrSealKeyFileNotFound) {
		return askKey{note: "this agent's seal key is registered but not at " + path + " and PHOENIX_SEAL_KEY is not set; " +
			"phoenix exec needs it to use what is approved"}, nil
	}
	switch {
	case err != nil && *me.Access.Fingerprint != "":
		return askKey{note: fmt.Sprintf("this request brings no key: %v. This agent has a key registered: point PHOENIX_SEAL_KEY at its file, "+
			"or if it is lost, an admin replaces it with phoenix keypair generate <agent> --force", err)}, nil
	case err != nil:
		return askKey{note: fmt.Sprintf("this request brings no key: %v. Set PHOENIX_KEY_DIR to another folder for this agent's key", err)}, nil
	}
	return askKey{public: publicOf(priv), path: path}, nil
}

// missingKeyHint is what to do when the server only hands a value over sealed
// and this command had no key that counts.
func missingKeyHint(ctx context.Context) string {
	if os.Getenv("PHOENIX_SEAL_KEY") != "" {
		return ""
	}
	if usesSocket() {
		return "through the local Phoenix service, values are sealed to the key an admin registered for this identity: set PHOENIX_SEAL_KEY to it"
	}
	if role := os.Getenv("PHOENIX_ROLE"); role != "" {
		return "the session of role " + role + " has no seal key. Run this without PHOENIX_ROLE, or set PHOENIX_SEAL_KEY"
	}
	me, err := fetchOwnIdentity(ctx)
	switch {
	case err != nil || !me.takesKeys():
		return "set PHOENIX_SEAL_KEY to this agent's seal key file, then run the same command again"
	case *me.Access.Fingerprint == "":
		return "this agent has no seal key yet: ask with phoenix request <path>, which brings one"
	}
	path, err := keptKeyPath(me.Agent)
	if err != nil {
		path = "this machine"
	}
	return "this agent's registered seal key is not at " + path + ": set PHOENIX_SEAL_KEY to the file that has it. " +
		"If it is lost, an admin replaces it with phoenix keypair generate <agent> --force, and PHOENIX_SEAL_KEY points at the file that writes"
}
