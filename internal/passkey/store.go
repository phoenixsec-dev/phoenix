package passkey

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/phoenixsec/phoenix/internal/fsutil"
)

// The passkey file holds only public keys, names and counters: nothing in it
// unlocks anything by itself. It is still written the same safe way as the
// other data files (temp file, fsync, rename), because a damaged file would
// lock a person out of their passkeys.

// storeVersion is the layout of the file. A file with another number is
// refused, never guessed at.
const storeVersion = 1

// maxStoreSize refuses a file that can't be ours (a pipe, a huge file).
const maxStoreSize = 1 << 20

// maxPasskeys caps how many one dashboard keeps.
const maxPasskeys = 20

// Saved is one registered passkey as stored.
type Saved struct {
	ID             []byte    `json:"id"`         // credential ID (base64 in the file)
	Name           string    `json:"name"`       // what the person called it: "Pixel", "MacBook"
	PublicKey      []byte    `json:"public_key"` // COSE key (base64 in the file)
	Alg            int       `json:"alg"`
	SignCount      uint32    `json:"sign_count"`
	BackupEligible bool      `json:"backup_eligible"`
	BackedUp       bool      `json:"backed_up"`
	AAGUID         []byte    `json:"aaguid"`
	Added          time.Time `json:"added"`
	LastUsed       time.Time `json:"last_used,omitempty"`
}

// Credential is the part VerifyAssertion needs.
func (s Saved) Credential() Credential {
	return Credential{ID: s.ID, PublicKey: s.PublicKey, Alg: s.Alg, SignCount: s.SignCount,
		BackupEligible: s.BackupEligible, BackedUp: s.BackedUp, AAGUID: s.AAGUID}
}

type storeFile struct {
	Version  int     `json:"version"`
	Passkeys []Saved `json:"passkeys"`
}

// Store is the passkey file. Safe for concurrent use.
type Store struct {
	path string
	mu   sync.Mutex
	keys []Saved
}

// OpenStore reads the passkey file. No file means no passkeys yet. A file
// that can't be read is an error: the caller keeps passkeys off and says why,
// and the password keeps working.
func OpenStore(path string) (*Store, error) {
	s := &Store{path: path}
	fi, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("passkey file: %w", err)
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxStoreSize {
		return nil, errors.New("passkey file: not a passkey file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("passkey file: %w", err)
	}
	var f storeFile
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, errors.New("passkey file: damaged")
	}
	if f.Version != storeVersion {
		return nil, fmt.Errorf("passkey file: written by another version of Phoenix (layout %d)", f.Version)
	}
	for _, k := range f.Passkeys {
		if len(k.ID) == 0 || len(k.ID) > maxCredentialID {
			return nil, errors.New("passkey file: damaged")
		}
		if key, rest, err := parseCOSEKey(k.PublicKey); err != nil || len(rest) != 0 || key.alg != k.Alg {
			return nil, errors.New("passkey file: damaged key")
		}
	}
	s.keys = f.Passkeys
	return s, nil
}

// List returns a copy of the registered passkeys.
func (s *Store) List() []Saved {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.keys)
}

// Find returns the passkey with this credential ID.
func (s *Store) Find(id []byte) (Saved, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range s.keys {
		if bytes.Equal(k.ID, id) {
			return k, true
		}
	}
	return Saved{}, false
}

// Add saves a new passkey under name.
func (s *Store) Add(c *Credential, name string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.keys) >= maxPasskeys {
		return errors.New("there are too many passkeys; remove one first")
	}
	for _, k := range s.keys {
		if bytes.Equal(k.ID, c.ID) {
			return errors.New("this passkey is already added")
		}
	}
	next := append(slices.Clone(s.keys), Saved{
		ID: c.ID, Name: name, PublicKey: c.PublicKey, Alg: c.Alg, SignCount: c.SignCount,
		BackupEligible: c.BackupEligible, BackedUp: c.BackedUp, AAGUID: c.AAGUID, Added: now,
	})
	return s.save(next)
}

// Used records a sign-in: the new counter and the time. The counter only
// moves up, under the lock, so two taps at once can't both pass with the
// same count.
func (s *Store) Used(id []byte, oldCount, newCount uint32, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := slices.Clone(s.keys)
	for i := range next {
		if bytes.Equal(next[i].ID, id) {
			if next[i].SignCount != oldCount {
				return ErrCounter // another sign-in got there first
			}
			next[i].SignCount, next[i].LastUsed = newCount, now
			return s.save(next)
		}
	}
	return errors.New("passkey was removed")
}

// Remove deletes the passkey with this credential ID.
func (s *Store) Remove(id []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := slices.DeleteFunc(slices.Clone(s.keys), func(k Saved) bool { return bytes.Equal(k.ID, id) })
	if len(next) == len(s.keys) {
		return errors.New("no such passkey")
	}
	return s.save(next)
}

// save writes next and only then puts it in force. Called with mu held.
func (s *Store) save(next []Saved) error {
	data, err := json.MarshalIndent(storeFile{Version: storeVersion, Passkeys: next}, "", "  ")
	if err != nil {
		return err
	}
	if err := fsutil.WriteFileAtomicStrict(s.path, append(data, '\n'), 0600); err != nil && !errors.Is(err, fsutil.ErrDirSyncFailed) {
		return err
	}
	s.keys = next
	return nil
}
