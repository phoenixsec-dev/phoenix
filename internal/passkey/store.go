package passkey

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	UserID         []byte    `json:"user_id,omitempty"` // whose it is; empty = the one dashboard person
	Added          time.Time `json:"added"`
	LastUsed       time.Time `json:"last_used,omitempty"`
}

// Credential is the part VerifyAssertion needs.
func (s Saved) Credential() Credential {
	return Credential{ID: s.ID, PublicKey: s.PublicKey, Alg: s.Alg, SignCount: s.SignCount,
		BackupEligible: s.BackupEligible, BackedUp: s.BackedUp, AAGUID: s.AAGUID, UserID: s.UserID}
}

type storeFile struct {
	Version  int      `json:"version"`
	Passkeys *[]Saved `json:"passkeys"` // a pointer, so a missing list is damage, not "none"
}

// Store is the passkey file. Safe for concurrent use.
type Store struct {
	path string
	mu   sync.Mutex
	keys []Saved
}

// OpenStore reads the passkey file. No file means no passkeys yet. A file
// that can't be read is an error: the dashboard keeps passkeys in force and
// says why (only the password fallback or the one-time code get past it). So
// is a file another account could have written: whoever can write it could
// add their own passkey.
func OpenStore(path string) (*Store, error) {
	// A link the owner put here is followed, as for the other data files: the
	// server's lock, its leftover-file sweep and every save all act on the
	// file it points to, and the link stays.
	s := &Store{path: fsutil.RealPath(path)}
	// What is checked is the open file itself, so nothing can be swapped in
	// between; a pipe is refused, never waited on.
	file, fi, err := fsutil.OpenRegular(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, errors.New("passkey file: not a passkey file")
	}
	defer file.Close()
	if fi.Size() > maxStoreSize {
		return nil, errors.New("passkey file: not a passkey file")
	}
	if fi.Mode().Perm()&0022 != 0 || !fsutil.TrustedOwner(fi) {
		return nil, errors.New("passkey file: other accounts could have written it; it must be the server's own, mode 0600")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxStoreSize+1))
	if err != nil {
		return nil, fmt.Errorf("passkey file: %w", err)
	}
	var f storeFile
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil || dec.Decode(&struct{}{}) != io.EOF {
		return nil, errors.New("passkey file: damaged")
	}
	if f.Version != storeVersion {
		return nil, fmt.Errorf("passkey file: written by another version of Phoenix (layout %d)", f.Version)
	}
	if f.Passkeys == nil || len(*f.Passkeys) > maxPasskeys {
		return nil, errors.New("passkey file: damaged")
	}
	for i, k := range *f.Passkeys {
		if len(k.ID) == 0 || len(k.ID) > maxCredentialID {
			return nil, errors.New("passkey file: damaged")
		}
		for _, other := range (*f.Passkeys)[:i] {
			if bytes.Equal(other.ID, k.ID) {
				return nil, errors.New("passkey file: damaged (a passkey is listed twice)")
			}
		}
		if key, rest, err := parseCOSEKey(k.PublicKey); err != nil || len(rest) != 0 || key.alg != k.Alg {
			return nil, errors.New("passkey file: damaged key")
		}
		if k.BackedUp && !k.BackupEligible {
			return nil, errors.New("passkey file: damaged")
		}
	}
	s.keys = *f.Passkeys
	return s, nil
}

// NewStore is an empty passkey file at path that has not been read: the
// dashboard starts one when the one-time code replaces a file that can't be
// read. Its first save replaces whatever is at path.
func NewStore(path string) *Store { return &Store{path: fsutil.RealPath(path)} }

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

// Full reports whether every place is taken: then even the code can't add
// one, and the page offers to remove a lost one with the code first.
func (s *Store) Full() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.keys) >= maxPasskeys
}

// Add saves a new passkey under name. Only the one-time code (byCode) may
// take the last place: someone who lost every passkey must still get in.
func (s *Store) Add(c *Credential, name string, now time.Time, byCode bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.keys) >= maxPasskeys || (!byCode && len(s.keys) >= maxPasskeys-1) {
		return errors.New("there are too many passkeys; remove one first")
	}
	for _, k := range s.keys {
		if bytes.Equal(k.ID, c.ID) {
			return errors.New("this passkey is already added")
		}
	}
	next := append(slices.Clone(s.keys), Saved{
		ID: c.ID, Name: name, PublicKey: c.PublicKey, Alg: c.Alg, SignCount: c.SignCount,
		BackupEligible: c.BackupEligible, BackedUp: c.BackedUp, AAGUID: c.AAGUID, UserID: c.UserID, Added: now,
	})
	return s.save(next)
}

// Used records a verified sign-in made with the key publicKey: the new
// counter, the backup state and the time. The counter is checked again here,
// under the lock, against what is stored now, so two taps at once can't
// both pass with the same count, while two genuine ones in order both do.
// A passkey removed or replaced since it was checked is refused.
func (s *Store) Used(id, publicKey []byte, u Use, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := slices.Clone(s.keys)
	for i := range next {
		if bytes.Equal(next[i].ID, id) {
			if !bytes.Equal(next[i].PublicKey, publicKey) || next[i].BackupEligible != u.BackupEligible {
				break // removed and added again since it was checked
			}
			if !CounterMovedOn(next[i].SignCount, u.SignCount) {
				return ErrCounter
			}
			next[i].SignCount, next[i].BackedUp, next[i].LastUsed = u.SignCount, u.BackedUp, now
			return s.save(next)
		}
	}
	return errors.New("passkey was removed")
}

// ErrLastPasskey: the last passkey is never removed.
var ErrLastPasskey = errors.New("this is the last passkey")

// Remove deletes the passkey with this credential ID, never the last one:
// checked under the same lock, so two removals at once can't take both.
func (s *Store) Remove(id []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := slices.DeleteFunc(slices.Clone(s.keys), func(k Saved) bool { return bytes.Equal(k.ID, id) })
	if len(next) == len(s.keys) {
		return errors.New("no such passkey")
	}
	if len(next) == 0 {
		return ErrLastPasskey
	}
	return s.save(next)
}

// writeFile is the atomic write; tests replace it to inject failures.
var writeFile = fsutil.WriteFileAtomicStrict

// save writes next and only then puts it in force. Called with mu held.
//
// An error wrapping fsutil.ErrDirSyncFailed means the new file is in place
// but the disk did not confirm it: next is in force, since that is what the
// file says, and the caller must say the change may not survive a power cut.
// Any other error leaves the old file and the old list.
func (s *Store) save(next []Saved) error {
	data, err := json.MarshalIndent(storeFile{Version: storeVersion, Passkeys: &next}, "", "  ")
	if err != nil {
		return err
	}
	if len(data) >= maxStoreSize {
		return errors.New("too much to save") // the next start would not read it
	}
	// Something that turned up at the path since the start (a pipe, a
	// socket) is not replaced.
	if fi, err := os.Lstat(s.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	} else if err == nil && !fi.Mode().IsRegular() {
		return errors.New("something that is not a passkey file is at its path")
	}
	err = writeFile(s.path, append(data, '\n'), 0600)
	if err != nil && !errors.Is(err, fsutil.ErrDirSyncFailed) {
		return err
	}
	s.keys = next
	return err
}
