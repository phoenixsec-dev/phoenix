package passkey

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"time"

	"github.com/phoenixsec/phoenix/internal/fsutil"
)

// The one-time code adds a passkey when there is none to tap: the first one,
// or after losing them all. phoenix-server --passkey-code makes it, as root
// or the server's own account, and leaves only its hash in the data folder,
// which nobody else can write. The dashboard checks a typed code against that
// file and removes it once a passkey was added with it.

// CodeTTL is how long a code works.
const CodeTTL = 15 * time.Minute

// codeVersion is the layout of the code file.
const codeVersion = 1

// codeAlphabet leaves out 0, 1, I and O, which are easy to mix up.
const codeAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

// codeLen is 12 characters of 32: 60 bits, far more than the rate limit lets
// anyone guess in 15 minutes.
const codeLen = 12

// Errors CheckCode tells apart.
var (
	ErrNoCode      = errors.New("there is no one-time code; make one with phoenix-server --passkey-code")
	ErrCodeExpired = errors.New("the one-time code expired; make a new one with phoenix-server --passkey-code")
	ErrCodeWrong   = errors.New("that is not the one-time code")
)

// codeFile is what the file holds: never the code itself.
type codeFile struct {
	Version int       `json:"version"`
	Hash    string    `json:"sha256"`
	Made    time.Time `json:"made"`
	Expires time.Time `json:"expires"`
	By      string    `json:"by"` // the account that made it, for the audit line
}

// CodeInfo is a waiting code as the server sees it.
type CodeInfo struct {
	Hash    string // tells one code from the next
	Made    time.Time
	Expires time.Time
	By      string
}

// normalizeCode lets a person type the code in any case, with or without
// the dashes and spaces.
func normalizeCode(typed string) string {
	r := strings.NewReplacer("-", "", " ", "")
	return strings.ToUpper(r.Replace(strings.TrimSpace(typed)))
}

func hashCode(code string) string {
	h := sha256.Sum256([]byte("phoenix-passkey-code:" + code))
	return hex.EncodeToString(h[:])
}

// MakeCode writes a new code to path, replacing any older one, and returns it
// as XXXX-XXXX-XXXX. by names who made it.
func MakeCode(path, by string, now time.Time) (string, error) {
	b := make([]byte, codeLen)
	rand.Read(b) // never fails (crypto/rand, Go 1.24+)
	code := make([]byte, codeLen)
	for i, c := range b {
		code[i] = codeAlphabet[int(c)%len(codeAlphabet)] // 256 is a multiple of 32: no bias
	}
	f := codeFile{Version: codeVersion, Hash: hashCode(string(code)), Made: now.UTC(), Expires: now.Add(CodeTTL).UTC(), By: by}
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return "", err
	}
	if err := fsutil.WriteFileAtomicStrict(path, append(data, '\n'), 0600); err != nil && !errors.Is(err, fsutil.ErrDirSyncFailed) {
		return "", err
	}
	s := string(code)
	return s[0:4] + "-" + s[4:8] + "-" + s[8:12], nil
}

// ReadCode returns the waiting code, expired or not. ErrNoCode when there is
// none. A file someone else could have written is refused.
func ReadCode(path string) (CodeInfo, error) {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return CodeInfo{}, ErrNoCode
	}
	if err != nil {
		return CodeInfo{}, fmt.Errorf("one-time code file: %w", err)
	}
	if !fi.Mode().IsRegular() || fi.Size() > 4<<10 || fi.Mode().Perm()&0022 != 0 || !fsutil.TrustedOwner(fi) {
		return CodeInfo{}, errors.New("one-time code file: not one phoenix-server --passkey-code wrote; remove it and make a new code")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return CodeInfo{}, fmt.Errorf("one-time code file: %w", err)
	}
	var f codeFile
	if err := json.Unmarshal(data, &f); err != nil || f.Version != codeVersion || len(f.Hash) != 64 || f.Expires.IsZero() {
		return CodeInfo{}, errors.New("one-time code file: damaged; make a new code")
	}
	return CodeInfo{Hash: f.Hash, Made: f.Made, Expires: f.Expires, By: f.By}, nil
}

// CheckCode reports whether typed is the waiting code and still good. It does
// not use the code up: RemoveCode does, once it did its job.
func CheckCode(path, typed string, now time.Time) (CodeInfo, error) {
	info, err := ReadCode(path)
	if err != nil {
		return info, err
	}
	if !now.Before(info.Expires) {
		return info, ErrCodeExpired
	}
	if subtle.ConstantTimeCompare([]byte(hashCode(normalizeCode(typed))), []byte(info.Hash)) != 1 {
		return info, ErrCodeWrong
	}
	return info, nil
}

// RemoveCode deletes the code file, if the code in it is still the one with
// this hash: a newer code made meanwhile stays.
func RemoveCode(path, hash string) error {
	info, err := ReadCode(path)
	if errors.Is(err, ErrNoCode) || (err == nil && info.Hash != hash) {
		return nil
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
