package passkey

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/phoenixsec/phoenix/internal/fsutil"
)

// The one-time code adds a passkey when there is none to tap: the first one,
// or after losing them all. phoenix-server --passkey-code makes it, as root
// or the server's own account, and leaves only its hash in the data folder,
// which nobody else can write. The dashboard checks a typed code against that
// file and uses it up before a passkey is added with it (ConsumeCode).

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
// none. A file someone else could have written is refused: a link, a file in
// a folder others can write, or one not owned by this account or root. What is
// checked is the open file itself, so it can't be swapped in between.
func ReadCode(path string) (CodeInfo, error) {
	if fi, err := os.Stat(filepath.Dir(path)); err == nil && fi.Mode().Perm()&0022 != 0 {
		return CodeInfo{}, errors.New("one-time code file: its folder can be written by other accounts; make it the server's own (chmod 700)")
	}
	f, fi, err := fsutil.OpenRegular(path)
	if errors.Is(err, fs.ErrNotExist) {
		return CodeInfo{}, ErrNoCode
	}
	if err != nil {
		return CodeInfo{}, errors.New("one-time code file: not one phoenix-server --passkey-code wrote; remove it and make a new code")
	}
	defer f.Close()
	if fi.Size() > maxCodeFile || fi.Mode().Perm()&0022 != 0 || !fsutil.TrustedOwner(fi) {
		return CodeInfo{}, errors.New("one-time code file: not one phoenix-server --passkey-code wrote; remove it and make a new code")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxCodeFile+1))
	if err != nil {
		return CodeInfo{}, fmt.Errorf("one-time code file: %w", err)
	}
	var cf codeFile
	if err := json.Unmarshal(data, &cf); err != nil || cf.Version != codeVersion || len(cf.Hash) != 64 || cf.Expires.IsZero() {
		return CodeInfo{}, errors.New("one-time code file: damaged; make a new code")
	}
	return CodeInfo{Hash: cf.Hash, Made: cf.Made, Expires: cf.Expires, By: cf.By}, nil
}

// maxCodeFile is far more than a code file needs.
const maxCodeFile = 4 << 10

// CheckCode reports whether typed is the waiting code and still good. It does
// not use the code up: ConsumeCode does.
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

// ConsumeCode uses up the code with this hash, before what it allows is
// saved: a code adds one passkey at most, even across a crash. It takes the
// file away in one step (a rename) and only then checks it is still that
// code; a newer one made meanwhile is put back. On any error nothing may be
// done with it; after ErrCodeUnconfirmed it is gone all the same.
func ConsumeCode(path, hash string) error {
	b := make([]byte, 8)
	rand.Read(b)
	aside := path + ".used-" + hex.EncodeToString(b)
	if err := os.Rename(path, aside); errors.Is(err, fs.ErrNotExist) {
		return ErrNoCode
	} else if err != nil {
		return fmt.Errorf("using up the one-time code: %w", err)
	}
	info, err := ReadCode(aside)
	if err != nil || info.Hash != hash {
		// A newer code goes back, unless an even newer one is there; the
		// copy aside goes only once it is back (or superseded).
		lerr := os.Link(aside, path)
		if lerr == nil || errors.Is(lerr, fs.ErrExist) {
			os.Remove(aside)
		}
		if err != nil {
			return err
		}
		if lerr != nil && !errors.Is(lerr, fs.ErrExist) {
			return errors.New("a new one-time code was made meanwhile and could not be put back; make another")
		}
		return errors.New("a new one-time code was made meanwhile; use that one")
	}
	// It is used up from here on. Unless the disk confirms that, nothing may
	// be done with it: after a power cut it could be back.
	os.Remove(aside)
	if err := syncDir(filepath.Dir(path)); err != nil {
		return fmt.Errorf("%w: %v", ErrCodeUnconfirmed, err)
	}
	return nil
}

// ErrCodeUnconfirmed: the code is used up, but the disk did not confirm it,
// so nothing was done with it. A new code is needed.
var ErrCodeUnconfirmed = errors.New("the one-time code is used up, but the disk did not confirm it, so nothing was done; make a new code")

// syncDir is fsutil.SyncDir; tests replace it to inject a failure.
var syncDir = fsutil.SyncDir
