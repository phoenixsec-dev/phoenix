// Package recognize decides which identity a caller on a machine is, from what
// that machine's local service saw of its processes: the login, the program
// that is running and its folder. It is plain logic about facts it is given; it
// looks at no process itself. See docs/recognizing-programs-design.md.
package recognize

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math"
	"path"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// FactsVersion is the "v" of these facts. 1 is a caller on a named socket.
const FactsVersion = 2

const (
	// MaxChain is how many processes are looked at, the caller included.
	MaxChain = 64
	// MaxFacts is the longest the facts may be, as they are sent.
	MaxFacts = 32 << 10
	maxPath  = 4096
)

// State says how far a path a machine reported can be trusted.
type State string

const (
	// OK: it is where that file or folder is on the machine itself.
	OK State = "ok"
	// Deleted: it was there, and has been deleted or replaced since.
	Deleted State = "deleted"
	// Foreign: it is on a mount that is not the machine's own (a container, a
	// private mount namespace), so the path says nothing about this machine.
	Foreign State = "foreign"
	// Unreadable: it could not be read.
	Unreadable State = "unreadable"
)

// Path is one path and how far to trust it.
type Path struct {
	Path  string `json:"path,omitempty"`
	State State  `json:"state"`
}

// Process is what the machine saw of one process.
type Process struct {
	Program Path `json:"program"`
	Folder  Path `json:"folder"`
	// Normal: it sees the machine's own file system, from its real root.
	Normal bool `json:"normal"`
	// Script is what an interpreter's command line says it runs. Any process
	// can write there what it likes. Nil: no interpreter, or no script named.
	Script *Path `json:"script,omitempty"`
}

// Facts is one caller: the process that connected, then its parents.
type Facts struct {
	V     int    `json:"v"`
	UID   uint32 `json:"uid"`
	Login string `json:"login"` // "" when the number has no name on the machine
	// Unit is the caller's systemd unit. UnitRead: it could be read, so "" is none.
	Unit     string    `json:"unit"`
	UnitRead bool      `json:"unit_read"`
	Chain    []Process `json:"chain"`
	// Broken: there are more parents with the same login, but they could not be
	// followed.
	Broken bool `json:"broken"`
}

// Encode returns the facts as they are sent. A chain that would be too long is
// cut at its far end, and says so.
func (f Facts) Encode() string {
	f.V = FactsVersion
	for {
		b, err := json.Marshal(f)
		if err == nil && base64.RawURLEncoding.EncodedLen(len(b)) <= MaxFacts || len(f.Chain) == 0 {
			return base64.RawURLEncoding.EncodeToString(b)
		}
		f.Chain, f.Broken = f.Chain[:len(f.Chain)-1], true
	}
}

var errFacts = errors.New("the caller facts are not valid")

// ParseFacts reads what Encode made, and nothing else.
func ParseFacts(s string) (Facts, error) {
	if len(s) > MaxFacts {
		return Facts{}, errFacts
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return Facts{}, errFacts
	}
	var f Facts
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if dec.Decode(&f) != nil {
		return Facts{}, errFacts
	}
	if _, err := dec.Token(); err != io.EOF {
		return Facts{}, errFacts
	}
	if f.V != FactsVersion || f.UID == math.MaxUint32 || len(f.Chain) > MaxChain || len(f.Chain) == 0 && !f.Broken ||
		f.Login != "" && !ValidLoginName(f.Login) || !cleanText(f.Unit) || !f.UnitRead && f.Unit != "" {
		return Facts{}, errFacts
	}
	for _, p := range f.Chain {
		if !p.Program.valid() || !p.Folder.valid() || p.Script != nil && !p.Script.valid() {
			return Facts{}, errFacts
		}
	}
	return f, nil
}

// valid checks the form of a reported path.
func (p Path) valid() bool {
	switch p.State {
	case OK, Deleted, Foreign:
		return CleanPath(p.Path)
	case Unreadable:
		return p.Path == ""
	}
	return false
}

// CleanPath reports whether s is an absolute path in its one spelling, of
// characters that can be shown and compared.
func CleanPath(s string) bool {
	return len(s) <= maxPath && strings.HasPrefix(s, "/") && path.Clean(s) == s && cleanText(s)
}

// cleanText: valid UTF-8 without control or invisible formatting characters.
func cleanText(s string) bool {
	return len(s) <= maxPath && utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool {
		return r == utf8.RuneError || unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
	})
}

var (
	loginRE  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.@-]{0,254}\$?$`)
	numberRE = regexp.MustCompile(`^(0|[1-9][0-9]{0,9})$`)
	unitRE   = regexp.MustCompile(`^[A-Za-z0-9:_.\\@-]{1,247}\.service$`)
)

// ValidLoginName reports whether s is a login name a rule can name: never just a
// number, so that the two cannot be mixed up.
func ValidLoginName(s string) bool { return loginRE.MatchString(s) }
