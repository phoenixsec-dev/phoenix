// Package settings holds what a person switched off on the dashboard's
// Settings page, and the list of features that page shows.
//
// The config file allows; the page switches within it. This package only ever
// says "switched off": whether a feature is allowed at all is the config's to
// say, so nothing saved here can widen it.
package settings

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"regexp"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/phoenixsec/phoenix/internal/fsutil"
)

// Switch names one thing the Settings page can switch. The names are in the
// settings file, so they stay as they are.
type Switch string

const (
	Reveal        Switch = "show_secrets"    // showing and copying secrets in the dashboard
	RevealAlerts  Switch = "look_alerts"     // an alert when one is shown or copied
	Requests      Switch = "access_requests" // access requests as a whole
	Always        Switch = "always"          // Always as an answer to one
	RequestAlerts Switch = "request_alerts"  // an alert for each new one
)

// known is every switch, with what a damaged file makes of it: true = off.
// That is the side on which less is allowed and more is reported.
var known = map[Switch]bool{Reveal: true, RevealAlerts: false, Requests: true, Always: true, RequestAlerts: false}

// Change is a change on the Settings page, for the alert about it.
type Change struct {
	Text              string // "Showing secrets was turned on in the dashboard."
	Login, Device, IP string // who did it
}

// fileVersion is the layout of the settings file.
const fileVersion = 1

// switchName is what any version may call a switch.
var switchName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// maxFileSize is far more than the switches can need.
const maxFileSize = 64 << 10

// file is the settings file: only what was switched off. Nothing switched, no
// file.
type file struct {
	Version     int       `json:"version"`
	SwitchedOff *[]Switch `json:"switched_off"`
}

// Store is the switches in force. Create one with Open. All methods are safe
// for concurrent use, and on a nil Store nothing is switched off.
type Store struct {
	path string
	ops  fsutil.AtomicOps // tests inject write failures

	mu   sync.Mutex   // one change at a time
	gate sync.RWMutex // see Hold
	cur  atomic.Pointer[state]
}

// state is never changed once published.
type state struct {
	off     map[Switch]bool
	problem string // why the file could not be read; "" = fine
}

// Open reads the settings file. It never fails: without a file nothing is
// switched off, and with one that cannot be read every switch is on its safe
// side and Problem says why. It only reads; the file is written when something
// is switched.
func Open(path string) *Store {
	s := &Store{path: path}
	off, err := load(path)
	st := &state{off: off}
	if err != nil {
		st = &state{off: map[Switch]bool{}, problem: err.Error()}
		for sw, safeOff := range known {
			if safeOff {
				st.off[sw] = true
			}
		}
	}
	s.cur.Store(st)
	return s
}

// load reads what is switched off. Names this version does not know are kept,
// so a newer server's switches survive an older one.
func load(path string) (map[Switch]bool, error) {
	fi, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return map[Switch]bool{}, nil
	}
	if err != nil {
		return nil, errors.New("it cannot be opened")
	}
	// Anything else could block the start for ever (a pipe) or fill the memory.
	if !fi.Mode().IsRegular() || fi.Size() > maxFileSize {
		return nil, errors.New("it is not a settings file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.New("it cannot be read")
	}
	var f file
	if err := json.Unmarshal(data, &f); err != nil || f.SwitchedOff == nil {
		return nil, errors.New("it is damaged")
	}
	if f.Version != fileVersion {
		return nil, fmt.Errorf("it was written by another version of Phoenix (layout %d)", f.Version)
	}
	// Spaces aside it must have the layout saveOrUndo writes: the decoder puts up
	// with repeated keys and nulls, and could read a damaged list as a short one.
	var got bytes.Buffer
	want, err := json.Marshal(f)
	if err != nil || json.Compact(&got, data) != nil || !bytes.Equal(got.Bytes(), want) {
		return nil, errors.New("it is damaged")
	}
	off := map[Switch]bool{}
	for _, sw := range *f.SwitchedOff {
		// Also catches null, which decodes to an empty name.
		if !switchName.MatchString(string(sw)) {
			return nil, errors.New("it is damaged")
		}
		off[sw] = true
	}
	return off, nil
}

// Off reports whether sw is switched off. The answer is the one in force now:
// ask again instead of keeping it.
func (s *Store) Off(sw Switch) bool {
	return s != nil && s.cur.Load().off[sw]
}

// Problem says why the settings file could not be read, or "". While it is not
// empty every switch is on its safe side.
func (s *Store) Problem() string {
	if s == nil {
		return ""
	}
	return s.cur.Load().problem
}

// Path is the settings file, "" for a nil Store.
func (s *Store) Path() string {
	if s == nil {
		return ""
	}
	return s.path
}

// SwitchedOff lists what is switched off, sorted.
func (s *Store) SwitchedOff() []Switch {
	if s == nil {
		return nil
	}
	return sorted(s.cur.Load().off)
}

// Hold keeps the switches as they are until the returned function is called,
// so that something can check a switch and act on it in one step. Hold it only
// briefly, never while waiting for a client, and never twice at once.
func (s *Store) Hold() (release func()) {
	if s == nil {
		return func() {}
	}
	s.gate.RLock()
	return s.gate.RUnlock
}

// Set turns sw on or off and saves it. It takes effect when the file was
// replaced. On an error nothing changed, except when the error wraps
// fsutil.ErrDirSyncFailed: then the change is in force and in the file, but a
// power cut could still undo it.
func (s *Store) Set(sw Switch, on bool) error {
	if s == nil {
		return errors.New("there is no settings file")
	}
	if _, ok := known[sw]; !ok {
		return fmt.Errorf("unknown switch %q", sw)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	off := maps.Clone(s.cur.Load().off)
	if on {
		delete(off, sw)
	} else {
		off[sw] = true
	}
	return s.saveOrUndo(&state{off: off})
}

// saveOrUndo saves next and puts it in force, unless the file still holds the
// old content: then the old state stays, so the next save does not carry what
// the caller was told failed.
func (s *Store) saveOrUndo(next *state) error {
	list := sorted(next.off)
	data, err := json.MarshalIndent(file{Version: fileVersion, SwitchedOff: &list}, "", "  ")
	if err != nil {
		return err
	}
	if len(data) >= maxFileSize {
		return errors.New("too much to save") // the next start would not read it
	}
	err = fsutil.WriteFileAtomicStrictOps(s.path, append(data, '\n'), 0600, s.ops)
	if err != nil && !errors.Is(err, fsutil.ErrDirSyncFailed) {
		return err
	}
	s.gate.Lock()
	s.cur.Store(next)
	s.gate.Unlock()
	return err
}

func sorted(off map[Switch]bool) []Switch {
	list := slices.Collect(maps.Keys(off))
	slices.Sort(list)
	if list == nil {
		list = []Switch{} // "[]" in the file, never "null"
	}
	return list
}
