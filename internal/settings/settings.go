// Package settings holds what a person switched on the dashboard's Settings
// page, and the list of features that page shows.
//
// The config file allows; the page switches within it. Every switch moves its
// feature only to its safe side: off for something that gives access, on for a
// protection the config leaves off. Nothing saved here can widen what the
// config allows.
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
	FindSecrets   Switch = "find_secrets"    // the dashboard's secrets pages
	ChangeSecrets Switch = "change_secrets"  // adding and changing secrets there
	Requests      Switch = "access_requests" // access requests as a whole
	Always        Switch = "always"          // Always as an answer to one
	CLIApprovers  Switch = "cli_approvers"   // answering requests from the command line
	SealedOnly    Switch = "sealed_only"     // approved values only sealed, also where the config does not ask
	SameMachine   Switch = "same_machine"    // approvals only from the address that asked, likewise
	RequestAlerts Switch = "request_alerts"  // an alert for each new request
	RevealAlerts  Switch = "look_alerts"     // an alert when a secret is shown or copied
	ChangeAlerts  Switch = "settings_alerts" // an alert for each change on the Settings page
	AlertNames    Switch = "alert_names"     // secret names in request alerts
	AlertLink     Switch = "alert_link"      // a link to the dashboard in alerts
	Sessions      Switch = "sessions"        // agent sessions with roles
	SSHLogins     Switch = "ssh_logins"      // SSH login certificates
	LocalService  Switch = "local_service"   // machines that run the local service
	TrustProxies  Switch = "trust_proxies"   // believing the listed reverse proxies

	LiveChanges      Switch = "live_changes"      // agents' permission and rule changes apply at once; off = a person approves each
	SelfWidenLive    Switch = "self_widen_live"   // an agent widens its own permissions at once, where the config allows it
	PermissionAlerts Switch = "permission_alerts" // an alert for each permission or rule change

	UseWithoutSeeing Switch = "use_without_seeing" // agents use secrets without being shown them

	PasskeyFallback  Switch = "passkey_fallback"  // the password instead of a passkey tap, logged and pinged
	PasskeysRequired Switch = "passkeys_required" // a passkey was added once; not on the page (docs/passkeys.md)
)

// kind is how a switch works.
type kind struct {
	safeOn  bool // its safe side is on (a protection); else off
	damaged bool // a damaged file puts it on its safe side
	alert   bool // it is an alert, which says goodbye before it stops
}

// known is every switch. A damaged file puts everything on its safe side, but
// alerts stay on and the link in them too: being told is the safe side there.
var known = map[Switch]kind{
	Reveal: {damaged: true}, FindSecrets: {damaged: true}, ChangeSecrets: {damaged: true},
	Requests: {damaged: true}, Always: {damaged: true}, CLIApprovers: {damaged: true},
	SealedOnly: {safeOn: true, damaged: true}, SameMachine: {safeOn: true, damaged: true},
	RequestAlerts: {alert: true}, RevealAlerts: {alert: true}, ChangeAlerts: {alert: true},
	AlertNames: {damaged: true}, AlertLink: {},
	Sessions: {damaged: true}, SSHLogins: {damaged: true}, LocalService: {damaged: true}, TrustProxies: {damaged: true},
	LiveChanges: {damaged: true}, SelfWidenLive: {damaged: true}, PermissionAlerts: {safeOn: true, damaged: true, alert: true},
	UseWithoutSeeing: {safeOn: true, damaged: true},
	// A damaged file makes passkeys required (on a server with passkey_origin
	// set): a missing passkey file then can't bring back the password alone;
	// the fallback or the one-time code gets past it.
	PasskeyFallback: {damaged: true}, PasskeysRequired: {safeOn: true, damaged: true},
}

// Known reports whether sw is a switch of this version.
func Known(sw Switch) bool {
	_, ok := known[sw]
	return ok
}

// IsAlert reports whether sw switches an alert.
func IsAlert(sw Switch) bool { return known[sw].alert }

// SafeOn reports whether the page switches sw on to make things safer, as
// opposed to off.
func SafeOn(sw Switch) bool { return known[sw].safeOn }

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

// file is the settings file: only what the page moved to its safe side.
// Nothing switched, no file.
type file struct {
	Version     int       `json:"version"`
	SwitchedOff *[]Switch `json:"switched_off"`
	SwitchedOn  *[]Switch `json:"switched_on"`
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
	off, on map[Switch]bool // moved to the safe side; unknown names kept where they were
	problem string          // why the file could not be read; "" = fine
}

// Open reads the settings file. It never fails: without a file nothing is
// switched, and with one that cannot be read every switch is on its safe side
// (see known) and Problem says why. It only reads; the file is written when
// something is switched.
func Open(path string) *Store {
	s := &Store{path: path}
	st, err := load(path)
	if err != nil {
		st = &state{off: map[Switch]bool{}, on: map[Switch]bool{}, problem: err.Error()}
		for sw, k := range known {
			switch {
			case k.damaged && k.safeOn:
				st.on[sw] = true
			case k.damaged:
				st.off[sw] = true
			}
		}
	}
	s.cur.Store(st)
	return s
}

// load reads what was switched. Names this version does not know are kept, so
// a newer server's switches survive an older one.
func load(path string) (*state, error) {
	none := &state{off: map[Switch]bool{}, on: map[Switch]bool{}}
	fi, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return none, nil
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
	if err := json.Unmarshal(data, &f); err != nil || f.SwitchedOff == nil || f.SwitchedOn == nil {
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
	for _, list := range []struct {
		names []Switch
		into  map[Switch]bool
		on    bool
	}{{*f.SwitchedOff, none.off, false}, {*f.SwitchedOn, none.on, true}} {
		// What saveOrUndo writes is sorted and has no repeats.
		if !slices.IsSorted(list.names) || len(slices.Compact(slices.Clone(list.names))) != len(list.names) {
			return nil, errors.New("it is damaged")
		}
		for _, sw := range list.names {
			// Also catches null, which decodes to an empty name. A known switch
			// in the wrong list was not written by Phoenix.
			if k, ok := known[sw]; !switchName.MatchString(string(sw)) || (ok && k.safeOn != list.on) {
				return nil, errors.New("it is damaged")
			}
			list.into[sw] = true
		}
	}
	for sw := range none.on {
		if none.off[sw] {
			return nil, errors.New("it is damaged")
		}
	}
	return none, nil
}

// Off reports whether the page switched sw off. The answer is the one in force
// now: ask again instead of keeping it. Only switches whose safe side is off
// are ever off.
func (s *Store) Off(sw Switch) bool {
	return s != nil && s.cur.Load().off[sw]
}

// On reports whether the page switched on the protection sw, which the config
// may leave off.
func (s *Store) On(sw Switch) bool {
	return s != nil && s.cur.Load().on[sw]
}

// Moved reports whether the page moved sw to its safe side.
func (s *Store) Moved(sw Switch) bool { return s.Off(sw) || s.On(sw) }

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

// SwitchedOff lists what the page switched off, sorted.
func (s *Store) SwitchedOff() []Switch {
	if s == nil {
		return nil
	}
	return sorted(s.cur.Load().off)
}

// SwitchedOn lists the protections the page switched on, sorted.
func (s *Store) SwitchedOn() []Switch {
	if s == nil {
		return nil
	}
	return sorted(s.cur.Load().on)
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
	k, ok := known[sw]
	if !ok {
		return fmt.Errorf("unknown switch %q", sw)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.cur.Load()
	next := &state{off: maps.Clone(cur.off), on: maps.Clone(cur.on)}
	moved := next.off
	if k.safeOn {
		moved = next.on
	}
	if on == k.safeOn {
		moved[sw] = true
	} else {
		delete(moved, sw)
	}
	return s.saveOrUndo(next)
}

// saveOrUndo saves next and puts it in force, unless the file still holds the
// old content: then the old state stays, so the next save does not carry what
// the caller was told failed.
func (s *Store) saveOrUndo(next *state) error {
	off, on := sorted(next.off), sorted(next.on)
	data, err := json.MarshalIndent(file{Version: fileVersion, SwitchedOff: &off, SwitchedOn: &on}, "", "  ")
	if err != nil {
		return err
	}
	if len(data) >= maxFileSize {
		return errors.New("too much to save") // the next start would not read it
	}
	// Saving replaces whatever is at the path. Something else that turned up
	// there since the start (a pipe, a socket) stays.
	if fi, err := os.Lstat(s.path); err == nil && !fi.Mode().IsRegular() {
		return errors.New("something that is not a settings file is at its path")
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
