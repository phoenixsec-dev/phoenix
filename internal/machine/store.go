package machine

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/phoenixsec/phoenix/internal/crypto"
	"github.com/phoenixsec/phoenix/internal/fsutil"
)

// SyncWarning is the warning a command carries when its change is in use and
// in the file, but the disk could not confirm it survives a power cut.
const SyncWarning = "saved, but the disk reported a sync error; check `phoenix machine list` after any power cut"

// Options configure Open. Everything but Path and MustExist is for tests.
type Options struct {
	Path string
	// MustExist makes a missing file an error. For a start that just saw it.
	MustExist bool
	Now       func() time.Time
	Ops       fsutil.AtomicOps
	// Observe is told every lookup and transition, under the store's lock.
	Observe func(kind, name, enrolmentID, keyHash string)
}

// Store holds the machine records and saves every change before it answers.
type Store struct {
	opts Options

	mu       sync.Mutex
	machines map[string]*Machine
	lastSeen map[string]time.Time // in memory only
	warning  bool                 // the last save was not synced
}

type file struct {
	Machines map[string]*Machine `json:"machines"`
}

// Open loads the store. A missing file is an empty store unless it must exist; a
// file that is anything but a machines file is an error, so it is never written
// over.
func Open(opts Options) (*Store, error) {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	s := &Store{opts: opts, machines: map[string]*Machine{}, lastSeen: map[string]time.Time{}}
	if fi, err := os.Stat(opts.Path); err == nil && !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("machines file %s: not a regular file", opts.Path)
	}
	data, err := os.ReadFile(opts.Path)
	if errors.Is(err, os.ErrNotExist) && !opts.MustExist {
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading machines file: %w", err)
	}
	var f file
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("machines file %s: %w", opts.Path, err)
	}
	if _, err := dec.Token(); err != io.EOF || f.Machines == nil {
		return nil, fmt.Errorf("machines file %s: not a Phoenix machines file", opts.Path)
	}
	if err := checkFields(data); err != nil {
		return nil, fmt.Errorf("machines file %s: %w", opts.Path, err)
	}
	names := map[string]bool{}
	for id, m := range f.Machines {
		if err := checkRecord(id, m); err != nil {
			return nil, fmt.Errorf("machines file %s: %w", opts.Path, err)
		}
		if names[m.Name] {
			return nil, fmt.Errorf("machines file %s: two machines are called %q", opts.Path, m.Name)
		}
		names[m.Name] = true
		s.machines[id] = m.clone()
	}
	return s, nil
}

// CreateEmpty writes a machines file without machines, where there is none.
func CreateEmpty(path string) error {
	data, err := json.MarshalIndent(file{Machines: map[string]*Machine{}}, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFileNew(path, data, 0600)
}

// Serves reports whether a confirmed machine has a socket for exactly that
// identity, so that it can be used without a token.
func (s *Store) Serves(identity, serial string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, m := range s.machines {
		if m.Active == nil {
			continue
		}
		for _, so := range m.Sockets {
			if so.Identity == identity && so.Serial == serial {
				return true
			}
		}
	}
	return false
}

// Confirmed reports whether the machine with this id has a key that works.
func (s *Store) Confirmed(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.machines[id]
	return m != nil && m.Active != nil
}

// checkFields refuses a record with a field missing or null. A missing
// address_lock would otherwise read as "off".
func checkFields(data []byte) error {
	var f struct {
		Machines map[string]map[string]json.RawMessage `json:"machines"`
	}
	if err := json.Unmarshal(data, &f); err != nil {
		return err
	}
	for id, m := range f.Machines {
		for _, k := range []string{"id", "name", "hostname", "created_at", "address_lock", "allowed_addresses", "addresses_set_by_admin", "sockets"} {
			if v, ok := m[k]; !ok || string(v) == "null" {
				return fmt.Errorf("record %q has no %s", id, k)
			}
		}
	}
	return nil
}

// checkRecord refuses a record that no transition could have made.
func checkRecord(id string, m *Machine) error {
	if m == nil || m.ID != id || !ValidID(id) || !ValidName(m.Name) {
		return fmt.Errorf("record %q is not valid", id)
	}
	if m.Active == nil && m.Pending == nil {
		return fmt.Errorf("machine %q has no key and no enrolment", m.Name)
	}
	if a := m.Active; a != nil && (!enrolmentRE.MatchString(a.EnrolmentID) || !ValidKeyHash(a.KeyHash) || a.Fingerprint != Fingerprint(a.KeyHash) ||
		a.ConfirmedAt.IsZero() || a.ConfirmedBy == "") {
		return fmt.Errorf("machine %q: the active key is not valid", m.Name)
	}
	if p := m.Pending; p != nil {
		redeemed := p.KeyHash != ""
		if !enrolmentRE.MatchString(p.EnrolmentID) || !ValidKeyHash(p.CodeHash) || p.CodeExpires.IsZero() || redeemed == p.ConfirmBy.IsZero() ||
			!redeemed && (p.Fingerprint != "" || p.EnrolAddress != "") ||
			redeemed && (!ValidKeyHash(p.KeyHash) || p.Fingerprint != Fingerprint(p.KeyHash)) ||
			m.Active != nil && m.Active.EnrolmentID == p.EnrolmentID {
			return fmt.Errorf("machine %q: the pending enrolment is not valid", m.Name)
		}
	}
	addresses := m.AllowedAddresses
	if m.Pending != nil && m.Pending.KeyHash != "" {
		addresses = append([]string{m.Pending.EnrolAddress}, addresses...)
	}
	for _, a := range addresses {
		if n, err := NormalizeAddress(a); err != nil || n != a {
			return fmt.Errorf("machine %q: address %q is not valid", m.Name, a)
		}
	}
	// The lock is only off because an admin said "any", which empties the list.
	// With the lock on the list is empty only before the first confirm, which
	// puts exactly one address on it; only an admin puts more.
	n := len(m.AllowedAddresses)
	if !m.AddressLock && (!m.AddressesSetByAdmin || n > 0) ||
		m.AddressLock && n == 0 && (m.Active != nil || m.AddressesSetByAdmin) ||
		!m.AddressesSetByAdmin && (m.Active == nil && n > 0 || m.Active != nil && n != 1) {
		return fmt.Errorf("machine %q: its address lock and addresses do not fit together", m.Name)
	}
	for name, so := range m.Sockets {
		if !ValidSocket(name) || so.Identity == "" || so.Serial == "" || so.MappingID != "" && !mappingRE.MatchString(so.MappingID) {
			return fmt.Errorf("machine %q: socket %q is not valid", m.Name, name)
		}
	}
	return nil
}

func (s *Store) observe(kind, name, enrolmentID, keyHash string) {
	if s.opts.Observe != nil {
		s.opts.Observe(kind, name, enrolmentID, keyHash)
	}
}

// change runs one transition on a copy and saves it before it takes effect.
// fn returns false when there is nothing to save. warned is true when what is
// in use was saved but not synced, also when that was an earlier change. Caller holds s.mu.
func (s *Store) change(fn func(next map[string]*Machine, now time.Time) (bool, error)) (warned bool, err error) {
	now := s.opts.Now()
	next := make(map[string]*Machine, len(s.machines))
	for id, m := range s.machines {
		if l := m.live(now); l != nil {
			next[id] = l
		}
	}
	changed, err := fn(next, now)
	if err != nil || !changed {
		return s.warning, err
	}
	data, err := json.MarshalIndent(file{Machines: next}, "", "  ")
	if err != nil {
		return false, &Error{Code: CodeSaveFailed, Msg: "the change could not be saved; nothing happened", Err: err}
	}
	err = fsutil.WriteFileAtomicStrictOps(s.opts.Path, data, 0600, s.opts.Ops)
	if errors.Is(err, fsutil.ErrDirSyncFailed) {
		// The file has the new content, so it is what counts.
		warned = !s.retrySync()
		if warned {
			log.Printf("ERROR: %s was saved but the disk could not confirm it: %v", s.opts.Path, err)
		}
	} else if err != nil {
		return false, &Error{Code: CodeSaveFailed, Msg: "the change could not be saved; nothing happened", Err: err}
	}
	s.machines, s.warning = next, warned
	for id := range s.lastSeen {
		if next[id] == nil {
			delete(s.lastSeen, id)
		}
	}
	return warned, nil
}

// retrySync tries up to three more times to sync the folder.
func (s *Store) retrySync() bool {
	sync := s.opts.Ops.SyncDir
	if sync == nil {
		sync = fsutil.SyncDir
	}
	for range 3 {
		if sync(filepath.Dir(s.opts.Path)) == nil {
			return true
		}
	}
	return false
}

// byName finds a machine in a set of records.
func byName(ms map[string]*Machine, name string) *Machine {
	for _, m := range ms {
		if m.Name == name {
			return m
		}
	}
	return nil
}

func notFound(name string) error {
	return fail(CodeMachineNotFound, "there is no machine called %q", name)
}

// Added is what Add returns. Code is shown once and kept nowhere.
type Added struct {
	ID, Name, EnrolmentID, Code string
	Warned                      bool
}

// Add makes a machine and a one-time enrolment code. With again the machine
// must exist; its pending enrolment is replaced and its active key stays.
func (s *Store) Add(name string, again bool) (Added, error) {
	if !ValidName(name) {
		return Added{}, fail(CodeInvalid, "a machine name is 1 to 63 of a-z, 0-9, dot and dash, starting with a letter or digit")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := Added{Name: name, EnrolmentID: newHex(4), Code: newCode()}
	warned, err := s.change(func(next map[string]*Machine, now time.Time) (bool, error) {
		m := byName(next, name)
		switch {
		case m == nil && again:
			return false, notFound(name)
		case m != nil && !again:
			return false, fail(CodeMachineExists, "there is already a machine called %q (use --again to give it a new key)", name)
		case m == nil:
			id := idPrefix + newHex(6)
			for next[id] != nil {
				id = idPrefix + newHex(6)
			}
			m = &Machine{ID: id, Name: name, CreatedAt: now.UTC(), AddressLock: true, AllowedAddresses: []string{}, Sockets: map[string]Socket{}}
			next[id] = m
		}
		// Two attempts never share an id, or one's confirmation string could
		// confirm the other.
		for (m.Pending != nil && m.Pending.EnrolmentID == out.EnrolmentID) || (m.Active != nil && m.Active.EnrolmentID == out.EnrolmentID) {
			out.EnrolmentID = newHex(4)
		}
		m.Pending = &Pending{EnrolmentID: out.EnrolmentID, CodeHash: crypto.HashToken(out.Code), CodeExpires: now.Add(CodeTTL).UTC()}
		out.ID = m.ID
		return true, nil
	})
	if err != nil {
		return Added{}, err
	}
	out.Warned = warned
	s.observe("add", name, out.EnrolmentID, "")
	return out, nil
}

// Enrolled is what Enroll returns.
type Enrolled struct {
	ID, Name, EnrolmentID, Fingerprint string
	Repeat                             bool // a lost answer asked for again; nothing changed
	Warned                             bool
}

// Enroll redeems a code for a key. The same code and key may be sent again
// until the enrolment's confirm deadline, which that does not extend.
func (s *Store) Enroll(code, keyHash, hostname, address string) (Enrolled, error) {
	addr, err := NormalizeAddress(address)
	if err != nil || !ValidKeyHash(keyHash) || !ValidHostname(hostname) {
		return Enrolled{}, fail(CodeInvalid, "the enrolment request is not valid")
	}
	invalid := fail(CodeEnrolInvalid, "the enrolment code is not valid or has expired")
	norm, ok := NormalizeCode(code)
	if !ok {
		return Enrolled{}, invalid
	}
	codeHash := []byte(crypto.HashToken(norm))
	s.mu.Lock()
	defer s.mu.Unlock()
	var out Enrolled
	warned, err := s.change(func(next map[string]*Machine, now time.Time) (bool, error) {
		for _, m := range next {
			p := m.Pending
			if p == nil || subtle.ConstantTimeCompare([]byte(p.CodeHash), codeHash) != 1 {
				continue
			}
			out = Enrolled{ID: m.ID, Name: m.Name, EnrolmentID: p.EnrolmentID, Fingerprint: Fingerprint(keyHash)}
			if p.KeyHash != "" {
				if subtle.ConstantTimeCompare([]byte(p.KeyHash), []byte(keyHash)) != 1 {
					return false, fail(CodeEnrolUsed, "the enrolment code was already used")
				}
				out.Repeat = true
				return false, nil
			}
			p.KeyHash, p.Fingerprint, p.EnrolAddress = keyHash, out.Fingerprint, addr
			p.ConfirmBy = now.Add(ConfirmTTL).UTC()
			m.Hostname = hostname
			return true, nil
		}
		return false, invalid
	})
	if err != nil {
		return Enrolled{}, err
	}
	out.Warned = warned
	s.observe("enroll", out.Name, out.EnrolmentID, keyHash)
	return out, nil
}

// Confirm makes a redeemed enrolment's key the active one. The previous key
// stops working in the same step. The enrolment id names the attempt, because
// a fingerprint alone only names a key. changed is false for a lost answer asked
// for again.
func (s *Store) Confirm(name, enrolmentID, fingerprint string, acceptAddress bool, by string) (changed, warned bool, err error) {
	enrolmentID, fingerprint = plainHex(enrolmentID), plainHex(fingerprint)
	s.mu.Lock()
	defer s.mu.Unlock()
	var activated string
	warned, err = s.change(func(next map[string]*Machine, now time.Time) (bool, error) {
		m := byName(next, name)
		if m == nil {
			return false, notFound(name)
		}
		if a := m.Active; a != nil && a.EnrolmentID == enrolmentID && a.Fingerprint == fingerprint {
			return false, nil
		}
		p := m.Pending
		if p == nil || p.KeyHash == "" || p.EnrolmentID != enrolmentID {
			return false, fail(CodeEnrolNotPending, "no enrolment with that confirmation string is waiting on %q", name)
		}
		if subtle.ConstantTimeCompare([]byte(p.Fingerprint), []byte(fingerprint)) != 1 {
			return false, fail(CodeFingerprintMismatch, "the fingerprint is not the one waiting on %q; read it on the machine's own screen", name)
		}
		switch {
		case m.Active == nil && !m.AddressesSetByAdmin:
			m.AllowedAddresses = []string{p.EnrolAddress}
		case m.AddressAllowed(p.EnrolAddress):
		case acceptAddress:
			m.AllowedAddresses = []string{p.EnrolAddress}
		default:
			return false, fail(CodeEnrolAddressNew, "this machine enrolled from a new address, %s", p.EnrolAddress)
		}
		m.Active = &Active{EnrolmentID: p.EnrolmentID, KeyHash: p.KeyHash, Fingerprint: p.Fingerprint, ConfirmedAt: now.UTC(), ConfirmedBy: by}
		m.Pending = nil
		activated = p.KeyHash
		return true, nil
	})
	if err == nil && activated != "" {
		s.observe("activate", name, enrolmentID, activated)
	}
	return activated != "" && err == nil, warned, err
}

// Remove deletes a machine. The id must be the machine's, so a repeated
// request can never hit a newer machine of the same name.
func (s *Store) Remove(name, id string) (warned bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	warned, err = s.change(func(next map[string]*Machine, _ time.Time) (bool, error) {
		m := byName(next, name)
		if m == nil {
			return false, notFound(name)
		}
		if m.ID != id {
			return false, fail(CodeMachineIDMismatch, "%q is now a different machine (%s)", name, m.ID)
		}
		delete(next, m.ID)
		return true, nil
	})
	if err == nil {
		s.observe("remove", name, "", "")
	}
	return warned, err
}

// update runs fn on one machine by name and saves it.
func (s *Store) update(name string, fn func(m *Machine) error) (Machine, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out Machine
	warned, err := s.change(func(next map[string]*Machine, _ time.Time) (bool, error) {
		m := byName(next, name)
		if m == nil {
			return false, notFound(name)
		}
		if err := fn(m); err != nil {
			return false, err
		}
		out = *m.clone()
		return true, nil
	})
	return out, warned, err
}

// Allow maps a socket to an identity, replacing a mapping of that name. The
// serial must already be on disk (acl.EnsureSerial), and id is the machine the
// caller meant: saving that serial takes time, and the name may be another's now.
func (s *Store) Allow(name, id, socket, identity, serial string) (warned bool, err error) {
	if !ValidSocket(socket) {
		return false, fail(CodeInvalid, "a socket name is 1 to 48 of a-z, 0-9, dot, underscore and dash, starting with a letter or digit")
	}
	if identity == "" || serial == "" {
		return false, fail(CodeInvalid, "a socket needs an identity")
	}
	_, warned, err = s.update(name, func(m *Machine) error {
		if m.ID != id {
			return fail(CodeMachineIDMismatch, "%q is now a different machine (%s)", name, m.ID)
		}
		// Repeating setup keeps grants. Removing or changing the mapping ends them.
		if old := m.Sockets[socket]; old.Identity != identity || old.Serial != serial {
			m.Sockets[socket] = Socket{Identity: identity, Serial: serial, MappingID: newHex(16)}
		}
		return nil
	})
	return warned, err
}

// Disallow removes a socket's mapping.
func (s *Store) Disallow(name, socket string) (warned bool, err error) {
	_, warned, err = s.update(name, func(m *Machine) error {
		if _, ok := m.Sockets[socket]; !ok {
			return fail(CodeSocketNotFound, "%q has no socket called %q", name, socket)
		}
		delete(m.Sockets, socket)
		return nil
	})
	return warned, err
}

// SetAddresses sets where a machine's key may be used from; anywhere turns the
// address lock off.
func (s *Store) SetAddresses(name string, addresses []string, anywhere bool) (Machine, bool, error) {
	if anywhere == (len(addresses) > 0) {
		return Machine{}, false, fail(CodeInvalid, "give one or more addresses, or any")
	}
	list := []string{}
	for _, a := range addresses {
		n, err := NormalizeAddress(a)
		if err != nil {
			return Machine{}, false, fail(CodeInvalid, "%q is not an IP address", a)
		}
		list = append(list, n)
	}
	return s.update(name, func(m *Machine) error {
		m.AddressLock, m.AllowedAddresses, m.AddressesSetByAdmin = !anywhere, list, true
		return nil
	})
}

// KeyState says which of a machine's keys matched.
type KeyState int

const (
	KeyUnknown KeyState = iota
	KeyActive
	KeyPending
)

// Authenticate finds the machine a presented id and key belong to.
func (s *Store) Authenticate(id, key string) (Machine, KeyState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.observe("lookup", id, "", "")
	m := s.machines[id]
	if m == nil || !ValidKey(key) {
		return Machine{}, KeyUnknown
	}
	l := m.live(s.opts.Now())
	if l == nil {
		return Machine{}, KeyUnknown
	}
	hash := []byte(crypto.HashToken(key))
	if l.Active != nil && subtle.ConstantTimeCompare([]byte(l.Active.KeyHash), hash) == 1 {
		return *l, KeyActive
	}
	if l.Pending != nil && l.Pending.KeyHash != "" && subtle.ConstantTimeCompare([]byte(l.Pending.KeyHash), hash) == 1 {
		return *l, KeyPending
	}
	return Machine{}, KeyUnknown
}

// Seen notes that a machine was just served.
func (s *Store) Seen(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.machines[id] != nil {
		s.lastSeen[id] = s.opts.Now().UTC()
	}
}

// Listed is a machine and when it was last served (zero if not since start).
type Listed struct {
	Machine
	LastSeen time.Time
}

// List returns every machine by name, and whether the last save is not yet
// confirmed by the disk.
func (s *Store) List() ([]Listed, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.opts.Now()
	out := []Listed{}
	for id, m := range s.machines {
		if l := m.live(now); l != nil {
			out = append(out, Listed{Machine: *l, LastSeen: s.lastSeen[id]})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, s.warning
}

// Get returns the machine called name.
func (s *Store) Get(name string) (Listed, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m := byName(s.machines, name); m != nil {
		if l := m.live(s.opts.Now()); l != nil {
			return Listed{Machine: *l, LastSeen: s.lastSeen[m.ID]}, true
		}
	}
	return Listed{}, false
}

// Expire saves the records without expired enrolments, if there are any. They
// already count for nothing without it.
func (s *Store) Expire() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.change(func(_ map[string]*Machine, now time.Time) (bool, error) {
		for _, m := range s.machines {
			if m.Pending != nil && m.Pending.expired(now) {
				return true, nil
			}
		}
		return false, nil
	})
	return err
}

// Run calls Expire every interval until ctx ends.
func (s *Store) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := s.Expire(); err != nil {
				log.Printf("WARNING: dropping expired machine enrolments: %v", errors.Join(err, errors.Unwrap(err)))
			}
		}
	}
}
