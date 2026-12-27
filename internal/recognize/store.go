package recognize

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sync"

	"github.com/phoenixsec/phoenix/internal/fsutil"
	"github.com/phoenixsec/phoenix/internal/machine"
)

// Error codes. The API answers with these as they are.
const (
	CodeRuleInvalid  = "RULE_INVALID"
	CodeRuleExists   = "RULE_EXISTS"
	CodeRuleNotFound = "RULE_NOT_FOUND"
	CodeSaveFailed   = "SAVE_FAILED"
)

// maxRules is how many rules one machine can have.
const maxRules = 200

// Error is a refused change: a code for programs and text for people.
type Error struct {
	Code, Msg string
	Err       error // what the disk said; for the server's log only
}

func (e *Error) Error() string { return e.Msg }
func (e *Error) Unwrap() error { return e.Err }

// Store holds each machine's rules, by the machine's id, in order. A change is
// saved before it counts, and counts from the next request on.
type Store struct {
	path string
	ops  fsutil.AtomicOps

	mu      sync.Mutex
	rules   map[string][]Rule
	warning bool // the last save was not synced
}

type file struct {
	Version  int               `json:"version"`
	Machines map[string][]Rule `json:"machines"`
}

const fileVersion = 1

var ruleID = regexp.MustCompile(`^[0-9a-f]{8}$`)

// Open loads the rules. No file means no rules: nobody gets in by that. A file
// that is not exactly right is an error, so it is never written over.
func Open(path string) (*Store, error) {
	s := &Store{path: path, rules: map[string][]Rule{}}
	if fi, err := os.Lstat(path); err == nil && !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("caller rules file %s: not a regular file", path)
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading caller rules file: %w", err)
	}
	var f file
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("caller rules file %s: %w", path, err)
	}
	if _, err := dec.Token(); err != io.EOF || f.Machines == nil || f.Version != fileVersion {
		return nil, fmt.Errorf("caller rules file %s: not a rules file this version can read", path)
	}
	for id, list := range f.Machines {
		seen := map[string]bool{}
		for _, r := range list {
			why := r.problem()
			switch {
			case !machine.ValidID(id):
				why = "that is not a machine id"
			case !ruleID.MatchString(r.ID) || seen[r.ID]:
				why = "its id is missing or used twice"
			case r.Identity == "" || r.Serial == "":
				why = "a rule needs an identity"
			}
			if why != "" {
				return nil, fmt.Errorf("caller rules file %s: machine %q, rule %q: %s", path, id, r.ID, why)
			}
			seen[r.ID] = true
		}
		s.rules[id] = list
	}
	return s, nil
}

// For returns a machine's rules in order, to read and not to change.
// A nil Store has none.
func (s *Store) For(machineID string) []Rule {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rules[machineID]
}

// Machines returns the ids of the machines with a rule for exactly that
// identity.
func (s *Store) Machines(identity, serial string) (ids []string) {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, list := range s.rules {
		if slices.ContainsFunc(list, func(r Rule) bool { return r.Identity == identity && r.Serial == serial }) {
			ids = append(ids, id)
		}
	}
	return ids
}

// Rule returns one of a machine's rules.
func (s *Store) Rule(machineID, id string) (Rule, bool) {
	for _, r := range s.For(machineID) {
		if r.ID == id {
			return r, true
		}
	}
	return Rule{}, false
}

// change saves another list for one machine and then uses it. Lists are never
// changed in place: a request may be reading one. Caller holds s.mu.
func (s *Store) change(machineID string, list []Rule) (warned bool, err error) {
	next := map[string][]Rule{}
	for id, l := range s.rules {
		if id != machineID {
			next[id] = l
		}
	}
	if len(list) > 0 {
		next[machineID] = list
	}
	data, err := json.MarshalIndent(file{Version: fileVersion, Machines: next}, "", "  ")
	if err == nil {
		err = fsutil.WriteFileAtomicStrictOps(s.path, data, 0600, s.ops)
	}
	if errors.Is(err, fsutil.ErrDirSyncFailed) { // the file has the new content, so it is what counts
		sync := s.ops.SyncDir
		if sync == nil {
			sync = fsutil.SyncDir
		}
		warned, err = sync(filepath.Dir(s.path)) != nil, nil
	}
	if err != nil {
		return false, &Error{Code: CodeSaveFailed, Msg: "the change could not be saved; nothing happened", Err: err}
	}
	s.rules, s.warning = next, warned
	return warned, nil
}

// Add puts a rule at the end of a machine's list, or in front of the rule with
// the id before. It returns the rule with its new id.
func (s *Store) Add(machineID string, r Rule, before string) (Rule, bool, error) {
	slices.Sort(r.Folders)
	r.Folders = slices.Compact(r.Folders)
	if why := r.problem(); why != "" {
		return Rule{}, false, &Error{Code: CodeRuleInvalid, Msg: why}
	}
	if !machine.ValidID(machineID) || r.Identity == "" || r.Serial == "" {
		return Rule{}, false, &Error{Code: CodeRuleInvalid, Msg: "a rule needs a machine and an identity"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	list := s.rules[machineID]
	if len(list) >= maxRules {
		return Rule{}, false, &Error{Code: CodeRuleInvalid, Msg: fmt.Sprintf("a machine can have at most %d rules", maxRules)}
	}
	at := len(list)
	for i, old := range list {
		if old.Login == r.Login && old.Program == r.Program && old.Unit == r.Unit && slices.Equal(old.Folders, r.Folders) {
			return Rule{}, false, &Error{Code: CodeRuleExists, Msg: fmt.Sprintf("rule %s already covers exactly this; take it away first", old.ID)}
		}
		if before != "" && old.ID == before {
			at = i
		}
	}
	if before != "" && (at == len(list)) {
		return Rule{}, false, &Error{Code: CodeRuleNotFound, Msg: "there is no rule " + before + " to put it in front of"}
	}
	for r.ID = newID(); slices.ContainsFunc(list, func(o Rule) bool { return o.ID == r.ID }); {
		r.ID = newID()
	}
	warned, err := s.change(machineID, slices.Insert(slices.Clone(list), at, r))
	return r, warned, err
}

// Forget takes a rule away and returns it.
func (s *Store) Forget(machineID, id string) (Rule, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := s.rules[machineID]
	i := slices.IndexFunc(list, func(r Rule) bool { return r.ID == id })
	if i < 0 {
		return Rule{}, false, &Error{Code: CodeRuleNotFound, Msg: "this machine has no rule " + id}
	}
	r := list[i]
	warned, err := s.change(machineID, slices.Delete(slices.Clone(list), i, i+1))
	return r, warned, err
}

// Drop takes all of a removed machine's rules away. They count for nothing
// without it: a machine's id is never used again.
func (s *Store) Drop(machineID string) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.rules[machineID]) == 0 {
		return nil
	}
	_, err := s.change(machineID, nil)
	return err
}

// Warning reports whether the last save is not yet confirmed by the disk.
func (s *Store) Warning() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.warning
}

// newID returns a rule's id.
func newID() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
