package machine

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/phoenixsec/phoenix/internal/crypto"
	"github.com/phoenixsec/phoenix/internal/fsutil"
)

const addr = "192.0.2.7"

// env is a store on disk with a clock the test moves.
type env struct {
	*testing.T
	path string
	now  time.Time
	ops  fsutil.AtomicOps
	seen func(kind, name, keyHash string)
	s    *Store
}

func newEnv(t *testing.T) *env {
	e := &env{T: t, path: filepath.Join(t.TempDir(), "machines.json"), now: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)}
	e.open()
	return e
}

func (e *env) open() {
	e.Helper()
	ops := fsutil.AtomicOps{
		Rename: func(a, b string) error {
			if e.ops.Rename != nil {
				return e.ops.Rename(a, b)
			}
			return os.Rename(a, b)
		},
		SyncDir: func(d string) error {
			if e.ops.SyncDir != nil {
				return e.ops.SyncDir(d)
			}
			return nil
		},
	}
	s, err := Open(Options{Path: e.path, Now: func() time.Time { return e.now }, Ops: ops, Observe: func(k, n, h string) {
		if e.seen != nil {
			e.seen(k, n, h)
		}
	}})
	if err != nil {
		e.Fatal(err)
	}
	e.s = s
}

func (e *env) at(d time.Duration) {
	e.now = time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC).Add(d * time.Second)
}

func (e *env) add(name string, again bool) Added {
	e.Helper()
	a, err := e.s.Add(name, again)
	if err != nil {
		e.Fatal(err)
	}
	return a
}

// enrol redeems a code for a new key and returns the key and the answer.
func (e *env) enrol(code string) (string, Enrolled) {
	e.Helper()
	key := NewKey()
	out, err := e.s.Enroll(code, crypto.HashToken(key), "nas", addr)
	if err != nil {
		e.Fatal(err)
	}
	return key, out
}

// active makes an active machine and returns its key.
func (e *env) active(name string) string {
	e.Helper()
	key, en := e.enrol(e.add(name, false).Code)
	e.confirm(name, en, "")
	return key
}

func (e *env) confirm(name string, en Enrolled, wantCode string) {
	e.Helper()
	_, err := e.s.Confirm(name, en.EnrolmentID, en.Fingerprint, false, "admin")
	e.want(err, wantCode)
}

func (e *env) want(err error, code string) {
	e.Helper()
	var me *Error
	got := ""
	if errors.As(err, &me) {
		got = me.Code
	} else if err != nil {
		got = err.Error()
	}
	if got != code {
		e.Errorf("error %q, want %q", got, code)
	}
}

func (e *env) get(name string) *Machine {
	list, _ := e.s.List()
	for _, m := range list {
		if m.Name == name {
			return &m.Machine
		}
	}
	return nil
}

func (e *env) state(m, key string, want KeyState) {
	e.Helper()
	if _, got := e.s.Authenticate(m, key); got != want {
		e.Errorf("key state %v, want %v", got, want)
	}
}

// T-MS-1 to 3: the way through, and what is kept of it.
func TestEnrolAndConfirm(t *testing.T) {
	e := newEnv(t)
	a := e.add("nas", false)
	m := e.get("nas")
	if m.Status() != "pending_code" || len(a.Code) != 16 || !m.Pending.CodeExpires.Equal(e.now.Add(600*time.Second)) || len(m.AllowedAddresses) != 0 || !m.AddressLock {
		t.Errorf("after add: %+v %+v", m, m.Pending)
	}
	if b, _ := os.ReadFile(e.path); strings.Contains(string(b), a.Code) {
		t.Error("the code is in the file")
	}
	key, en := e.enrol(a.Code)
	m = e.get("nas")
	if p := m.Pending; m.Status() != "awaiting_confirm" || p.KeyHash != crypto.HashToken(key) || p.EnrolAddress != addr || !p.ConfirmBy.Equal(e.now.Add(600*time.Second)) || en.EnrolmentID != a.EnrolmentID {
		t.Errorf("after enrol: %+v", m.Pending)
	}
	e.state(a.ID, key, KeyPending)
	id, fp, ok := SplitConfirmation(strings.ToUpper(ConfirmationString(en.EnrolmentID, en.Fingerprint)))
	if !ok || id != en.EnrolmentID || fp != en.Fingerprint {
		t.Error("confirmation string does not read back")
	}
	e.confirm("nas", en, "")
	m = e.get("nas")
	if m.Status() != "active" || m.Pending != nil || m.Active.EnrolmentID != a.EnrolmentID || m.Active.ConfirmedBy != "admin" || !reflect.DeepEqual(m.AllowedAddresses, []string{addr}) {
		t.Errorf("after confirm: %+v", m)
	}
	e.state(a.ID, key, KeyActive)

	// T-MS-15: the same after a reload.
	before := e.get("nas")
	e.open()
	if !reflect.DeepEqual(before, e.get("nas")) {
		t.Errorf("reloaded %+v, want %+v", e.get("nas"), before)
	}
	if fi, _ := os.Stat(e.path); fi.Mode().Perm() != 0600 {
		t.Errorf("file mode %v", fi.Mode())
	}
}

// T-MS-3b, 12: an address list set by hand is never replaced quietly.
func TestAddressRuleAtConfirm(t *testing.T) {
	accept := func(e *env, name string, en Enrolled) {
		_, err := e.s.Confirm(name, en.EnrolmentID, en.Fingerprint, true, "admin")
		e.want(err, "")
	}
	for name, c := range map[string]struct {
		active bool // a replacement rather than a first enrolment
		list   []string
		any    bool
		code   string
		after  []string
	}{
		"first, hand-set elsewhere":   {list: []string{"198.51.100.9"}, code: CodeEnrolAddressNew, after: []string{addr}},
		"replacement, hand-set":       {active: true, list: []string{"198.51.100.9"}, code: CodeEnrolAddressNew, after: []string{addr}},
		"replacement, on list of two": {active: true, list: []string{"198.51.100.9", addr}, after: []string{"198.51.100.9", addr}},
		"lock off":                    {active: true, any: true, after: []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			var code string
			if c.active {
				e.active("nas")
			} else {
				code = e.add("nas", false).Code
			}
			if _, _, err := e.s.SetAddresses("nas", c.list, c.any); err != nil {
				t.Fatal(err)
			}
			if c.active {
				code = e.add("nas", true).Code
			}
			_, en := e.enrol(code)
			before := e.get("nas")
			e.confirm("nas", en, c.code)
			if c.code != "" {
				if !reflect.DeepEqual(before, e.get("nas")) {
					t.Error("a refused confirm changed the record")
				}
				accept(e, "nas", en)
			}
			if got := e.get("nas"); got.Status() != "active" || !reflect.DeepEqual(got.AllowedAddresses, c.after) {
				t.Errorf("%s %v, want active %v", got.Status(), got.AllowedAddresses, c.after)
			}
		})
	}
}

// T-MS-4 to 7: both deadlines, and a lost answer asked for again.
func TestDeadlines(t *testing.T) {
	t.Run("code not redeemed", func(t *testing.T) {
		e := newEnv(t)
		a := e.add("nas", false)
		e.at(601)
		_, err := e.s.Enroll(a.Code, crypto.HashToken(NewKey()), "nas", addr)
		e.want(err, CodeEnrolInvalid)
		if e.get("nas") != nil {
			t.Error("the record is still there")
		}
	})
	t.Run("not confirmed", func(t *testing.T) {
		e := newEnv(t)
		_, en := e.enrol(e.add("nas", false).Code)
		e.at(601)
		e.confirm("nas", en, CodeMachineNotFound)
	})
	for _, confirm := range []bool{true, false} {
		t.Run(fmt.Sprintf("redeemed late, confirm %v", confirm), func(t *testing.T) {
			e := newEnv(t)
			a := e.add("nas", false)
			e.at(590)
			key, en := e.enrol(a.Code)
			e.at(601)
			again, err := e.s.Enroll(a.Code, crypto.HashToken(key), "nas", addr)
			e.want(err, "")
			if again.ID != en.ID || again.EnrolmentID != en.EnrolmentID || !again.Repeat {
				t.Errorf("retry answered %+v, first %+v", again, en)
			}
			e.at(1000)
			if confirm {
				e.confirm("nas", en, "")
				return
			}
			e.at(1191)
			e.confirm("nas", en, CodeMachineNotFound)
			if e.get("nas") != nil {
				t.Error("the record is still there")
			}
		})
	}
	t.Run("retry does not extend", func(t *testing.T) {
		e := newEnv(t)
		a := e.add("nas", false)
		key, _ := e.enrol(a.Code)
		by := e.get("nas").Pending.ConfirmBy
		e.at(300)
		_, err := e.s.Enroll(a.Code, crypto.HashToken(key), "nas", addr)
		e.want(err, "")
		if !e.get("nas").Pending.ConfirmBy.Equal(by) {
			t.Error("confirm deadline moved")
		}
		_, err = e.s.Enroll(a.Code, crypto.HashToken(NewKey()), "nas", addr)
		e.want(err, CodeEnrolUsed)
	})
}

// T-MS-8 to 10: the old key works until the confirm, and dies at it.
func TestReplaceKey(t *testing.T) {
	e := newEnv(t)
	keyA := e.active("nas")
	id := e.get("nas").ID
	if _, err := e.s.Allow("nas", "app", "app", "serial"); err != nil {
		t.Fatal(err)
	}
	before := e.get("nas")
	keyB, enB := e.enrol(e.add("nas", true).Code)
	e.state(id, keyA, KeyActive)
	e.state(id, keyB, KeyPending)
	if e.get("nas").Status() != "active_replacing" {
		t.Errorf("status %s", e.get("nas").Status())
	}
	// Not confirmed in time: nothing changed.
	e.at(601)
	e.state(id, keyA, KeyActive)
	e.state(id, keyB, KeyUnknown)
	e.confirm("nas", enB, CodeEnrolNotPending)
	// A further add discards a redeemed one.
	keyC, _ := e.enrol(e.add("nas", true).Code)
	code := e.add("nas", true).Code
	e.state(id, keyC, KeyUnknown)
	keyD, enD := e.enrol(code)
	e.confirm("nas", enD, "")
	e.state(id, keyA, KeyUnknown)
	e.state(id, keyD, KeyActive)
	after := e.get("nas")
	if after.ID != before.ID || !reflect.DeepEqual(after.Sockets, before.Sockets) || !reflect.DeepEqual(after.AllowedAddresses, before.AllowedAddresses) {
		t.Errorf("replacing the key changed %+v to %+v", before, after)
	}
}

// T-MS-11, 11b: a confirm names the attempt and the key.
func TestConfirmAnswers(t *testing.T) {
	e := newEnv(t)
	e.confirm("ghost", Enrolled{EnrolmentID: "00000000", Fingerprint: "000000000000"}, CodeMachineNotFound)
	_, en := e.enrol(e.add("nas", false).Code)
	e.confirm("nas", Enrolled{EnrolmentID: en.EnrolmentID, Fingerprint: "000000000000"}, CodeFingerprintMismatch)
	e.confirm("nas", Enrolled{EnrolmentID: "00000000", Fingerprint: en.Fingerprint}, CodeEnrolNotPending)
	if e.get("nas").Status() != "awaiting_confirm" {
		t.Error("a refused confirm changed something")
	}
	e.confirm("nas", en, "")
	e.confirm("nas", en, "") // a retry
	e.confirm("nas", Enrolled{EnrolmentID: "00000000", Fingerprint: en.Fingerprint}, CodeEnrolNotPending)
	a := e.add("nas", true)
	e.confirm("nas", Enrolled{EnrolmentID: a.EnrolmentID, Fingerprint: en.Fingerprint}, CodeEnrolNotPending)

	// The same key redeemed for two attempts.
	hash := crypto.HashToken(NewKey())
	e1, err := e.s.Enroll(a.Code, hash, "nas", addr)
	e.want(err, "")
	b := e.add("nas", true)
	e2, err := e.s.Enroll(b.Code, hash, "nas", addr)
	e.want(err, "")
	e.confirm("nas", e1, CodeEnrolNotPending)
	e.confirm("nas", e2, "")
	if e.get("nas").Active.KeyHash != hash {
		t.Error("the second attempt did not activate")
	}
}

// T-MS-13, 14: names, ids and a stale remove.
func TestAddAndRemove(t *testing.T) {
	e := newEnv(t)
	old := e.add("nas", false).ID
	_, err := e.s.Add("nas", false)
	e.want(err, CodeMachineExists)
	_, err = e.s.Add("ghost", true)
	e.want(err, CodeMachineNotFound)
	_, err = e.s.Remove("nas", "mch_000000000000")
	e.want(err, CodeMachineIDMismatch)
	_, err = e.s.Remove("nas", old)
	e.want(err, "")
	_, err = e.s.Remove("nas", old)
	e.want(err, CodeMachineNotFound)
	e.add("nas", false)
	_, err = e.s.Remove("nas", old)
	e.want(err, CodeMachineIDMismatch)
	if e.get("nas") == nil {
		t.Error("a stale remove hit the new machine")
	}
	for range 1000 {
		if a := e.add("nas", true); a.ID == old {
			t.Fatal("an id was handed out twice")
		}
	}
}

// T-MS-16: a failed save changes nothing; one that only could not be synced
// counts, says so, and still hands over the code.
func TestFailedSaves(t *testing.T) {
	e := newEnv(t)
	e.active("nas")
	before, file := e.get("nas"), readFile(t, e.path)
	e.ops.Rename = func(string, string) error { return syscall.ENOSPC }
	_, err := e.s.Allow("nas", "app", "app", "serial")
	e.want(err, CodeSaveFailed)
	_, err = e.s.Add("box", false)
	e.want(err, CodeSaveFailed)
	if !reflect.DeepEqual(before, e.get("nas")) || e.get("box") != nil || readFile(t, e.path) != file {
		t.Error("a failed save changed something")
	}
	e.ops.Rename = nil
	warned, err := e.s.Allow("nas", "app", "app", "serial")
	if e.want(err, ""); warned {
		t.Error("a clean save warned")
	}

	tries := 0
	e.ops.SyncDir = func(string) error { tries++; return syscall.EIO }
	a := e.add("box", false)
	if _, w := e.s.List(); !a.Warned || !w || len(a.Code) != 16 || tries != 4 {
		t.Errorf("warned %v, list %v, code %d characters, %d tries", a.Warned, w, len(a.Code), tries)
	}
	if !strings.Contains(readFile(t, e.path), a.ID) || e.get("box") == nil {
		t.Error("the new record is not both in memory and in the file")
	}
	e.ops.SyncDir = nil
	e.add("box", true)
	if _, w := e.s.List(); w {
		t.Error("still warning after a clean save")
	}
	// One failure, then a sync that works: clean.
	tries = 0
	e.ops.SyncDir = func(string) error {
		if tries++; tries == 1 {
			return syscall.EIO
		}
		return nil
	}
	if a := e.add("box", true); a.Warned {
		t.Error("warned although a retry synced")
	}
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// T-MS-17: a file that is not a machines file stops the load, whatever it is.
func TestBadFilesRefused(t *testing.T) {
	e := newEnv(t)
	e.active("nas")
	good := readFile(t, e.path)
	for name, data := range map[string]string{
		"empty":         "",
		"cut off":       good[:len(good)/2],
		"trailing":      good + "{}",
		"other json":    `{"agents":{}}`,
		"no machines":   `{}`,
		"null":          `null`,
		"newer field":   strings.Replace(good, `"hostname"`, `"future": 1, "hostname"`, 1),
		"wrong id":      strings.Replace(good, `"id": "mch_`, `"id": "mch_0`, 1),
		"not an object": `[]`,
	} {
		os.WriteFile(e.path, []byte(data), 0600)
		if _, err := Open(Options{Path: e.path}); err == nil || !strings.Contains(err.Error(), e.path) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// T-MS-18, 19, 22: forms accepted and refused.
func TestForms(t *testing.T) {
	long := strings.Repeat("a", 64)
	for s, want := range map[string]bool{"nas": true, "n.a-s1": true, long[:63]: true, long: false, "": false, "../x": false, "NAS": false, "-a": false, "a/b": false, "a_b": false, "nas\n": false} {
		if ValidName(s) != want {
			t.Errorf("name %q: %v", s, !want)
		}
	}
	for s, want := range map[string]bool{"app": true, "a_b.c-d": true, long[:48]: true, long[:49]: false, "": false, "x/y": false, ".": false, "..": false, "App": false, "app\n": false} {
		if ValidSocket(s) != want {
			t.Errorf("socket %q: %v", s, !want)
		}
	}
	for s, want := range map[string]bool{"mch_0123456789ab": true, "mch_0123456789AB": false, "mch_0123": false, "0123456789ab": false} {
		if ValidID(s) != want {
			t.Errorf("id %q: %v", s, !want)
		}
	}
	if k := NewKey(); !ValidKey(k) || Fingerprint(crypto.HashToken(k)) == "" || ValidKeyHash("sha256:x") {
		t.Error("key forms")
	}
	e := newEnv(t)
	if e.get("x") != nil {
		t.Fatal()
	}
	for _, in := range []string{"k7qd-3m9x-p2jt-88va", "K7QD 3M9X P2JT 88VA", "K7QD3M9XP2JT88VA"} {
		if got, ok := NormalizeCode(in); !ok || got != "K7QD3M9XP2JT88VA" {
			t.Errorf("%q: %q %v", in, got, ok)
		}
	}
	if got, _ := NormalizeCode("OLI0-0000-0000-0000"); got != "0110000000000000" {
		t.Errorf("look-alikes: %q", got)
	}
	for _, in := range []string{"", "K7QD", "U7QD-3M9X-P2JT-88VA", "K7QD-3M9X-P2JT-88VAA"} {
		if _, ok := NormalizeCode(in); ok {
			t.Errorf("%q accepted", in)
		}
	}
	for _, in := range []string{addr, "::ffff:" + addr} {
		if got, err := NormalizeAddress(in); err != nil || got != addr {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	e.active("nas")
	_, _, err := e.s.SetAddresses("nas", []string{"nowhere"}, false)
	e.want(err, CodeInvalid)
	_, _, err = e.s.SetAddresses("nas", nil, false)
	e.want(err, CodeInvalid)
	if _, _, err = e.s.SetAddresses("nas", nil, true); err != nil || !e.get("nas").AddressAllowed("203.0.113.1") {
		t.Error("any did not turn the lock off")
	}
}

// T-MS-20: under load, only a key that was redeemed for a code still standing
// ever becomes active.
func TestConcurrentTransitions(t *testing.T) {
	e := newEnv(t)
	var mu sync.Mutex
	var seq []string
	e.seen = func(kind, _, hash string) {
		if kind != "lookup" {
			mu.Lock()
			seq = append(seq, kind+" "+hash)
			mu.Unlock()
		}
	}
	e.add("nas", false)
	codes := make(chan string, 1000)
	ens := make(chan Enrolled, 1000)
	var wg sync.WaitGroup
	for g := range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 5 {
				switch g % 5 {
				case 0:
					if a, err := e.s.Add("nas", true); err == nil {
						codes <- a.Code
					}
				case 1:
					select {
					case c := <-codes:
						if en, err := e.s.Enroll(c, crypto.HashToken(NewKey()), "nas", addr); err == nil {
							ens <- en
						}
					default:
					}
				case 2:
					select {
					case en := <-ens:
						_, _ = e.s.Confirm("nas", en.EnrolmentID, en.Fingerprint, false, "admin")
					default:
					}
				case 3:
					_, _ = e.s.Allow("nas", "app", "app", "serial")
					e.s.Authenticate("mch_000000000000", NewKey())
				case 4:
					if m := e.get("nas"); m != nil && g == 4 {
						_, _ = e.s.Remove("nas", m.ID)
						_, _ = e.s.Add("nas", false)
					}
				}
			}
		}()
	}
	wg.Wait()
	redeemed := ""
	for _, ev := range seq {
		kind, hash, _ := strings.Cut(ev, " ")
		switch kind {
		case "add", "remove":
			redeemed = ""
		case "enroll":
			redeemed = hash
		case "activate":
			if hash == "" || hash != redeemed {
				t.Fatalf("activated a key that was not the standing one: %v", seq)
			}
		}
	}
}
