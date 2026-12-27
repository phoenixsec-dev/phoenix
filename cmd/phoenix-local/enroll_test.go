//go:build linux

package main

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"math/big"

	"github.com/phoenixsec/phoenix/internal/crypto"
	"github.com/phoenixsec/phoenix/internal/machine"
)

// newOtherCA is a certificate that signed nothing here.
func newOtherCA(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

const (
	codeA = "K7QD-3M9X-P2JT-88VA"
	codeB = "0000-3M9X-P2JT-88VA"
	enrID = "e7c190ab"
)

// enrolRig is an enroller with a fake server that takes any code.
type enrolRig struct {
	*rig
	f      *fakeServer
	e      *enroller
	mu     sync.Mutex // held by the fake server's handlers
	out    *safeBuffer
	now    time.Time
	events []string // file changes and questions, in order
	hashes []string // key hashes redeemed
	status string   // the config answer: "active", "awaiting_confirm", or "" for unknown
	drop   bool     // redeem, but lose the answer
	refuse string   // refuse the code with this
}

func newEnrolRig(t *testing.T) *enrolRig {
	x := &enrolRig{rig: newRig(t), f: newFake(t), out: &safeBuffer{}, now: time.Now(), status: "active"}
	x.f.data = func(w http.ResponseWriter, r *http.Request) {
		x.mu.Lock()
		defer x.mu.Unlock()
		x.events = append(x.events, "post")
		var b struct {
			Code    string
			KeyHash string `json:"key_hash"`
		}
		json.NewDecoder(r.Body).Decode(&b)
		switch {
		case r.Header.Get("Authorization") != "":
			t.Error("enrolment carried a credential")
		case x.refuse != "":
			w.WriteHeader(403)
			fmt.Fprintf(w, `{"code":%q,"detail":"no"}`, x.refuse)
			return
		}
		x.hashes = append(x.hashes, b.KeyHash)
		if x.drop {
			c, _, _ := w.(http.Hijacker).Hijack()
			c.Close()
			return
		}
		fmt.Fprintf(w, `{"id":%q,"name":"nas","enrolment_id":%q,"status":"awaiting_confirm"}`, testID, enrID)
	}
	x.f.config = func(w http.ResponseWriter, r *http.Request) {
		x.mu.Lock()
		defer x.mu.Unlock()
		x.events = append(x.events, "ask")
		if x.status == "" {
			gate(401, "MACHINE_UNKNOWN", "")(w, r)
			return
		}
		fmt.Fprintf(w, `{"status":%q,"name":"nas","sockets":[]}`, x.status)
	}
	fl := osFiles
	fl.staged.Write = func(f *os.File, data []byte) error {
		step := "write key"
		if strings.Contains(string(data), testID) {
			step = "write ids"
		}
		x.add(step)
		_, err := f.Write(data)
		return err
	}
	fl.staged.SyncFile = func(f *os.File) error { x.add("fsync"); return f.Sync() }
	fl.staged.Rename = func(a, b string) error { x.add("place"); return os.Rename(a, b) }
	fl.staged.SyncDir = func(string) error { x.add("dirsync"); return nil }
	fl.rename = func(a, b string) error { x.add("rename"); return os.Rename(a, b) }
	fl.syncDir = func(d string) error { x.add("sync"); return nil }
	x.e = &enroller{paths: x.p, files: fl, out: x, now: func() time.Time { return x.now }, poll: time.Millisecond, patient: 5 * time.Second,
		reload: func() error { x.add("reload"); return nil }}
	return x
}

// Write is the enroller's screen.
func (x *enrolRig) Write(p []byte) (int, error) {
	if strings.Contains(string(p), "Confirmation string") {
		x.add("show")
	}
	if strings.Contains(string(p), "Enrolled and confirmed") {
		x.add("success")
	}
	return x.out.Write(p)
}

// add records one step.
func (x *enrolRig) add(step string) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.events = append(x.events, step)
}

// settled waits for the server's handlers, so the test may look at and change
// what they use.
func (x *enrolRig) settled() {
	x.mu.Lock()
	defer x.mu.Unlock()
}

func (x *enrolRig) enrol(code string) error { return x.enrolWith(x.f.caPEM(), code) }

func (x *enrolRig) enrolWith(ca, code string) error {
	x.settled()
	defer x.settled()
	return x.e.enroll(context.Background(), x.f.ts.URL, ca, code)
}

func (x *enrolRig) finish() error {
	x.settled()
	defer x.settled()
	return x.e.finish(context.Background())
}

func (x *enrolRig) staged() *machineFile {
	m, err := readMachineFile(x.p.staged())
	if err != nil {
		return nil
	}
	return m
}

func (x *enrolRig) bytes(path string) string { b, _ := os.ReadFile(path); return string(b) }

// T-K-23c: every step is on disk before anything relies on it.
func TestEnrolOrder(t *testing.T) {
	x := newEnrolRig(t)
	if err := x.enrol(codeA); err != nil {
		t.Fatal(err)
	}
	if want := []string{"write key", "fsync", "place", "dirsync", "post", "write ids", "fsync", "place", "dirsync", "show", "ask", "rename", "sync", "success", "reload", "ask"}; !slices.Equal(x.events, want) {
		t.Errorf("%v\nwant %v", x.events, want)
	}
	m, err := readMachineFile(x.p.machine)
	if err != nil {
		t.Fatal(err)
	}
	if m.Server != x.f.ts.URL || m.MachineID != testID || crypto.HashToken(m.Key) != x.hashes[0] || x.staged() != nil || mode(t, x.p.machine) != 0640 {
		t.Error("machine.json is not the enrolment")
	}
	str := machine.ConfirmationString(enrID, machine.Fingerprint(x.hashes[0]))
	if !strings.Contains(x.out.String(), "phoenix machine confirm nas "+str) {
		t.Error("the confirmation string was not shown")
	}
	if strings.Contains(x.out.String(), m.Key) || strings.Contains(x.bytes(x.p.machine), strings.ReplaceAll(codeA, "-", "")) {
		t.Error("the key or the code is where it must not be")
	}

	// A failed folder sync after the switch: said, reloaded, and an error.
	x = newEnrolRig(t)
	x.e.files.syncDir = func(string) error { return syscall.EIO }
	if err := x.enrol(codeA); err == nil || !slices.Contains(x.events, "reload") || slices.Contains(x.events, "success") ||
		!strings.Contains(x.out.String(), "the disk reported a sync error; if this machine loses power now, run 'phoenix-local enroll --finish'") {
		t.Errorf("%v, %v", err, x.events)
	}
	// A staged file that cannot be saved: nothing is redeemed.
	x = newEnrolRig(t)
	x.e.files.staged.Write = func(*os.File, []byte) error { return syscall.ENOSPC }
	if err := x.enrol(codeA); err == nil || len(x.hashes) != 0 {
		t.Errorf("%v, %d redeemed", err, len(x.hashes))
	}
	x = newEnrolRig(t)
	x.e.files.staged.SyncDir = func(string) error { return syscall.EIO }
	if err := x.enrol(codeA); err == nil || len(x.hashes) != 0 {
		t.Errorf("not synced: %v, %d redeemed", err, len(x.hashes))
	}
	// The ids cannot be saved: the string is not shown.
	x = newEnrolRig(t)
	write, n := x.e.files.staged.Write, 0
	x.e.files.staged.Write = func(f *os.File, d []byte) error {
		if n++; n == 2 {
			return syscall.ENOSPC
		}
		return write(f, d)
	}
	if err := x.enrol(codeA); err == nil || slices.Contains(x.events, "show") {
		t.Errorf("%v, %v", err, x.events)
	}
}

// T-K-23, A-EN-9, A-CR-6: which key is sent when, and what the staged file holds.
func TestWhichKeyIsSent(t *testing.T) {
	x := newEnrolRig(t)
	x.drop = true
	again := func(code string) string {
		t.Helper()
		if err := x.enrol(code); err == nil {
			t.Fatal("no error for a lost answer")
		}
		return x.hashes[len(x.hashes)-1]
	}
	first := again(codeA)
	m := x.staged()
	if m.CodeHash != crypto.HashToken("K7QD3M9XP2JT88VA") || mode(t, x.p.staged()) != 0640 || strings.Contains(x.bytes(x.p.staged()), "K7QD3M9X") {
		t.Error("the staged file")
	}
	if again("k7qd 3m9x p2jt 88va") != first {
		t.Error("the same code sent another key")
	}
	if again(codeB) == first {
		t.Error("another code sent the same key")
	}
	second := again(codeA)
	if second == first {
		t.Error("a code after another one got the older key")
	}
	ca := x.f.caPEM() + newOtherCA(t)
	if err := x.enrolWith(ca, codeA); err == nil || x.hashes[len(x.hashes)-1] == second {
		t.Error("another CA sent the same key")
	}
	other := newFake(t)
	sent := ""
	other.data = func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			KeyHash string `json:"key_hash"`
		}
		json.NewDecoder(r.Body).Decode(&b)
		x.mu.Lock()
		sent = b.KeyHash
		x.mu.Unlock()
		w.WriteHeader(500)
	}
	again(codeA)
	before := x.hashes[len(x.hashes)-1]
	if err := x.e.enroll(context.Background(), other.ts.URL, x.f.caPEM(), codeA); err == nil {
		t.Error("no error")
	}
	if x.settled(); sent == "" || sent == before {
		t.Error("another server was sent the same key, or nothing")
	}
	third := again(codeA)
	x.now = x.now.Add(stagedLife)
	if again(codeA) == third {
		t.Error("a staged file that is too old was reused")
	}
	for i, bad := range []string{"", "nope", codeA + "A"} {
		n := len(x.hashes)
		if err := x.enrol(bad); err == nil || len(x.hashes) != n || strings.Contains(err.Error(), codeA) {
			t.Errorf("bad code %d was sent or shown", i)
		}
	}
}

// T-K-23b: picking an enrolment up again.
func TestResume(t *testing.T) {
	// The answer was lost, and the code's own deadline has passed since.
	x := newEnrolRig(t)
	x.drop = true
	if x.enrol(codeA) == nil {
		t.Fatal("no error")
	}
	x.drop, x.now = false, x.now.Add(11*time.Minute)
	if err := x.enrol(codeA); err != nil || x.hashes[0] != x.hashes[1] || !strings.Contains(x.out.String(), "Confirmation string") {
		t.Errorf("after a lost answer: %v", err)
	}
	// With ids, confirmed meanwhile: straight to the switch, nothing redeemed.
	x = newEnrolRig(t)
	m := x.f.enrolment(testID)
	m.EnrolmentID, m.CodeHash, m.StagedAt = enrID, crypto.HashToken("K7QD3M9XP2JT88VA"), x.now
	x.write(x.p.staged(), m)
	if err := x.enrol(codeA); err != nil || len(x.hashes) != 0 || x.staged() != nil || slices.Contains(x.events, "show") {
		t.Errorf("confirmed meanwhile: %v, %v", err, x.events)
	}
	// Still waiting: the string is shown again, with the same key.
	x = newEnrolRig(t)
	m = x.f.enrolment(testID)
	m.EnrolmentID, m.CodeHash, m.StagedAt = enrID, crypto.HashToken("K7QD3M9XP2JT88VA"), x.now
	x.write(x.p.staged(), m)
	x.status, x.e.patient = "awaiting_confirm", 50*time.Millisecond
	str := machine.ConfirmationString(enrID, machine.Fingerprint(crypto.HashToken(m.Key)))
	err := x.enrol(codeA)
	// A timed-out poll can still reach the handler after enrol returns.
	x.mu.Lock()
	if err == nil || len(x.hashes) != 0 || !strings.Contains(x.out.String(), str) || x.staged() == nil {
		t.Errorf("still waiting: %v, %v", err, x.events)
	}
	// The server does not know it: the redemption may never have arrived.
	x.status = ""
	x.mu.Unlock()
	x.e.patient = 5 * time.Second
	err = x.enrol(codeA)
	if err == nil || len(x.hashes) != 1 || x.hashes[0] != crypto.HashToken(m.Key) {
		t.Errorf("unknown: %v, %d redeemed", err, len(x.hashes))
	}
	// No answer: the staged file is left exactly as it is.
	before := x.bytes(x.p.staged())
	x.f.ts.Close()
	if err := x.enrol(codeA); err == nil || x.bytes(x.p.staged()) != before {
		t.Errorf("unreachable: %v", err)
	}
}

// T-K-23d: a staged key that may be this machine's only working one is never
// thrown away unasked.
func TestStagedKeyIsNotLost(t *testing.T) {
	for name, c := range map[string]struct {
		status, code string
		old          bool // staged more than 20 minutes ago
		keep         bool // the staged file must be byte-identical after
		moved        bool // its key must be in machine.json after
		posts        int  // codes redeemed
		answer       http.HandlerFunc
		noID         bool
		says         string // in the error
	}{
		"active, another code":         {status: "active", code: codeB, moved: true, posts: 1},
		"active, same code, old":       {status: "active", code: codeA, old: true, moved: true},
		"unknown, another code":        {status: "", code: codeB, posts: 1},
		"unknown, same code, old":      {status: "", code: codeA, old: true, posts: 1},
		"never redeemed, another code": {code: codeB, noID: true, posts: 1},
		"waiting, another code":        {status: "awaiting_confirm", code: codeB, keep: true, says: "still waiting to be confirmed"},
		"waiting, same code, old":      {status: "awaiting_confirm", code: codeA, old: true, keep: true, says: "not confirmed yet"},
		"not confirmed":                {answer: gate(403, "MACHINE_NOT_CONFIRMED", ""), code: codeB, keep: true, says: "enroll --finish"},
		"500":                          {answer: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) }, code: codeB, keep: true, says: "enroll --finish"},
		"429, same code, old":          {answer: gate(429, "MACHINE_RATE_LIMITED", ""), code: codeA, old: true, keep: true, says: "enroll --finish"},
		"not confirmed, same code":     {answer: gate(403, "MACHINE_NOT_CONFIRMED", ""), code: codeA, keep: true, says: "by hand"},
		"marked 500 unknown":           {answer: gate(500, "MACHINE_UNKNOWN", ""), code: codeB, keep: true, says: "enroll --finish"},
		"unknown with a 403":           {answer: gate(403, "MACHINE_UNKNOWN", ""), code: codeB, keep: true, says: "enroll --finish"},
		"429, another code":            {answer: gate(429, "MACHINE_RATE_LIMITED", ""), code: codeB, keep: true, says: "by hand"},
	} {
		t.Run(name, func(t *testing.T) {
			x := newEnrolRig(t)
			m := x.f.enrolment(testID)
			m.EnrolmentID, m.CodeHash, m.StagedAt = enrID, crypto.HashToken("K7QD3M9XP2JT88VA"), x.now
			if c.old {
				m.StagedAt = x.now.Add(-time.Hour)
			}
			if c.noID {
				m.MachineID = ""
			}
			x.write(x.p.staged(), m)
			before := x.bytes(x.p.staged())
			x.e.patient = 50 * time.Millisecond
			moved := false
			rename := x.e.files.rename
			x.e.files.rename = func(a, b string) error {
				moved = moved || strings.Contains(x.bytes(a), m.Key)
				return rename(a, b)
			}
			set := func(status string) { x.mu.Lock(); x.status = status; x.mu.Unlock() }
			asked := x.f.config
			x.f.config = func(w http.ResponseWriter, r *http.Request) {
				if !strings.HasSuffix(r.Header.Get("Authorization"), m.Key) {
					set("awaiting_confirm")
					asked(w, r)
					return
				}
				if c.answer != nil {
					c.answer(w, r)
					return
				}
				set(c.status)
				asked(w, r)
			}
			err := x.enrol(c.code)
			if (x.bytes(x.p.staged()) == before) != c.keep || moved != c.moved || len(x.hashes) != c.posts {
				t.Errorf("kept %v, moved %v, %d redeemed: %v", x.bytes(x.p.staged()) == before, moved, len(x.hashes), err)
			}
			if c.says != "" && (err == nil || !strings.Contains(err.Error(), c.says)) {
				t.Errorf("says %v", err)
			}
		})
	}
	// No answer at all.
	x := newEnrolRig(t)
	m := x.f.enrolment(testID)
	m.CodeHash, m.StagedAt = "sha256:x", x.now
	x.write(x.p.staged(), m)
	before := x.bytes(x.p.staged())
	x.f.ts.Close()
	if err := x.enrol(codeA); err == nil || x.bytes(x.p.staged()) != before || !strings.Contains(err.Error(), x.p.staged()) {
		t.Errorf("unreachable: %v", err)
	}
}

// A refusal is shown and ends the run; an enrolment that expired while waiting
// does too.
func TestEnrolRefused(t *testing.T) {
	x := newEnrolRig(t)
	x.refuse = "ENROL_CODE_USED"
	if err := x.enrol(codeA); err == nil || !strings.Contains(err.Error(), "ENROL_CODE_USED") {
		t.Error(err)
	}
	x = newEnrolRig(t)
	x.status = ""
	if err := x.enrol(codeA); err == nil || !strings.Contains(err.Error(), "expired or was replaced") {
		t.Error(err)
	}
}

// Moving to another machine record warns about folders that stay.
func TestOtherRecordWarns(t *testing.T) {
	for _, same := range []bool{true, false} {
		x := newEnrolRig(t)
		old := x.f.enrolment("mch_ffffffffffff")
		if same {
			old.MachineID = testID
		}
		x.write(x.p.machine, old)
		os.MkdirAll(x.p.leaf("a"), 0755)
		if err := x.enrol(codeA); err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(x.out.String(), "belongs to a different Phoenix machine record"); got == same {
			t.Errorf("same record %v: warned %v", same, got)
		}
	}
}

// T-K-24: two enrolments never interleave.
func TestEnrolLock(t *testing.T) {
	x := newEnrolRig(t)
	unlock, err := lockSettings(x.p)
	if err != nil {
		t.Fatal(err)
	}
	var out, errOut strings.Builder
	flags := []string{"--machine-file", x.p.machine, "--state-dir", x.p.state, "--strict-paths=false", "--no-reload"}
	ca := filepath.Join(x.p.settings(), "ca.crt")
	os.WriteFile(ca, []byte(x.f.caPEM()), 0644)
	enrolArgs := append([]string{"enroll", "--server", x.f.ts.URL, "--ca", ca, "--code-stdin"}, flags...)
	for _, args := range [][]string{enrolArgs, append([]string{"enroll", "--finish"}, flags...)} {
		errOut.Reset()
		if code := command(args, strings.NewReader(codeA), &out, &errOut); code != exitFailed || !strings.Contains(errOut.String(), "another enrolment is running") {
			t.Errorf("%v: %d", args[:2], code)
		}
	}
	if x.staged() != nil || len(x.hashes) != 0 {
		t.Error("something was done")
	}
	unlock()
	// The whole command, as the scenario runs it.
	if code := command(enrolArgs, strings.NewReader(codeA+"\n"), &out, &errOut); code != 0 {
		t.Errorf("enrol: %d", code)
	}
	out.Reset()
	if code := command(append([]string{"status"}, flags[:len(flags)-1]...), nil, &out, &errOut); code != 0 || !strings.Contains(out.String(), "confirmed: yes, as nas") ||
		strings.Contains(out.String(), "phxm_") {
		t.Errorf("status: %d", code)
	}
}

// T-K-25: finishing a confirmed enrolment is one rename.
func TestFinish(t *testing.T) {
	x := newEnrolRig(t)
	if err := x.finish(); err == nil || !strings.Contains(err.Error(), "no staged enrolment") {
		t.Error(err)
	}
	old, staged := x.f.enrolment(testID), x.f.enrolment(testID)
	x.write(x.p.machine, old)
	x.write(x.p.staged(), staged)
	before := x.bytes(x.p.machine)
	for _, status := range []string{"awaiting_confirm", ""} {
		x.status = status
		if err := x.finish(); err == nil || x.bytes(x.p.machine) != before || x.staged() == nil {
			t.Errorf("%q: %v", status, err)
		}
	}
	x.status = "active"
	rename := x.e.files.rename
	x.e.files.rename = func(string, string) error { return syscall.EIO }
	if err := x.finish(); err == nil || x.bytes(x.p.machine) != before || x.staged() == nil {
		t.Errorf("rename fails: %v", err)
	}
	x.e.files.rename = rename
	if err := x.finish(); err != nil {
		t.Fatal(err)
	}
	if m, err := readMachineFile(x.p.machine); err != nil || !m.sameEnrolment(staged) || x.staged() != nil {
		t.Errorf("not the staged one: %v", err)
	}
}

// A-CR-6 and the rest of the command line.
func TestCommandLine(t *testing.T) {
	for i, args := range [][]string{
		{}, {"nope"}, {"enroll"}, {"enroll", "--code", codeA}, {"enroll", "--server", "https://x", "--ca", "system", "--code", codeA},
		{"enroll", "--finish", "--server", "https://x"}, {"run", "extra"}, {"status", "--code-stdin"},
	} {
		var out, errOut strings.Builder
		if code := command(args, strings.NewReader(""), &out, &errOut); code != exitUsage {
			t.Errorf("case %d: %d", i, code)
		}
		if strings.Contains(errOut.String(), codeA) {
			t.Error("the code is shown")
		}
	}
	for in, want := range map[string]string{
		"https://phoenix.example": "https://phoenix.example", "https://phoenix.example:9443/": "https://phoenix.example:9443",
		"http://phoenix.example": "", "https://": "", "https://a/b": "", "https://u:p@a": "", "https://a?x": "", "https://a?": "", "https://a#x": "", "a": "",
	} {
		if got, err := checkServerURL(in); got != want || (err == nil) != (want != "") {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	if os.Geteuid() != 0 {
		var out, errOut strings.Builder
		for _, args := range [][]string{{"status"}, {"doctor"}, {"enroll", "--finish"}} {
			if code := command(args, nil, &out, &errOut); code != exitFailed || !strings.Contains(errOut.String(), "run this as root") {
				t.Errorf("%v as an ordinary user: %d", args, code)
			}
		}
	}
	if h := hostname(); !machine.ValidHostname(h) {
		t.Errorf("hostname %q", h)
	}
}

// A server certificate that is not the CA's stops the enrolment before the code
// is sent.
func TestEnrolChecksCertificate(t *testing.T) {
	x := newEnrolRig(t)
	if err := x.enrolWith(newOtherCA(t), codeA); !errors.Is(err, errUnreachable) || len(x.hashes) != 0 {
		t.Errorf("%v, %d redeemed", err, len(x.hashes))
	}
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "{}") }))
	defer plain.Close()
	if err := x.e.enroll(t.Context(), strings.Replace(plain.URL, "http:", "https:", 1), "system", codeB); !errors.Is(err, errUnreachable) {
		t.Errorf("plain HTTP: %v", err)
	}
}

// A reload that fails, or a server that then does not take the machine, is a
// failure, for enroll and for --finish.
func TestReloadIsChecked(t *testing.T) {
	for _, finish := range []bool{false, true} {
		run := func(x *enrolRig) error {
			if !finish {
				return x.enrol(codeA)
			}
			x.write(x.p.staged(), x.f.enrolment(testID))
			return x.finish()
		}
		x := newEnrolRig(t)
		x.e.reload = func() error { return errors.New("exit status 1") }
		if err := run(x); err == nil || !strings.Contains(err.Error(), "systemctl reload") || x.staged() != nil {
			t.Errorf("finish %v, reload fails: %v", finish, err)
		}
		x = newEnrolRig(t)
		x.e.reload = func() error { x.mu.Lock(); x.status = ""; x.mu.Unlock(); return nil }
		if err := run(x); err == nil || !strings.Contains(err.Error(), "asking the server again failed") {
			t.Errorf("finish %v, then refused: %v", finish, err)
		}
	}
}

// Only certificates of a CA file are kept, and it has to fit.
func TestReadCA(t *testing.T) {
	x := newEnrolRig(t)
	cert := x.f.caPEM()
	path := filepath.Join(x.p.settings(), "ca.crt")
	key := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("sentinel")}))
	for name, c := range map[string]struct {
		data string
		want string // "" = refused
	}{
		"one":         {cert, cert},
		"with text":   {"a comment\n" + cert + "more\n", cert},
		"two":         {cert + cert, cert + cert},
		"with a key":  {cert + key, ""},
		"mislabelled": {cert + strings.ReplaceAll(cert, "CERTIFICATE", "PRIVATE KEY"), ""},
		"key first":   {key + cert, ""},
		"system":      {"system", ""},
		"empty":       {"", ""},
		"no PEM":      {"hello", ""},
		"bad":         {string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("x")})), ""},
		"too big":     {strings.Repeat(cert, maxCA/len(cert)+1), ""},
		"just fits":   {strings.Repeat(cert, maxCA/len(cert)), strings.Repeat(cert, maxCA/len(cert))},
	} {
		os.WriteFile(path, []byte(c.data), 0600)
		got, err := readCA(path)
		if got != c.want || (err == nil) != (c.want != "") || (err != nil && strings.Contains(err.Error(), "sentinel")) {
			t.Errorf("%s: %d bytes, %v", name, len(got), err)
		}
		if c.want == "" {
			continue
		}
		// What is written with it is read back.
		m := x.f.enrolment(testID)
		m.CAPEM, m.CodeHash, m.EnrolmentID, m.StagedAt = got, "sha256:x", enrID, x.now
		if err := (&enroller{paths: x.p, files: osFiles}).writeStaged(m); err != nil {
			t.Fatal(err)
		}
		if back, err := readMachineFile(x.p.staged()); err != nil || !back.sameEnrolment(m) {
			t.Errorf("%s: not read back: %v", name, err)
		}
	}
	if got, err := readCA("system"); got != "system" || err != nil {
		t.Error("--ca system")
	}
}

// What the server says never reaches the screen, whatever it looks like.
func TestServerTextStaysOut(t *testing.T) {
	const s1, s2 = "sentinel text", "SENTINELCODE"
	for name, h := range map[string]http.HandlerFunc{
		"refusal": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(403)
			fmt.Fprintf(w, `{"code":%q,"detail":%q}`, s2, s1)
		},
		"warning": func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprintf(w, `{"id":%q,"name":"nas","enrolment_id":%q,"warning":%q}`, testID, enrID, s1)
		},
		"bad status line": func(w http.ResponseWriter, _ *http.Request) {
			c, _, _ := w.(http.Hijacker).Hijack()
			io.WriteString(c, s1+" "+s2+"\r\n\r\n")
			c.Close()
		},
		"bad header": func(w http.ResponseWriter, _ *http.Request) {
			c, _, _ := w.(http.Hijacker).Hijack()
			io.WriteString(c, "HTTP/1.1 200 OK\r\n"+s1+"\r\n\r\n")
			c.Close()
		},
		"odd ids": func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprintf(w, `{"id":%q,"name":%q,"enrolment_id":"E7C1-90AB"}`, testID, "nas")
		},
	} {
		x := newEnrolRig(t)
		x.f.data, x.status, x.e.patient = h, "awaiting_confirm", 20*time.Millisecond
		err := x.enrol(codeA)
		if all := fmt.Sprint(err) + x.out.String(); strings.Contains(all, s1) || strings.Contains(all, s2) {
			t.Errorf("%s: shown", name)
		}
		if err == nil || (name == "odd ids" && x.staged().MachineID != "") {
			t.Errorf("%s: accepted", name)
		}
	}
	if m := newEnrolRig(t); m != nil { // a trailing slash is not stored
		f := m.f.enrolment(testID)
		f.Server += "/"
		m.write(m.p.machine, f)
		if got, err := readMachineFile(m.p.machine); err != nil || got.Server != m.f.ts.URL {
			t.Error("the address was not brought to its one form")
		}
	}
}
