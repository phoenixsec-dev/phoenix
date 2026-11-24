package grant

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
)

// createWithKey files a request from courier that brings key.
func (e *env) createWithKey(t *testing.T, key string, paths ...string) Request {
	t.Helper()
	in := bearerIn("courier", paths...)
	in.SealKey = key
	r, _, err := e.s.Create(in)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// grants.json cannot be saved after the key was staged: it was never usable,
// there is no grant, and the request can be answered again.
func TestKeyApproveSaveFailureGivesNothing(t *testing.T) {
	for _, step := range []string{"write", "fsync", "rename", "dirsync"} {
		for _, dropErr := range []error{nil, errors.New("disk full")} {
			e, acl := alwaysEnv(t)
			r := e.createWithKey(t, "key-1", "infra/a")
			acl.drop = dropErr
			acl.hook = func() {
				e.fs.failOnce(step)
				if acl.key != "" {
					t.Error("usable before the answer was saved")
				}
			}
			_, _, err := e.s.Approve(approveIn(r.ID))
			wantCode(t, err, CodeStoreWriteFailed)
			if acl.key != "" || len(e.s.ListGrants("", true)) != 0 {
				t.Fatalf("%s: key %q after a failed answer", step, acl.key)
			}
			acl.hook, acl.drop = nil, nil
			if _, err := e.s.Deny(DenyInput{RequestID: r.ID, Denier: "dashboard@x"}); err != nil {
				t.Fatal(err)
			}
			e.reopen()
			if acl.key != "" || len(acl.keys) != 0 {
				t.Fatalf("%s: a No left key %q, staged %v", step, acl.key, acl.keys)
			}
		}
	}
}

func TestKeyApproveRefusedSteps(t *testing.T) {
	e, acl := alwaysEnv(t)
	r := e.createWithKey(t, "key-1", "infra/a")
	nothing := func(want Code) {
		t.Helper()
		_, _, err := e.s.Approve(approveIn(r.ID))
		wantCode(t, err, want)
		if got, _ := e.s.GetRequest(r.ID); got.Status != StatusPending || acl.key != "" || len(e.s.ListGrants("", true)) != 0 {
			t.Fatalf("%s: request %s key %q", want, got.Status, acl.key)
		}
	}
	e.sink.setFail(func(ev Event) bool { return ev.Phase == PhaseAttempt })
	nothing(CodeAuditWriteFailed)
	e.sink.setFail(nil)
	acl.fail = errors.New("disk full")
	nothing(CodeACLWriteFailed)
	acl.fail = newErr(CodeSealKeyExists, "another")
	nothing(CodeSealKeyExists)
	acl.fail = nil
	acl.tok["courier"] = "fp-other"
	nothing(CodeCredentialChanged)
	// The token is replaced between the steps: the answer stands, the key goes.
	acl.tok["courier"] = "fp-courier"
	acl.hook = func() { acl.tok["courier"] = "fp-other" }
	if _, _, err := e.s.Approve(approveIn(r.ID)); err != nil || acl.key != "" || len(acl.keys) != 0 {
		t.Fatalf("%v key %q staged %v", err, acl.key, acl.keys)
	}
	// A store that cannot register keys says so instead of granting without.
	e.always = nil
	e.reopen()
	in := bearerIn("harbor", "infra/b")
	in.SealKey = "key-2"
	k, _, err := e.s.Create(in)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = e.s.Approve(approveIn(k.ID))
	wantCode(t, err, CodeInvalidRequest)
}

// Another key while one is waiting: refused every time, noted once, also when
// the note cannot be saved. Another token's request is not affected.
func TestOtherKeyNotedOnce(t *testing.T) {
	e, _ := alwaysEnv(t)
	r := e.createWithKey(t, "key-1", "infra/a")
	other := bearerIn("courier", "infra/a")
	other.SealKey, other.SourceIP = "key-2", "10.0.0.66"
	e.fs.fail("write")
	_, _, err := e.s.Create(other)
	wantCode(t, err, CodeSealKeyConflict)
	if !strings.Contains(err.Error(), "may not see") {
		t.Fatalf("claims it was shown: %v", err)
	}
	e.fs.fail("")
	// Not retried by the caller: a yes is refused at once, and Tick saves it.
	_, _, err = e.s.Approve(approveIn(r.ID))
	wantCode(t, err, CodeSealKeyNotShown)
	e.s.Tick()
	for i := range 3 {
		_, _, err := e.s.Create(other)
		wantCode(t, err, CodeSealKeyConflict)
		other.SourceIP = "10.0.0.67"
		if got, _ := e.s.GetRequest(r.ID); got.OtherKeyIP != "10.0.0.66" || got.OtherKeyAt.IsZero() || got.SealKey != "key-1" {
			t.Fatalf("try %d: %+v", i, got)
		}
	}
	if n := e.sink.count(EventOtherKeyRefused); n != 1 {
		t.Fatalf("audited %d times", n)
	}
	e.reopen()
	if got, _ := e.s.GetRequest(r.ID); got.OtherKeyIP != "10.0.0.66" || got.SealKey != "key-1" {
		t.Fatalf("after a restart: %+v", got)
	}
	harbor := bearerIn("harbor", "infra/a")
	harbor.SealKey = "key-3"
	if _, _, err := e.s.Create(harbor); err != nil {
		t.Fatal(err)
	}
	// No key at all is the same request, as before.
	if same, created, err := e.s.Create(bearerIn("courier", "infra/a")); err != nil || created || same.ID != r.ID {
		t.Fatalf("%+v %v %v", same, created, err)
	}
	// A new token may bring its own.
	fresh := other
	fresh.CredentialFP = "fp-courier-2"
	if _, _, err := e.s.Create(fresh); err != nil {
		t.Fatal(err)
	}
}

// A yes given before another key was refused does not count: the human has not
// seen that. With every kind of answer.
func TestYesMustHaveSeenTheOtherKey(t *testing.T) {
	e, acl := alwaysEnv(t)
	r := e.createWithKey(t, "key-1", "infra/a")
	other := bearerIn("courier", "infra/a")
	other.SealKey = "key-2"
	_, _, err := e.s.Create(other)
	wantCode(t, err, CodeSealKeyConflict)
	_, _, err = e.s.Approve(approveIn(r.ID))
	wantCode(t, err, CodeSealKeyNotShown)
	_, err = e.s.ApproveAlways(alwaysIn(r.ID))
	wantCode(t, err, CodeSealKeyNotShown)
	in := alwaysIn(r.ID)
	in.OtherKeySeen = true
	if _, err := e.s.ApproveAlways(in); err != nil || acl.key != "key-1" {
		t.Fatalf("%v key %q", err, acl.key)
	}
}

// Two requests bring a key and one was answered: the one still waiting shows a
// different key that is offered, also when the key is refused before Create or
// is the one an admin registered.
func TestOtherKeyAfterOneWasAnswered(t *testing.T) {
	e, _ := alwaysEnv(t)
	a := e.createWithKey(t, "key-1", "infra/a")
	b := e.createWithKey(t, "key-1", "infra/b")
	e.approve(a.ID)
	other := bearerIn("courier", "infra/b")
	other.SealKey = "key-2"
	e.s.NoteOtherKey(other)
	if got, _ := e.s.GetRequest(b.ID); got.OtherKeyAt.IsZero() {
		t.Fatal("not noted")
	}
	c := e.createWithKey(t, "key-1", "infra/c")
	other = bearerIn("courier", "infra/c")
	other.SealKey, other.KeyRegistered = "key-admin", true
	_, _, err := e.s.Create(other)
	wantCode(t, err, CodeSealKeyConflict)
	if got, _ := e.s.GetRequest(c.ID); got.OtherKeyAt.IsZero() {
		t.Fatal("an admin's key on the same request was not noted")
	}
	other.Paths = []string{"infra/d"} // something else: not held up by it
	before := e.sink.count(EventOtherKeyRefused)
	got, created, err := e.s.Create(other)
	if err != nil || !created || got.SealKey != "" {
		t.Fatalf("%+v %v", got, err)
	}
	if e.sink.count(EventOtherKeyRefused) != before {
		t.Fatal("an accepted request was recorded as refused")
	}
	// A request that sent its registered key, or none, shows a wrong one too.
	for _, offered := range []string{"key-admin", ""} {
		e, _ := alwaysEnv(t)
		in := bearerIn("courier", "infra/a")
		in.SealKey, in.KeyRegistered = offered, offered != ""
		r, _, err := e.s.Create(in)
		if err != nil {
			t.Fatal(err)
		}
		wrong := bearerIn("courier", "infra/a")
		wrong.SealKey, wrong.KeyRefused = "key-2", true
		e.s.NoteOtherKey(wrong)
		if got, _ := e.s.GetRequest(r.ID); got.OtherKeyAt.IsZero() {
			t.Errorf("offered %q: not noted", offered)
		}
		_, _, err = e.s.Approve(approveIn(r.ID))
		wantCode(t, err, CodeSealKeyNotShown)
	}
}

// Replacing a keyless request adds none, so it works when the store is full.
func TestKeyReplacesAtTheLimit(t *testing.T) {
	e, _ := alwaysEnv(t)
	old := e.create("courier", "infra/a")
	for i := range MaxPendingTotal - 1 {
		e.create(fmt.Sprintf("agent-%d", i), "infra/a")
	}
	if r := e.createWithKey(t, "key-1", "infra/a"); r.ID == old.ID {
		t.Fatal("not replaced")
	}
	_, _, err := e.s.Create(bearerIn("one-more", "infra/a"))
	wantCode(t, err, CodeTooManyPending)
}

// A note whose attempt line could not be written waits until it can be.
func TestOtherKeyNoteKeepsTheAuditOrder(t *testing.T) {
	e, _ := alwaysEnv(t)
	r := e.createWithKey(t, "key-1", "infra/a")
	other := bearerIn("courier", "infra/a")
	other.SealKey = "key-2"
	e.sink.setFail(func(ev Event) bool { return ev.Phase == PhaseAttempt })
	_, _, err := e.s.Create(other)
	wantCode(t, err, CodeSealKeyConflict)
	e.s.Tick()
	if e.sink.count(EventOtherKeyRefused) != 0 {
		t.Fatal("recorded without its attempt line")
	}
	_, _, err = e.s.Approve(approveIn(r.ID))
	wantCode(t, err, CodeSealKeyNotShown)
	e.sink.setFail(nil)
	e.s.Tick()
	if got, _ := e.s.GetRequest(r.ID); got.OtherKeyAt.IsZero() || e.sink.count(EventOtherKeyRefused) != 1 || e.sink.count(opOtherKey+".attempt") != 1 {
		t.Fatalf("after the audit log is back: %+v", got.OtherKeyAt)
	}
}

// A key on an identical request that brought none (an older server dropped it,
// or sealing was turned on since) makes a new request in its place.
func TestKeyReplacesAKeylessRequest(t *testing.T) {
	e, _ := alwaysEnv(t)
	old := e.create("courier", "infra/a")
	r := e.createWithKey(t, "key-1", "infra/a")
	if r.ID == old.ID || r.SealKey != "key-1" {
		t.Fatalf("%+v", r)
	}
	if got, _ := e.s.GetRequest(old.ID); got.Status != StatusExpired || got.Note == "" {
		t.Fatalf("old request: %+v", got)
	}
	_, _, err := e.s.Approve(approveIn(old.ID))
	wantCode(t, err, CodeNotPending)
	e.reopen()
	if n := len(e.s.ListRequests("courier", StatusPending)); n != 1 {
		t.Fatalf("%d pending", n)
	}
}

// A record that names the key it brings but not the key it sent is compared by
// the one it brings.
func TestOtherKeyOnARecordWithoutOfferedKey(t *testing.T) {
	for _, path := range []string{"infra/a", "infra/b"} {
		e, _ := alwaysEnv(t)
		r := e.createWithKey(t, "key-1", "infra/a")
		raw, err := os.ReadFile(e.path)
		if err != nil {
			t.Fatal(err)
		}
		raw = regexp.MustCompile(`\s*"offered_key": "key-1",?`).ReplaceAll(raw, nil)
		raw = regexp.MustCompile(`,(\s*})`).ReplaceAll(raw, []byte("$1"))
		if err := os.WriteFile(e.path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		e.reopen()
		if got, _ := e.s.GetRequest(r.ID); got.OfferedKey != "" || got.SealKey != "key-1" {
			t.Fatal("the record is not as it should be")
		}
		other := bearerIn("courier", path)
		other.SealKey = "key-2"
		e.s.NoteOtherKey(other)
		if got, _ := e.s.GetRequest(r.ID); got.OtherKeyAt.IsZero() {
			t.Errorf("%s: not noted", path)
		}
		_, _, err = e.s.Create(other)
		wantCode(t, err, CodeSealKeyConflict)
	}
}
