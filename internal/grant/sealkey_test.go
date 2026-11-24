package grant

import (
	"errors"
	"testing"
)

// createWithKey files a request from vector that brings key.
func (e *env) createWithKey(t *testing.T, key string, paths ...string) Request {
	t.Helper()
	in := bearerIn("vector", paths...)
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
	acl.tok["vector"] = "fp-other"
	nothing(CodeCredentialChanged)
	// The token is replaced between the steps: the answer stands, the key goes.
	acl.tok["vector"] = "fp-vector"
	acl.hook = func() { acl.tok["vector"] = "fp-other" }
	if _, _, err := e.s.Approve(approveIn(r.ID)); err != nil || acl.key != "" || len(acl.keys) != 0 {
		t.Fatalf("%v key %q staged %v", err, acl.key, acl.keys)
	}
	// A store that cannot register keys says so instead of granting without.
	e.always = nil
	e.reopen()
	in := bearerIn("kit", "infra/b")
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
	other := bearerIn("vector", "infra/a")
	other.SealKey, other.SourceIP = "key-2", "10.0.0.66"
	e.fs.fail("write")
	_, _, err := e.s.Create(other)
	wantCode(t, err, CodeSealKeyConflict)
	e.fs.fail("")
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
	kit := bearerIn("kit", "infra/a")
	kit.SealKey = "key-3"
	if _, _, err := e.s.Create(kit); err != nil {
		t.Fatal(err)
	}
	// No key at all is the same request, as before.
	if same, created, err := e.s.Create(bearerIn("vector", "infra/a")); err != nil || created || same.ID != r.ID {
		t.Fatalf("%+v %v %v", same, created, err)
	}
	// A new token may bring its own.
	fresh := other
	fresh.CredentialFP = "fp-vector-2"
	if _, _, err := e.s.Create(fresh); err != nil {
		t.Fatal(err)
	}
}
