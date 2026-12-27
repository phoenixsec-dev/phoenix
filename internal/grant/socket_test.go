package grant

import "testing"

// TestPendingBearerLimitOnSocket counts only bearer requests a human can still approve.
func TestPendingBearerLimitOnSocket(t *testing.T) {
	e := newEnv(t)
	current := true
	e.s.opts.TokenCurrent = func(Request) bool { return current }
	e.s.SetSocketCheck(func(Origin, string, string) bool { return true })
	for _, p := range []string{"app/a", "app/b", "app/c"} {
		e.create("app", p)
	}
	in := CreateInput{Agent: "app", Paths: []string{"app/a"}, Reason: "job", Action: ActionReadValue, AuthMethod: AuthSocket, CredentialFP: "mapping"}
	_, _, err := e.s.Create(in)
	wantCode(t, err, CodeTooManyPending)
	current = false
	if _, created, err := e.s.Create(in); err != nil || !created {
		t.Fatalf("removed token still fills the queue: %v", err)
	}
}

// TestSocketChangeBeforeSpend checks the gap between matching and handing over a value.
func TestSocketChangeBeforeSpend(t *testing.T) {
	e := newEnv(t)
	live := true
	e.s.SetSocketCheck(func(Origin, string, string) bool { return live })
	in := CreateInput{Agent: "app", Paths: []string{"app/a"}, Reason: "job", Action: ActionReadValue, AuthMethod: AuthSocket, CredentialFP: "mapping", SourceIP: "192.0.2.1"}
	ask := func() Request {
		t.Helper()
		r, _, err := e.s.Create(in)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	g := e.approve(ask().ID)
	pending := ask()
	c := Caller{Agent: in.Agent, AuthMethod: in.AuthMethod, CredentialFP: in.CredentialFP, SourceIP: in.SourceIP}
	if e.s.Match(c, "app/a", in.Action).Grant == nil {
		t.Fatal("missing grant")
	}
	live = false
	errs := e.s.Spend(c, in.Action, []SpendItem{{GrantID: g.ID, Path: "app/a"}}, true)
	wantCode(t, errs[0], CodeGrantEnded)
	if r, _ := e.s.GetRequest(pending.ID); r.Status != StatusExpired || r.Note == "" {
		t.Error("missing reason before cleanup")
	}
	_, err := e.s.Deny(DenyInput{RequestID: pending.ID, Denier: "operator"})
	if CodeOf(err) != CodeNotPending {
		t.Errorf("denying expired request: %v", err)
	}
	e.s.Tick()
	if r, _ := e.s.GetRequest(pending.ID); r.Status != StatusExpired || r.Note == "" {
		t.Error("missing reason after cleanup")
	}
	var expired int
	for _, ev := range e.sink.events {
		if (ev.Name == EventRequestExpired || ev.Name == EventGrantExpired) && ev.Detail["cause"] == "socket_changed" {
			expired++
		}
	}
	if expired != 2 {
		t.Errorf("%d socket expiry events, want 2", expired)
	}
}
