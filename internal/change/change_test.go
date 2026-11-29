package change

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func proposal(target string) Proposal {
	return Proposal{Kind: Permissions, Target: target, Before: json.RawMessage(`[]`), After: json.RawMessage(`[{"path":"a","actions":["list"]}]`), Summary: target + ": added list on a"}
}

// Requests and changes survive a restart; answers close a request once.
func TestStoreKeepsRequestsAndChanges(t *testing.T) {
	path := filepath.Join(t.TempDir(), "changes.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	rq, err := s.Ask(proposal("courier"), "asker", "", "192.0.2.1", "why", "")
	if err != nil {
		t.Fatal(err)
	}
	c, err := s.Record(Change{Proposal: proposal("courier"), By: "asker", How: HowApproved, RequestID: rq.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Decide(rq.ID, Decision{Status: Approved, By: "dashboard@x", ChangeID: c.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Decide(rq.ID, Decision{Status: Denied}); !errors.Is(err, ErrNotPending) {
		t.Errorf("answered twice: %v", err)
	}
	later, _ := s.Record(Change{Proposal: proposal("courier"), By: "ops", How: HowLive})
	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := s2.Get(rq.ID); !ok || got.Status != Approved || got.ChangeID != c.ID {
		t.Errorf("request after restart: %+v", got)
	}
	if a := s2.After(c.ID); len(a) != 1 || a[0].ID != later.ID {
		t.Errorf("after: %+v", a)
	}
}

// Limits on waiting requests, expiry, and a damaged file refusing to open.
func TestStoreLimitsAndExpiry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "changes.json")
	s, _ := Open(path)
	now := time.Now()
	s.now = func() time.Time { return now }
	for i := 0; i < MaxPendingPerAgent; i++ {
		if _, err := s.Ask(proposal("x"), "asker", "", "", "", ""); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Ask(proposal("x"), "asker", "", "", "", ""); !errors.Is(err, ErrTooMany) {
		t.Errorf("over the limit: %v", err)
	}
	now = now.Add(RequestTTL)
	if len(s.Requests("", true)) != 0 {
		t.Error("requests did not expire")
	}
	if err := os.WriteFile(path, []byte(`{"version": 1, "requests": [], "changes": [], "extra": 1}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); err == nil {
		t.Error("a damaged file opened")
	}
}

// A failed save leaves the old file as it was, and nothing is asked.
func TestStoreFailedSave(t *testing.T) {
	path := filepath.Join(t.TempDir(), "changes.json")
	s, _ := Open(path)
	if _, err := s.Ask(proposal("x"), "asker", "", "", "", ""); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	s.writeFile = func(string, []byte, os.FileMode) error { return errors.New("disk full") }
	if _, err := s.Ask(proposal("y"), "asker", "", "", "", ""); err == nil {
		t.Error("ask without a save")
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) || len(s.Requests("", true)) != 1 {
		t.Error("a failed ask changed something")
	}
}

// A record Phoenix did not write is refused at start, not acted on.
func TestOpenRefusesWhatPhoenixDidNotWrite(t *testing.T) {
	for name, content := range map[string]string{
		"null request":   `{"version": 1, "requests": [null], "changes": []}`,
		"trailing":       `{"version": 1, "requests": [], "changes": []} {}`,
		"wrong payload":  `{"version": 1, "requests": [], "changes": [{"id": "chg_1", "kind": "policy", "target": "a", "before": null, "after": [1], "summary": ""}]}`,
		"unknown kind":   `{"version": 1, "requests": [], "changes": [{"id": "chg_1", "kind": "other", "target": "a", "before": null, "after": null, "summary": ""}]}`,
		"unknown status": `{"version": 1, "requests": [{"id": "chr_1", "kind": "policy", "target": "a", "before": null, "after": null, "summary": "", "agent": "x", "created_at": "2026-01-01T00:00:00Z", "expires_at": "2026-01-01T00:00:00Z", "status": "maybe"}], "changes": []}`,
	} {
		path := filepath.Join(t.TempDir(), "changes.json")
		os.WriteFile(path, []byte(content), 0600)
		if _, err := Open(path); err == nil {
			t.Errorf("%s: opened", name)
		}
	}
}

// A change to the same thing fails the requests made before it at once, so
// none can apply later, however long ago that was.
func TestRecordFailsStaleRequests(t *testing.T) {
	s, _ := Open(filepath.Join(t.TempDir(), "changes.json"))
	rq, _ := s.Ask(proposal("courier"), "asker", "", "", "", "")
	other, _ := s.Ask(proposal("other"), "asker", "", "", "", "")
	s.Record(Change{Proposal: proposal("courier"), By: "ops", How: HowLive})
	if got, _ := s.Get(rq.ID); got.Status != Failed {
		t.Errorf("stale request is %s", got.Status)
	}
	if got, _ := s.Get(other.ID); got.Status != Pending {
		t.Errorf("unrelated request is %s", got.Status)
	}
}

// A claimed request whose change never applied (Phoenix stopped) is closed at
// the next start, not shown as approved.
func TestInterruptedClaimClosesAtOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "changes.json")
	s, _ := Open(path)
	rq, _ := s.Ask(proposal("courier"), "asker", "", "", "", "")
	if _, err := s.Claim(rq.ID, "dashboard@x", "x"); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := s2.Get(rq.ID); got.Status != Failed {
		t.Errorf("interrupted claim is %s", got.Status)
	}
}

// Payloads are read strictly.
func TestProposalCheckIsStrict(t *testing.T) {
	for name, p := range map[string]Proposal{
		"null rules":    {Kind: Permissions, Before: json.RawMessage(`[]`), After: json.RawMessage(`null`)},
		"unknown field": {Kind: Policy, Before: json.RawMessage(`null`), After: json.RawMessage(`{"source_ips": ["192.0.2.1"]}`)},
		"bad checksum":  {Kind: ReloadACL, Before: json.RawMessage(`null`), After: json.RawMessage(`"x"`)},
		"null checksum": {Kind: ReloadPolicy, Before: json.RawMessage(`null`), After: json.RawMessage(`null`)},
	} {
		if p.Check() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Select copies only what it keeps, newest first, and stops at n.
func TestSelectStopsAtN(t *testing.T) {
	s, _ := Open(filepath.Join(t.TempDir(), "changes.json"))
	var ids []string
	for _, who := range []string{"a", "b", "c", "d"} {
		rq, err := s.Ask(proposal("x"), who, "", "", "", "")
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, rq.ID)
	}
	asked := 0
	got := s.Select(func(r *Request) bool { asked++; return r.Agent != "c" }, 2)
	if len(got) != 2 || got[0].ID != ids[3] || got[1].ID != ids[1] || asked != 3 {
		t.Errorf("got %d (asked %d): %+v", len(got), asked, got)
	}
}
