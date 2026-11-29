package acl

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/phoenixsec/phoenix/internal/crypto"
)

var keyA, keyB = newKey(), newKey()

func newKey() string {
	kp, err := crypto.GenerateSealKeyPair()
	if err != nil {
		panic(err)
	}
	return crypto.EncodeSealKey(&kp.PublicKey)
}

// register stages and finishes a key, as an answered request does.
func register(t *testing.T, a *ACL, id, key string) {
	t.Helper()
	if err := a.StageAlways("courier", from(id), nil, key, anyAgent); err != nil {
		t.Fatal(err)
	}
	if err := a.FinishAlways("courier", id, false, key, anyAgent); err != nil {
		t.Fatal(err)
	}
}

func keyOf(t *testing.T, a *ACL) string {
	t.Helper()
	k, err := a.GetAgentSealKey("courier")
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// Nothing can use a staged key: not this server, after a restart either, nor
// one from before requests could bring a key.
func TestStagedKeyIsInert(t *testing.T) {
	a, p := alwaysACL(t)
	if err := a.StageAlways("courier", from("req_1"), nil, keyA, anyAgent); err != nil {
		t.Fatal(err)
	}
	again, err := New(p)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(p)
	if strings.Contains(string(raw), `"seal_public_key"`) {
		t.Fatal("an older server sees the staged key")
	}
	if keyOf(t, a) != "" || keyOf(t, again) != "" {
		t.Fatal("a staged key counts")
	}
	if ids := again.StagedRequests(); len(ids) != 1 || ids[0] != "req_1" {
		t.Fatalf("staged = %v", ids)
	}
	// Another request, another key: not what was staged, so it is thrown away.
	if err := again.FinishAlways("courier", "req_1", false, keyB, anyAgent); err != nil || keyOf(t, again) != "" || len(again.StagedRequests()) != 0 {
		t.Fatalf("finished a key the request did not bring: %v", err)
	}
	// One ACL per file from here: another one writing it counts as a hand edit.
	a, p = alwaysACL(t)
	if err := a.StageAlways("courier", from("req_1"), nil, keyA, anyAgent); err != nil {
		t.Fatal(err)
	}
	if err := a.DropStaged("req_other"); err != nil || len(a.StagedRequests()) != 1 {
		t.Fatal("dropped another request's key")
	}
	if err := a.DropStaged("req_1"); err != nil || len(a.StagedRequests()) != 0 {
		t.Fatal("not dropped")
	}
	if again, _ = New(p); len(again.StagedRequests()) != 0 {
		t.Fatal("dropped key still in the file")
	}
}

func TestStagedKeyFinishes(t *testing.T) {
	a, p := alwaysACL(t)
	// With "always": rules and key in one go.
	if err := a.StageAlways("courier", from("req_1"), []string{"infra/a"}, keyA, anyAgent); err != nil {
		t.Fatal(err)
	}
	if err := a.FinishAlways("courier", "req_1", true, keyA, anyAgent); err != nil {
		t.Fatal(err)
	}
	for _, x := range []*ACL{a, must(New(p))} {
		if keyOf(t, x) != keyA || !reads(x, "infra/a") || len(x.StagedRequests()) != 0 {
			t.Fatalf("key %q reads %v", keyOf(t, x), reads(x, "infra/a"))
		}
	}
	// A request never replaces it. Bringing the same one again is fine.
	if err := a.StageAlways("courier", from("req_2"), nil, keyB, anyAgent); !errors.Is(err, ErrSealKeyExists) {
		t.Fatalf("replace: %v", err)
	}
	register(t, a, "req_2", keyA)
	if keyOf(t, a) != keyA {
		t.Fatal("lost the key")
	}
	// Rules staged by an answer that was not "always" do not become real.
	if err := a.StageAlways("courier", from("req_3"), []string{"infra/b"}, keyA, anyAgent); err != nil {
		t.Fatal(err)
	}
	if err := a.FinishAlways("courier", "req_3", false, keyA, anyAgent); err != nil || reads(a, "infra/b") || len(a.StagedRequests()) != 0 {
		t.Fatalf("rules from a once: %v", err)
	}
	// Neither does a key that is none, or one that protects nothing (all zero).
	for _, bad := range []string{"x", keyA[:20], strings.Repeat("A", 43) + "="} {
		if a.StageAlways("courier", from("req_4"), nil, bad, anyAgent) == nil || a.SetAgentSealKey("courier", bad) == nil {
			t.Errorf("took %q", bad)
		}
	}
}

// must is for calls a test does not expect to fail.
func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// A key that came with a request goes with its token. An admin's key stays, and
// an admin's key wins over one that is waiting.
func TestAskedKeyGoesWithItsToken(t *testing.T) {
	a, p := alwaysACL(t)
	register(t, a, "req_1", keyA)
	if err := a.UpdateAgent("courier", "tok", nil); err != nil || keyOf(t, a) != keyA {
		t.Fatalf("the same token lost its key: %v", err)
	}
	if err := a.UpdateAgent("courier", "tok-2", nil); err != nil || keyOf(t, a) != "" {
		t.Fatalf("the key outlived its token: %v", err)
	}
	if keyOf(t, must(New(p))) != "" {
		t.Fatal("the key came back after a restart")
	}
	if raw, _ := os.ReadFile(p); strings.Contains(string(raw), keyA) {
		t.Fatal("the key is still in the file")
	}
	// The old token given out again is another issue.
	if err := a.UpdateAgent("courier", "tok", nil); err != nil || keyOf(t, a) != "" {
		t.Fatal("the key came back with the old token")
	}
	// Replaced behind the server's back.
	register(t, a, "req_2", keyA)
	ag := a.config.Agents["courier"]
	ag.TokenHash = "edited-by-hand"
	a.config.Agents["courier"] = ag
	if keyOf(t, a) != "" {
		t.Fatal("the key counts for a token it was not given to")
	}
	register(t, a, "req_3", keyB) // and is no obstacle to the next one
	if keyOf(t, a) != keyB {
		t.Fatal("a dead key blocked the new one")
	}
	if err := a.SetAgentSealKey("courier", keyA); err != nil {
		t.Fatal(err)
	}
	if err := a.UpdateAgent("courier", "tok-3", nil); err != nil || keyOf(t, a) != keyA {
		t.Fatal("an admin's key went with the token")
	}

	b, _ := alwaysACL(t)
	if err := b.StageAlways("courier", from("req_1"), nil, keyA, anyAgent); err != nil {
		t.Fatal(err)
	}
	if err := b.SetAgentSealKey("courier", keyB); err != nil {
		t.Fatal(err)
	}
	if err := b.FinishAlways("courier", "req_1", false, keyA, anyAgent); err != nil || keyOf(t, b) != keyB {
		t.Fatalf("a request replaced an admin's key: %v", err)
	}
	if err := b.StageAlways("courier", from("req_2"), nil, keyB, anyAgent); err != nil {
		t.Fatal(err)
	}
	if err := b.UpdateAgent("courier", "tok-2", nil); err != nil || len(b.StagedRequests()) != 0 {
		t.Fatal("a waiting key outlived its token")
	}
}

// An older server opens the file, knows no key, and drops it when it saves. The
// key never turns into one that outlives its token.
func TestAskedKeyAcrossADowngrade(t *testing.T) {
	a, p := alwaysACL(t)
	register(t, a, "req_1", keyA)
	raw, _ := os.ReadFile(p)
	if strings.Contains(string(raw), `"seal_public_key"`) {
		t.Fatal("an older server would take it for an admin's key")
	}
	var f map[string]any
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	delete(f["agents"].(map[string]any)["courier"].(map[string]any), "asked_seal_key") // what its save drops
	raw, _ = json.Marshal(f)
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	a = must(New(p))
	if keyOf(t, a) != "" {
		t.Fatal("a key out of nowhere")
	}
	register(t, a, "req_2", keyB)
	if err := a.UpdateAgent("courier", "tok-2", nil); err != nil || keyOf(t, a) != "" {
		t.Fatal("the key outlived its token")
	}
}

// A stage that could not be saved leaves nothing; a finish that could not be
// saved counts now and is finished by the next start.
func TestKeySaveFailures(t *testing.T) {
	a, p := alwaysACL(t)
	disk := errors.New("disk full")
	save := a.writeFile
	a.writeFile = func(string, []byte, os.FileMode) error { return disk }
	if err := a.StageAlways("courier", from("req_1"), nil, keyA, anyAgent); !errors.Is(err, disk) || len(a.StagedRequests()) != 0 {
		t.Fatalf("stage: %v", err)
	}
	a.writeFile = save
	if err := a.StageAlways("courier", from("req_1"), nil, keyA, anyAgent); err != nil {
		t.Fatal(err)
	}
	a.writeFile = func(string, []byte, os.FileMode) error { return disk }
	if err := a.FinishAlways("courier", "req_1", false, keyA, anyAgent); !errors.Is(err, disk) || keyOf(t, a) != keyA {
		t.Fatalf("finish: %v", err)
	}
	again := must(New(p))
	if keyOf(t, again) != "" || len(again.StagedRequests()) != 1 {
		t.Fatal("the file should still have it waiting")
	}
	if err := again.FinishAlways("courier", "req_1", false, keyA, anyAgent); err != nil || keyOf(t, must(New(p))) != keyA {
		t.Fatalf("next start: %v", err)
	}
	// A refused finish registers nothing.
	b, _ := alwaysACL(t)
	if err := b.StageAlways("courier", from("req_1"), nil, keyA, anyAgent); err != nil {
		t.Fatal(err)
	}
	if err := b.FinishAlways("courier", "req_1", false, keyA, func(Agent) error { return disk }); !errors.Is(err, disk) || keyOf(t, b) != "" {
		t.Fatalf("refused finish: %v", err)
	}
}
