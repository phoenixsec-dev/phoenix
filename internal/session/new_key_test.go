package session

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

// After a restart with a new signing key (rotate-master) no old token works.
// A revoked one must go on saying revoked: "invalid" makes clients mint anew.
func TestRevokedSessionStaysRevokedUnderNewKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "role-sessions.json")
	before := openTestStore(t, path, testSigningKey(t))
	mint := func(agent string) (string, *Session) {
		t.Helper()
		tok, sess, err := before.Create("dev", agent, testFP, nil, []string{"dev/*"}, nil, "bearer", "127.0.0.1", 0)
		if err != nil {
			t.Fatal(err)
		}
		return tok, sess
	}
	revoked, revokedSess := mint("agent1")
	live, liveSess := mint("agent1")
	if err := before.Revoke(revokedSess.ID); err != nil {
		t.Fatal(err)
	}
	before.Stop()

	after := openTestStore(t, path, []byte(strings.Repeat("n", SigningKeyBytes)))
	if _, err := after.Validate(revoked); !errors.Is(err, ErrSessionRevoked) {
		t.Errorf("revoked: %v, want ErrSessionRevoked", err)
	}
	if _, err := after.Validate(live); !errors.Is(err, ErrSignatureInvalid) {
		t.Errorf("live: %v, want ErrSignatureInvalid", err)
	}
	// Only a revoked record of that very agent and role answers; nothing made
	// up gets more than "invalid".
	forge := func(c Claims) string {
		tok, err := mintToken(&c, []byte("someone else's key"))
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	ok := Claims{SessionID: revokedSess.ID, Role: "dev", Agent: "agent1", ExpiresAt: revokedSess.ExpiresAt}
	other, unknown, forLive := ok, ok, ok
	other.Agent, unknown.SessionID, forLive.SessionID = "agent2", "ses_unknown", liveSess.ID
	for _, c := range []Claims{other, unknown, forLive} {
		if _, err := after.Validate(forge(c)); !errors.Is(err, ErrSignatureInvalid) {
			t.Errorf("%+v: %v, want ErrSignatureInvalid", c, err)
		}
	}
	if _, _, known := after.ParseClaimsInsecure(revoked); known {
		t.Error("claims under a signature we cannot check were taken as proven")
	}
}
