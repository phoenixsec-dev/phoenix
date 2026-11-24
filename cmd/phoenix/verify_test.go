package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/phoenixsec/phoenix/internal/crypto"
)

// verifyFile runs phoenix verify on a file holding phoenix://ns/secret, with
// extra arguments after it, and returns what it printed and its error.
func verifyFile(t *testing.T, args ...string) (string, error) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "app.env")
	if err := os.WriteFile(file, []byte("KEY=phoenix://ns/secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var err error
	out := captureStdout(t, func() { err = cmdVerify(append([]string{file}, args...)) })
	return out, err
}

// sealedOnlyServer answers a resolve the way the server does for a secret that
// is only served sealed: refused without a seal key, else sealed to pub, or to
// the key in the request when pub is nil.
func sealedOnlyServer(pub *[32]byte) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		const ref = "phoenix://ns/secret"
		to, err := crypto.DecodeSealKey(r.Header.Get("X-Phoenix-Seal-Key"))
		if err != nil {
			json.NewEncoder(w).Encode(map[string]any{"errors": map[string]string{ref: "sealed delivery required"}})
			return
		}
		if r.URL.Query().Get("dry_run") == "true" {
			json.NewEncoder(w).Encode(map[string]any{"values": map[string]string{ref: "ok"}})
			return
		}
		if pub != nil {
			to = pub
		}
		env, _ := crypto.SealValue("ns/secret", ref, "fake-sealed", to)
		json.NewEncoder(w).Encode(map[string]any{"sealed_values": map[string]any{ref: env}})
	}
}

// verify sends the seal key exec sends, so both say the same about a secret
// that is only served sealed.
func TestVerifySendsSealKey(t *testing.T) {
	for _, args := range [][]string{nil, {"--dry-run"}} {
		useSealKey(t)
		withMockServer(t, sealedOnlyServer(nil), func() {
			out, err := verifyFile(t, args...)
			if err != nil || !strings.Contains(out, "1 OK, 0 FAIL") {
				t.Errorf("%v: err = %v, want the reference verified", args, err)
			}
			if strings.Contains(out, "fake-sealed") {
				t.Errorf("%v: verify printed the value", args)
			}
		})
	}
}

// A sealed answer this machine's key cannot open would fail in exec too.
func TestVerifyFailsOnUnopenableSeal(t *testing.T) {
	useSealKey(t)
	other, _ := crypto.GenerateSealKeyPair()
	withMockServer(t, sealedOnlyServer(&other.PublicKey), func() {
		if out, err := verifyFile(t); err == nil || !strings.Contains(out, "0 OK, 1 FAIL") {
			t.Errorf("err = %v, want a failed reference", err)
		}
	})
}

// No error and no value is not OK.
func TestVerifyFailsOnMissingValue(t *testing.T) {
	t.Setenv("PHOENIX_SEAL_KEY", "")
	withMockServer(t, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"values":{}}`)) }, func() {
		if _, err := verifyFile(t); err == nil {
			t.Error("a reference without a value was verified")
		}
	})
}
