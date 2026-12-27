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

// No error and no value, or the sealed value of another reference, is not OK.
func TestVerifyFailsOnMissingValue(t *testing.T) {
	kp := useSealKey(t)
	keyFile := os.Getenv("PHOENIX_SEAL_KEY")
	swapped, _ := crypto.SealValue("ns/other", "phoenix://ns/other", "fake-sealed", &kp.PublicKey)
	for name, tc := range map[string]struct {
		key    string
		answer map[string]any
		args   []string
	}{
		"no value":          {"", map[string]any{"values": map[string]any{}}, nil},
		"null":              {"", map[string]any{"values": map[string]any{"phoenix://ns/secret": nil}}, nil},
		"null, dry run":     {"", map[string]any{"values": map[string]any{"phoenix://ns/secret": nil}}, []string{"--dry-run"}},
		"null, sealed":      {keyFile, map[string]any{"sealed_values": map[string]any{"phoenix://ns/secret": nil}}, nil},
		"another reference": {keyFile, map[string]any{"sealed_values": map[string]any{"phoenix://ns/secret": swapped}}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("PHOENIX_SEAL_KEY", tc.key)
			withMockServer(t, func(w http.ResponseWriter, r *http.Request) { json.NewEncoder(w).Encode(tc.answer) }, func() {
				if _, err := verifyFile(t, tc.args...); err == nil {
					t.Error("verified")
				}
			})
		})
	}
}

// TestVerifyWholeNames checks that a valid prefix cannot hide a bad reference.
func TestVerifyWholeNames(t *testing.T) {
	s := newLookServer(t, false)
	file := filepath.Join(t.TempDir(), "refs")
	check := func(content string) error {
		if err := os.WriteFile(file, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		_, err := runCmd(t, cmdVerify, file, "--dry-run")
		return err
	}
	for _, suffix := range []string{" more", "#more", "%more", "?more"} {
		if err := check("KEY=phoenix://app/one" + suffix); err == nil {
			t.Errorf("accepted suffix %q", suffix)
		}
	}
	if err := s.backend.Set("app/a #b%?", "synthetic", "test", "", nil); err != nil {
		t.Fatal(err)
	}
	if err := check(`["phoenix://app/one","phoenix://app/a #b%?"]`); err != nil {
		t.Fatal(err)
	}
	for _, form := range []string{
		`entrypoint: ["phoenix", "exec", "--env", "K=REF", "--"]`,
		`- "K=REF"`,
		`const ref = "REF";`,
		`f("REF")`,
		`phoenix exec --env 'K=REF' -- true`,
		`ExecStart=/usr/bin/phoenix exec --env "K=REF" -- true`,
	} {
		for _, name := range []string{"one", "a #b%?", "missing", "one#more"} {
			err := check(strings.Replace(form, "REF", "phoenix://app/"+name, 1))
			if (err == nil) != (name == "one" || name == "a #b%?") {
				t.Errorf("form %s, name %q: %v", form, name, err)
			}
		}
	}
	for _, line := range []string{
		`{"k":"phoenix:\u002f\u002fapp\u002fone"}`,
		`{"k":"phoenix:/\u002Fapp/missing"}`,
		`{"k":"phoenix:\/\/app\/missing"}`,
		`K="phoenix://app/one"missing`, `K='phoenix://app/one'#more`, `K="phoenix://app/one"$X`,
		"phoenix://", "phoenix://my app/name", `"phoenix://app/one" "phoenix://bad"`, "'phoenix://app/one",
	} {
		if err := check("line one\n" + line); err == nil || !strings.Contains(err.Error(), "line 2") {
			t.Error("missing line number on unchecked reference")
		}
	}
}
