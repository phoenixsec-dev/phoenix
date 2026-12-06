package dashboard

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/phoenixsec/phoenix/internal/audit"
	"github.com/phoenixsec/phoenix/internal/passkey"
)

// passkey_origin must be an address browsers allow passkeys on; anything
// else stops the server with a reason instead of failing on the phone later.
func TestPasskeyOrigin(t *testing.T) {
	for origin, want := range map[string]string{
		"":                                  "",
		"https://Phoenix.Example.com":       "https://phoenix.example.com",
		"https://phoenix.example.com:8443/": "https://phoenix.example.com:8443",
		"https://phoenix.example.com:443":   "https://phoenix.example.com", // browsers drop the default port
		"http://localhost:80":               "http://localhost",
		"http://localhost:9090":             "http://localhost:9090",
	} {
		rp, err := passkeyRP(origin)
		if err != nil || (rp == nil) != (want == "") || (rp != nil && rp.Origin != want) {
			t.Errorf("%q: %+v %v", origin, rp, err)
		}
	}
	for _, origin := range []string{
		"https://192.168.1.5", "http://phoenix.example.com", "https://[::1]:9443",
		"https://phoenix.example.com/dashboard", "phoenix.example.com", "ftp://phoenix.example.com",
		"https://user@phoenix.example.com", "https://:8443", "https://phoenix.example.com:0",
		"https://phoenix.example.com:99999", "https://phoenix.example.com:443:8443",
	} {
		if _, err := passkeyRP(origin); err == nil {
			t.Errorf("%q accepted", origin)
		}
	}
}

// testPasskey is a software passkey already added to the dashboard.
type testPasskey struct {
	key   *ecdsa.PrivateKey
	id    []byte
	count uint32
}

// withPasskey turns passkeys on for the test dashboard (at http://example.com,
// the address httptest uses) and adds one ES256 passkey.
func withPasskey(t *testing.T, e *secretsEnv) *testPasskey {
	t.Helper()
	st, err := passkey.OpenStore(filepath.Join(t.TempDir(), "dashboard-passkeys.json"))
	if err != nil {
		t.Fatal(err)
	}
	e.h.pk.rp = &passkey.RP{ID: "example.com", Origin: "http://example.com", UserID: passkeyUserID}
	e.h.pk.store = st
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	x, y := make([]byte, 32), make([]byte, 32)
	k.X.FillBytes(x)
	k.Y.FillBytes(y)
	// COSE map: kty 2, alg -7, crv 1, x, y.
	cose := append(append(append([]byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}, x...), 0x22, 0x58, 0x20), y...)
	p := &testPasskey{key: k, id: []byte("test-credential")}
	if err := st.Add(&passkey.Credential{ID: p.id, PublicKey: cose, Alg: passkey.AlgES256}, "Test phone", time.Now()); err != nil {
		t.Fatal(err)
	}
	return p
}

// options asks for a challenge to show path.
func (e *secretsEnv) passkeyOptions(t *testing.T, path string) []byte {
	t.Helper()
	w := e.post("/dashboard/secrets/value/options", "path", path, "use", "show")
	var o struct{ Challenge string }
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &o) != nil {
		t.Fatalf("options: %d %s", w.Code, w.Body)
	}
	ch, _ := b64.DecodeString(o.Challenge)
	return ch
}

// answer signs challenge as the phone would, returning the form fields.
func (p *testPasskey) answer(challenge []byte) []string {
	p.count++
	cd, _ := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": b64.EncodeToString(challenge), "origin": "http://example.com"})
	rpHash := sha256.Sum256([]byte("example.com"))
	ad := append(rpHash[:], 0x05, byte(p.count>>24), byte(p.count>>16), byte(p.count>>8), byte(p.count)) // UP+UV
	h := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte(nil), ad...), h[:]...))
	sig, _ := ecdsa.SignASN1(rand.Reader, p.key, digest[:])
	return []string{"id", b64.EncodeToString(p.id), "clientDataJSON", b64.EncodeToString(cd),
		"authenticatorData", b64.EncodeToString(ad), "signature", b64.EncodeToString(sig)}
}

func (e *secretsEnv) showWithPasskey(path string, answer []string) *http.Response {
	w := e.post("/dashboard/secrets/value/passkey", append([]string{"path", path, "use", "show"}, answer...)...)
	return w.Result()
}

// One tap shows one value, without the recent password, and is audited.
// The same answer twice, or for another secret, gets nothing.
func TestShowWithPasskey(t *testing.T) {
	e := newSecretsEnv(t, revealOn, "")
	p := withPasskey(t, e)
	e.age(time.Hour) // the password alone would be asked again

	answer := p.answer(e.passkeyOptions(t, "shop/petstore"))
	w := e.post("/dashboard/secrets/value/passkey", append([]string{"path", "shop/petstore", "use", "show"}, answer...)...)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), fakeValue) {
		t.Fatalf("show with passkey: %d %s", w.Code, w.Body)
	}
	if log := e.audit.String(); !strings.Contains(log, `"action":"dashboard.passkey"`) || !strings.Contains(log, `"action":"read_value"`) {
		t.Fatalf("audit: %s", log)
	}
	if got := e.showWithPasskey("shop/petstore", answer); got.StatusCode != http.StatusForbidden {
		t.Fatalf("replayed answer: %d", got.StatusCode)
	}
	// A tap asked for one secret can't open another.
	answer = p.answer(e.passkeyOptions(t, "shop/petstore"))
	if got := e.showWithPasskey("shop/other", answer); got.StatusCode != http.StatusForbidden {
		t.Fatalf("answer used for another secret: %d", got.StatusCode)
	}
	// Show only, in the spike: copy is refused on both routes.
	if w := e.post("/dashboard/secrets/value/options", "path", "shop/petstore", "use", "copy"); w.Code != http.StatusBadRequest {
		t.Fatalf("options for copy: %d", w.Code)
	}
	w = e.post("/dashboard/secrets/value/passkey", append([]string{"path", "shop/petstore", "use", "copy"}, p.answer(e.passkeyOptions(t, "shop/petstore"))...)...)
	if w.Code != http.StatusBadRequest || strings.Contains(w.Body.String(), fakeValue) {
		t.Fatalf("copy with passkey: %d", w.Code)
	}
}

// Adding and removing a passkey is logged first; without a log line
// nothing changes.
func TestPasskeyChangesNeedTheAuditLog(t *testing.T) {
	e := newSecretsEnv(t, revealOn, "")
	p := withPasskey(t, e)
	id := hex.EncodeToString(p.id)
	e.h.deps.Audit = audit.NewWriterLogger(failingWriter{})
	if w := e.post("/dashboard/passkeys/remove", "id", id); w.Code != http.StatusInternalServerError {
		t.Fatalf("remove with a failing log: %d", w.Code)
	}
	e.h.deps.Audit = nil
	if w := e.post("/dashboard/passkeys/remove", "id", id); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("remove with no log: %d", w.Code)
	}
	if w := e.post("/dashboard/passkeys/add", "name", "x"); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("add with no log: %d", w.Code)
	}
	if _, ok := e.h.pk.store.Find(p.id); !ok {
		t.Fatal("passkey removed without an audit line")
	}
}

// A proxy that forwards "host:443" is at the same origin as the browser's
// "https://host"; another port is not.
func TestPasskeyOriginOfARequest(t *testing.T) {
	h := &Handler{}
	h.pk.rp = &passkey.RP{ID: "phoenix.example.com", Origin: "https://phoenix.example.com"}
	for host, want := range map[string]bool{
		"phoenix.example.com": true, "phoenix.example.com:443": true, "PHOENIX.example.com": true,
		"phoenix.example.com:8443": false, "phoenix.example.com:80": false, "other.example.com": false,
		"[phoenix.example.com]:443": false,
	} {
		r := httptest.NewRequest("GET", "https://"+host+"/dashboard/passkeys", nil)
		if got := h.atPasskeyOrigin(r); got != want {
			t.Errorf("%s: %v", host, got)
		}
	}
	// With a port of its own: only that port, and never a malformed host.
	h.pk.rp.Origin = "https://phoenix.example.com:8443"
	for host, want := range map[string]bool{"phoenix.example.com:8443": true, "phoenix.example.com:8443:443": false, "phoenix.example.com": false} {
		r := httptest.NewRequest("GET", "https://"+host+"/dashboard/passkeys", nil)
		if got := h.atPasskeyOrigin(r); got != want {
			t.Errorf("port 8443, %s: %v", host, got)
		}
	}
}

// The same-site check on every POST agrees: a proxy forwarding host:443
// with the browser's Origin https://host and no Sec-Fetch-Site is the same
// site; another port is not.
func TestSameOriginDefaultPort(t *testing.T) {
	for _, tc := range []struct {
		tls          bool
		host, origin string
		want         bool
	}{
		{true, "phoenix.example.com:443", "https://phoenix.example.com", true},
		{true, "phoenix.example.com", "https://phoenix.example.com:443", true},
		{false, "localhost:80", "http://localhost", true},
		// A TLS proxy that doesn't say so: same host as written, as before.
		{false, "phoenix.example.com", "https://phoenix.example.com", true},
		// Plain http with an https page: :443 is not dropped.
		{false, "phoenix.example.com:443", "https://phoenix.example.com", false},
		{true, "phoenix.example.com:8443", "https://phoenix.example.com", false},
		{true, "phoenix.example.com:443", "https://phoenix.example.com:8443", false},
		{true, "phoenix.example.com:8443:443", "https://phoenix.example.com:8443", false},
		{true, "[phoenix.example.com]:443", "https://phoenix.example.com", false},
		{true, "[::1]:443", "https://[::1]", true},
	} {
		target := "http://x/dashboard/login"
		if tc.tls {
			target = "https://x/dashboard/login"
		}
		r := httptest.NewRequest("POST", target, nil)
		r.Host = tc.host
		r.Header.Set("Origin", tc.origin)
		if got := sameOrigin(r); got != tc.want {
			t.Errorf("Host %s, Origin %s: %v", tc.host, tc.origin, got)
		}
	}
}
