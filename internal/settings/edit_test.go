package settings

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/phoenixsec/phoenix/internal/ca"
)

// A name the owner chose (a role) is never repeated in the list.
func TestRefusalNamesNoChosenName(t *testing.T) {
	l := Features(loadConfig(t, `{"session": {"enabled": false, "roles": {"fakemarker": {}}}}`), noSwitches(t), "")
	b, _ := json.Marshal(l)
	if strings.Contains(string(b), "fakemarker") || !strings.Contains(feature(t, l, "Agent sessions and roles").How, "session.roles") {
		t.Errorf("%s", feature(t, l, "Agent sessions and roles").How)
	}
}

// A block written twice in different case is not tried, and a pipe where a
// certificate should be refuses at once instead of hanging the page.
func TestEditsThatCantBeTried(t *testing.T) {
	l := Features(loadConfig(t, `{"session": {"enabled": false}, "SESSION": {"enabled": false}}`), noSwitches(t), "")
	if f := feature(t, l, "Agent sessions and roles"); f.Line != "" || !strings.Contains(f.How, "by hand") {
		t.Errorf("twice: %q %q", f.How, f.Line)
	}
	dir := t.TempDir()
	pipe := filepath.Join(dir, "cert")
	if err := syscall.Mkfifo(pipe, 0600); err != nil {
		t.Skip(err)
	}
	cfg := `{"https_listener": {"enabled": false, "listen": "127.0.0.1:1", "cert": "` + pipe + `", "key": "` + pipe + `"}}`
	if f := feature(t, Features(loadConfig(t, cfg), noSwitches(t), ""), "HTTPS"); f.Line != "" || !strings.Contains(f.How, "https_listener.cert") {
		t.Errorf("pipe: %q", f.How)
	}
	// A certificate gone since the start: every change waits for it.
	gone := `{"https_listener": {"enabled": true, "listen": "127.0.0.1:1", "cert": "/nonexistent/c", "key": "/nonexistent/k"}, "session": {"enabled": false, "ttl": "soon"}}`
	if f := feature(t, Features(loadConfig(t, gone), noSwitches(t), ""), "Agent sessions and roles"); f.Line != "" || !strings.Contains(f.How, "https_listener.cert") {
		t.Errorf("gone: %q", f.How)
	}
}

// Something that turned up at the settings path after the start is not
// replaced, and nothing changes.
func TestSaveLeavesAPipeAlone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.json")
	s := Open(path)
	if err := syscall.Mkfifo(path, 0600); err != nil {
		t.Skip(err)
	}
	if err := s.Set(Always, false); err == nil || s.Off(Always) {
		t.Errorf("saved over a pipe: %v", err)
	}
	if fi, _ := os.Lstat(path); fi.Mode()&os.ModeNamedPipe == 0 {
		t.Error("the pipe is gone")
	}
}

// A block written twice counts however it is spelled, and only at the top.
func TestBlockWrittenTwice(t *testing.T) {
	if n := topLevel([]byte(`{"session": {"enabled": false}, "sess\u0069on": {"enabled": false}}`), "session"); n != 2 {
		t.Errorf("escaped: %d", n)
	}
	if n := topLevel([]byte(`{"session": {"enabled": false, "roles": {"session": {}}}}`), "session"); n != 1 {
		t.Errorf("nested: %d", n)
	}
}

// A certificate that is there and broken is named, also when the key is the
// suggestion's placeholder.
func TestHTTPSFilesOneByOne(t *testing.T) {
	cfg := `{"https_listener": {"enabled": false, "listen": "127.0.0.1:1", "cert": "/nonexistent/c"}}`
	if f := feature(t, Features(loadConfig(t, cfg), noSwitches(t), ""), "HTTPS"); f.Line != "" || !strings.Contains(f.How, "https_listener.cert") {
		t.Errorf("%q %q", f.How, f.Line)
	}
}

// A nested object with a block's name (a role called https_listener) is never
// what an edit changes.
func TestEditFindsTheTopLevelBlock(t *testing.T) {
	raw := []byte(`{"session": {"enabled": false, "roles": {"https_listener": {"enabled": false}}}, "https_listener": {"enabled": false, "listen": "127.0.0.1:1"}}`)
	for _, f := range []Feature{
		{Key: "https_listener.enabled", How: `Inside "https_listener", change "enabled" to:`, Line: `"enabled": true`},
		{Key: "https_listener.enabled", How: `Put this right after "https_listener": {`, Line: `"cert": "/c",`},
	} {
		out, ok := applyEdit(raw, f)
		var got struct {
			Session struct {
				Roles map[string]map[string]any `json:"roles"`
			} `json:"session"`
			HTTPS map[string]any `json:"https_listener"`
		}
		if !ok || json.Unmarshal(out, &got) != nil || len(got.Session.Roles["https_listener"]) != 1 || len(got.HTTPS) < 2 {
			t.Errorf("%s: %s", f.How, out)
		}
	}
	out, _ := applyEdit(raw, Feature{Key: "https_listener.enabled", How: `Inside "https_listener", change "enabled" to:`, Line: `"enabled": true`})
	var got struct {
		Session struct {
			Roles map[string]struct{ Enabled bool } `json:"roles"`
		} `json:"session"`
		HTTPS struct{ Enabled bool } `json:"https_listener"`
	}
	if json.Unmarshal(out, &got) != nil || !got.HTTPS.Enabled || got.Session.Roles["https_listener"].Enabled {
		t.Errorf("the wrong enabled changed: %s", out)
	}
}

// A file that is there but holds no certificate (or key) is named, also when
// its partner is still a placeholder.
func TestHTTPSFileThatIsNoCertificate(t *testing.T) {
	junk := filepath.Join(t.TempDir(), "junk.pem")
	os.WriteFile(junk, []byte("not a certificate\n"), 0600)
	for _, field := range []string{"cert", "key"} {
		cfg := `{"https_listener": {"enabled": false, "listen": "127.0.0.1:1", "` + field + `": "` + junk + `"}}`
		if f := feature(t, Features(loadConfig(t, cfg), noSwitches(t), ""), "HTTPS"); f.Line != "" || !strings.Contains(f.How, "https_listener."+field) {
			t.Errorf("%s: %q", field, f.How)
		}
	}
}

// A lone certificate or key is judged as Go's TLS loader would: the first
// certificate, the first key, and only kinds TLS signs with.
func TestHoldsLikeTheLoader(t *testing.T) {
	dir := t.TempDir()
	authority, err := ca.GenerateCA("test")
	if err != nil {
		t.Fatal(err)
	}
	b, err := authority.IssueServerCert([]string{"localhost"})
	if err != nil {
		t.Fatal(err)
	}
	cert, key := filepath.Join(dir, "c"), filepath.Join(dir, "k")
	if err := b.Save(cert, key, filepath.Join(dir, "ca")); err != nil {
		t.Fatal(err)
	}
	good := func(p string) []byte { d, _ := os.ReadFile(p); return d }
	x25519, _ := ecdh.X25519().GenerateKey(rand.Reader)
	xder, _ := x509.MarshalPKCS8PrivateKey(x25519)
	bad := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("junk")})
	for name, c := range map[string]struct {
		data []byte
		kind string
		want bool
	}{
		"certificate":               {good(cert), "CERTIFICATE", true},
		"key":                       {good(key), "PRIVATE KEY", true},
		"broken first certificate":  {append(bad, good(cert)...), "CERTIFICATE", false},
		"broken first key":          {append(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("junk")}), good(key)...), "PRIVATE KEY", false},
		"an X25519 key":             {pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: xder}), "PRIVATE KEY", false},
		"a label without the space": {[]byte(strings.Replace(string(good(key)), " PRIVATE KEY", "XPRIVATE KEY", 2)), "PRIVATE KEY", false},
	} {
		p := filepath.Join(dir, "f")
		os.WriteFile(p, c.data, 0600)
		if got := holds(p, c.kind); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
