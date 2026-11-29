package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/phoenixsec/phoenix/internal/crypto"
	"github.com/phoenixsec/phoenix/internal/fsutil"
)

// useTestKeyDir keeps every test away from the keys of whoever runs them. It
// returns what removes the folder. TestMain calls it.
func useTestKeyDir() (cleanup func()) {
	dir, err := os.MkdirTemp("", "phoenix-keys-")
	if err != nil {
		panic(err)
	}
	os.Setenv("PHOENIX_KEY_DIR", filepath.Join(dir, "keys"))
	os.Unsetenv("PHOENIX_SEAL_KEY")
	return func() { os.RemoveAll(dir) }
}

// keyServer is a server that knows one agent. registered is its seal key; nil
// is a server that takes no keys with requests. A status other than 0 is what
// whoami answers with instead.
type keyServer struct {
	agent      string
	registered *string
	status     int
	sent       []map[string]any // bodies of the requests it got
}

func useKeyServer(t *testing.T) *keyServer {
	t.Helper()
	t.Setenv("PHOENIX_KEY_DIR", filepath.Join(t.TempDir(), "keys"))
	t.Setenv("PHOENIX_SEAL_KEY", "")
	t.Setenv("PHOENIX_ROLE", "")
	none := ""
	s := &keyServer{agent: "courier", registered: &none}
	useMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/whoami" {
			access := map[string]any{"enabled": true}
			if s.registered != nil {
				access["seal_key_fingerprint"] = fingerprintOf(*s.registered)
			}
			if s.status != 0 {
				w.WriteHeader(s.status)
			}
			json.NewEncoder(w).Encode(map[string]any{"agent": s.agent, "access_requests": access})
			return
		}
		if r.Method == "GET" { // a secret, plain
			json.NewEncoder(w).Encode(map[string]any{"path": "a/b", "value": "plain"})
			return
		}
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		key, _ := body["seal_public_key"].(string)
		s.sent = append(s.sent, body)
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]any{"id": testReqID, "status": "pending", "paths": []string{"infra/a"},
			"next_step": "wait", "new_seal_key_fingerprint": fingerprintOf(key)})
	})
	return s
}

func (s *keyServer) ask(t *testing.T) string {
	t.Helper()
	if err := cmdRequest([]string{"infra/a", "--reason", "backup"}); err != nil {
		t.Fatal(err)
	}
	key, _ := s.sent[len(s.sent)-1]["seal_public_key"].(string)
	return key
}

func TestFirstRequestMakesTheKey(t *testing.T) {
	s := useKeyServer(t)
	pub := s.ask(t)
	file := filepath.Join(os.Getenv("PHOENIX_KEY_DIR"), "courier"+keptKeyEnd)
	fi, err := os.Stat(file)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file: %v %v", fi, err)
	}
	if di, _ := os.Stat(filepath.Dir(file)); di.Mode().Perm() != 0o700 {
		t.Fatalf("key folder is %v", di.Mode())
	}
	priv, err := crypto.LoadSealPrivateKey(file)
	if err != nil {
		t.Fatal("cannot read the key that was kept")
	}
	raw, _ := json.Marshal(s.sent)
	if strings.Contains(string(raw), crypto.EncodeSealKey(priv)) {
		t.Fatal("the private half was sent")
	}
	if pub != publicOf(priv) {
		t.Fatal("did not send the public half of the key that was kept")
	}
	// Asking again, and asking over MCP, bring the same key.
	if again := s.ask(t); again != pub {
		t.Fatal("a second request made another key")
	}
	out, isErr := mcpDispatchTool("phoenix_request_use", json.RawMessage(`{"paths":["infra/a"],"reason":"x"}`), nil)
	if isErr || s.sent[2]["seal_public_key"] != pub || !strings.Contains(out, "a yes registers "+pub) || !strings.Contains(out, file) {
		t.Fatal("mcp did not bring and name the same key")
	}

	// Not used until it is the registered one, then used by itself.
	if k, err := loadSealKeyForRequest(); k != nil || err != nil {
		t.Fatalf("used a key nobody said yes to (%v)", err)
	}
	s.registered = &pub
	if k, err := loadSealKeyForRequest(); err != nil || k == nil || publicOf(k) != pub {
		t.Fatalf("registered key not used: %v", err)
	}
	// The MCP tools go on returning what they did.
	if k, _ := configuredSealKey(); k != nil {
		t.Fatal("mcp would seal values")
	}
	other := publicOf(&[32]byte{7})
	s.registered = &other
	if k, _ := loadSealKeyForRequest(); k != nil {
		t.Fatal("used a key that is not the registered one")
	}
	if got := s.ask(t); got != pub {
		t.Fatal("the server must see the mismatch and refuse")
	}
}

func TestRequestWithoutMakingAKey(t *testing.T) {
	made := func() bool {
		files, _ := filepath.Glob(filepath.Join(os.Getenv("PHOENIX_KEY_DIR"), "*"))
		return len(files) > 0
	}
	t.Run("older server", func(t *testing.T) {
		s := useKeyServer(t)
		s.registered = nil
		if s.ask(t) != "" || made() {
			t.Fatal("made a key the server cannot take")
		}
	})
	t.Run("registered, kept elsewhere", func(t *testing.T) {
		s := useKeyServer(t)
		other := publicOf(&[32]byte{7})
		s.registered = &other
		if s.ask(t) != "" || made() {
			t.Fatal("made a second key")
		}
	})
	t.Run("PHOENIX_SEAL_KEY", func(t *testing.T) {
		s := useKeyServer(t)
		kp, _ := crypto.GenerateSealKeyPair()
		file := filepath.Join(t.TempDir(), "own.key")
		if err := os.WriteFile(file, []byte(crypto.EncodeSealKey(&kp.PrivateKey)), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PHOENIX_SEAL_KEY", file)
		if s.ask(t) != crypto.EncodeSealKey(&kp.PublicKey) || made() {
			t.Fatal("did not bring the key that was set")
		}
		t.Setenv("PHOENIX_SEAL_KEY", file+".missing")
		if err := cmdRequest([]string{"infra/a", "--reason", "x"}); err == nil {
			t.Fatal("asked without the key that was set")
		}
	})
	t.Run("folder cannot be used", func(t *testing.T) {
		s := useKeyServer(t)
		dir := os.Getenv("PHOENIX_KEY_DIR")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		os.Chmod(dir, 0o777) // anybody could put a key there
		if s.ask(t) != "" || made() {
			t.Fatal("kept a key where others can write")
		}
		if err := os.RemoveAll(dir); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dir, nil, 0o600); err != nil { // not a folder at all
			t.Fatal(err)
		}
		out, _ := mcpDispatchTool("phoenix_request_use", json.RawMessage(`{"paths":["infra/a"],"reason":"x"}`), nil)
		if !strings.Contains(out, "PHOENIX_KEY_DIR") {
			t.Fatalf("does not say what to do: %s", out)
		}
	})
}

// Runs at the same time end up with one key, and a file that is there is kept.
func TestMakeKeptKeyOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys", "courier"+keptKeyEnd)
	got := make([]string, 8)
	var wg sync.WaitGroup
	for i := range got {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if k, err := makeKeptKey(path, "test"); err != nil {
				t.Error(err)
			} else {
				got[i] = publicOf(k)
			}
		}()
	}
	wg.Wait()
	for _, k := range got {
		if k != got[0] {
			t.Fatal("two keys")
		}
	}
	if err := os.WriteFile(path, []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := makeKeptKey(path, "test"); err == nil {
		t.Fatal("a damaged key file was replaced")
	}
}

// The agent's name comes from the server and must not choose the folder.
func TestKeptKeyPathStaysInTheFolder(t *testing.T) {
	dir, _ := keyDir()
	for _, name := range []string{"../../x", "a/b", "..", ".hidden", "", "a\x00b", strings.Repeat("n", 300)} {
		if p, err := keptKeyPath(name); err != nil || filepath.Dir(p) != dir || len(filepath.Base(p)) > 120 {
			t.Errorf("%q: %s %v", name, p, err)
		}
	}
	a, _ := keptKeyPath("a/b")
	b, _ := keptKeyPath("a/c")
	// An agent may be called what another one's file is called.
	c, _ := keptKeyPath(strings.TrimSuffix(filepath.Base(a), keptKeyEnd))
	if a == b || a == c || b == c {
		t.Error("two agents share a file")
	}
	// Not on a file system that ignores case either.
	d, _ := keptKeyPath("Agent")
	e, _ := keptKeyPath("agent")
	f, _ := keptKeyPath("AGENT")
	if strings.EqualFold(d, e) || strings.EqualFold(d, f) || strings.EqualFold(e, f) {
		t.Error("two agents share a file when case is ignored")
	}
}

// The CLI approver sees the key and sends back the one it saw.
func TestApproveShowsAndConfirmsTheKey(t *testing.T) {
	rq := pendingRequestJSON("backup")
	rq["new_seal_key"], rq["other_key_refused_at"], rq["other_key_refused_from"] = "PUBKEY", "2026-01-01T10:00:00Z", "10.0.0.66"
	var body map[string]any
	useMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			json.NewEncoder(w).Encode(rq)
			return
		}
		json.NewDecoder(r.Body).Decode(&body)
		json.NewEncoder(w).Encode(map[string]any{"grant_id": "gnt_1"})
	})
	if err := cmdApprove([]string{testReqID, "--yes"}); err != nil || body["seal_public_key"] != "PUBKEY" || body["other_key_seen"] != true {
		t.Fatalf("%v %v", body, err)
	}
	var view accessRequestView
	raw, _ := json.Marshal(rq)
	json.Unmarshal(raw, &view)
	if p := approvalPrompt(view, nil, "", 0); !strings.Contains(p, "New key: PUBKEY") || !strings.Contains(p, "10.0.0.66") {
		t.Fatalf("prompt: %s", p)
	}
}

// Not being able to ask which key is registered is an error. Reading plain
// instead would be a silent downgrade.
func TestFailedLookupIsNotPlain(t *testing.T) {
	s := useKeyServer(t)
	t.Setenv("PHOENIX_KEY_DIR", filepath.Join(t.TempDir(), "keys[agent]")) // not a pattern
	pub := s.ask(t)
	s.registered = &pub
	if k, err := loadSealKeyForRequest(); k == nil || err != nil {
		t.Fatalf("key not found in an oddly named folder: %v", err)
	}
	for _, status := range []int{http.StatusServiceUnavailable, http.StatusUnauthorized, http.StatusInternalServerError} {
		s.status = status
		if err := cmdGet([]string{"a/b"}); err == nil {
			t.Fatalf("read plain after whoami answered %d", status)
		}
	}
	s.status = 0
	s.agent = "" // an answer that does not say who this is
	if err := cmdGet([]string{"a/b"}); err == nil {
		t.Fatal("read plain after an incomplete whoami")
	}
	s.agent = "courier"
	s.status = http.StatusNotFound // a server from before whoami
	if k, err := loadSealKeyForRequest(); k != nil || err != nil {
		t.Fatalf("old server: %v", err)
	}
	// A folder somebody set that cannot be looked into is an error too.
	s.status = 0
	blocked := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocked, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PHOENIX_KEY_DIR", blocked)
	if _, err := loadSealKeyForRequest(); err == nil {
		t.Fatal("an unreadable folder counts as no key")
	}
}

// A key file or folder of another account is refused.
func TestKeptKeyMustBeOurs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys", "courier"+keptKeyEnd)
	if _, err := makeKeptKey(path, "test"); err != nil {
		t.Fatal(err)
	}
	defer func() { trustedOwner = fsutil.TrustedOwner }()
	for _, foreign := range []string{path, filepath.Dir(path)} {
		trustedOwner = func(fi os.FileInfo) bool { return fi.Name() != filepath.Base(foreign) }
		if _, err := loadKeptKey(path, "test"); err == nil || !strings.Contains(err.Error(), "another account") {
			t.Errorf("used a key from another account's %s", filepath.Base(foreign))
		}
	}
	trustedOwner = func(os.FileInfo) bool { return false }
	if _, err := makeKeptKey(filepath.Join(filepath.Dir(path), "harbor"+keptKeyEnd), "harbor"); err == nil {
		t.Error("kept a key in another account's folder")
	}
}

// Before a new key goes out, its folder and every folder above it up to / are
// synced: by the run that made them, by one that came second while the first
// was still busy, and by a retry after a failed sync. A failure anywhere keeps
// the key back and says what to do.
func TestKeyIsDurableBeforeItIsSent(t *testing.T) {
	s := useKeyServer(t)
	root, err := realDir(t.TempDir()) // the real, absolute path is what is synced
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "a", "b")
	t.Setenv("PHOENIX_KEY_DIR", dir)
	defer func() { syncDir = fsutil.SyncDir }()
	var mu sync.Mutex
	var synced []string
	failAt := ""
	syncDir = func(d string) error {
		mu.Lock()
		defer mu.Unlock()
		if d == failAt {
			return os.ErrPermission
		}
		synced = append(synced, d)
		return nil
	}
	all := func() bool {
		for d := dir; ; d = filepath.Dir(d) {
			if !slices.Contains(synced, d) {
				return false
			}
			if d == "/" {
				return true
			}
		}
	}
	for d := dir; ; d = filepath.Dir(d) {
		failAt, synced = d, nil
		os.RemoveAll(filepath.Join(root, "a"))
		out, _ := mcpDispatchTool("phoenix_request_use", json.RawMessage(`{"paths":["infra/a"],"reason":"x"}`), nil)
		if key, _ := s.sent[len(s.sent)-1]["seal_public_key"].(string); key != "" || !strings.Contains(out, "PHOENIX_KEY_DIR") {
			t.Fatalf("%s could not be synced, and the key went out anyway", d)
		}
		if d == "/" {
			break
		}
	}
	failAt, synced = "", nil
	if pub := s.ask(t); pub == "" || !all() { // the file is there already
		t.Fatalf("retry: synced %v", synced)
	}

	// Another run made everything and waits for its last sync.
	path := filepath.Join(dir, "other"+keptKeyEnd)
	entered, release := make(chan bool), make(chan bool)
	var once sync.Once
	syncDir = func(d string) error {
		err := error(nil)
		first := false
		once.Do(func() { first = true })
		if first {
			close(entered)
			<-release
			err = os.ErrInvalid
		}
		mu.Lock()
		defer mu.Unlock()
		synced = append(synced, d)
		return err
	}
	done := make(chan error)
	go func() {
		_, err := ensureKeptKey(path, "test")
		done <- err
	}()
	<-entered
	mu.Lock()
	synced = nil
	mu.Unlock()
	if _, err := ensureKeptKey(path, "test"); err != nil || !all() {
		t.Errorf("second run: %v, synced %v", err, synced)
	}
	close(release)
	if <-done == nil {
		t.Error("first run hid its failed sync")
	}
}

// A link in the key's path, to the folder or to the file, does not let a key go
// out while the folder that really holds it cannot be synced.
func TestKeyBehindALinkIsDurableToo(t *testing.T) {
	s := useKeyServer(t)
	base, err := realDir(t.TempDir()) // absolute: the links below are made from it
	if err != nil {
		t.Fatal(err)
	}
	os.Chmod(base, 0o700)
	closed := filepath.Join(base, "search-only")
	if err := os.Mkdir(closed, 0o700); err != nil {
		t.Fatal(err)
	}
	physical := filepath.Join(closed, "keys")
	t.Setenv("PHOENIX_KEY_DIR", physical)
	if s.ask(t) == "" { // made while everything can be synced
		t.Fatal("no key")
	}
	physicalKey, _ := keptKeyPath(s.agent)
	if err := os.Chmod(closed, 0o300); err != nil { // can no longer be opened, so not synced
		t.Fatal(err)
	}
	defer os.Chmod(closed, 0o700)
	if os.Geteuid() == 0 {
		t.Skip("root opens anything")
	}
	alias := filepath.Join(base, "alias")
	if err := os.Symlink(physical, alias); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PHOENIX_KEY_DIR", alias)
	if s.ask(t) != "" {
		t.Error("a folder link sent the key")
	}
	linked := filepath.Join(base, "file-link")
	if err := os.Mkdir(linked, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PHOENIX_KEY_DIR", linked)
	aliasKey, _ := keptKeyPath(s.agent)
	if err := os.Symlink(physicalKey, aliasKey); err != nil {
		t.Fatal(err)
	}
	if s.ask(t) != "" {
		t.Error("a file link sent the key")
	}
	// A relative key folder below a working folder reached through a link.
	os.Remove(aliasKey)
	t.Chdir(alias)
	t.Setenv("PWD", alias)
	t.Setenv("PHOENIX_KEY_DIR", "more")
	if s.ask(t) != "" {
		t.Error("a relative path below a link sent the key")
	}
}

// A link put at the name just before it is opened is refused when it is opened,
// and a dangling link in a refused folder is not taken for no key at all.
func TestKeptKeyLinkAtOpenTime(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	path := filepath.Join(dir, "courier"+keptKeyEnd)
	if _, err := makeKeptKey(path, "courier"); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, filepath.Join(dir, "moved")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("moved", path); err != nil { // a valid key behind it
		t.Fatal(err)
	}
	// The kernel refused it on open, not a check made before.
	if _, err := loadKeptKey(path, "courier"); !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("got %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("gone", path); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o770); err != nil {
		t.Fatal(err)
	}
	_, err := loadKeptKey(path, "courier")
	if err == nil || errors.Is(err, crypto.ErrSealKeyFileNotFound) || !strings.Contains(err.Error(), "others can write") {
		t.Fatalf("a dangling link in a refused folder: %v", err)
	}
}

// A link at a registered key's name is refused too, on every path that reads it.
func TestRegisteredKeyFileIsNoLink(t *testing.T) {
	s := useKeyServer(t)
	pub := s.ask(t)
	s.registered = &pub
	path, _ := keptKeyPath(s.agent)
	moved := filepath.Join(filepath.Dir(path), "moved")
	if err := os.Rename(path, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("moved", path); err != nil {
		t.Fatal(err)
	}
	if k, err := loadSealKeyForRequest(); k != nil || err == nil || !strings.Contains(err.Error(), "link") {
		t.Fatalf("read through a link: %v", err)
	}
	out, _ := mcpDispatchTool("phoenix_request_use", json.RawMessage(`{"paths":["infra/a"],"reason":"x"}`), nil)
	if !strings.Contains(out, "is a link") {
		t.Fatal("a registered request took a link")
	}
}

// "../keys" below a working folder reached through a link is beside the real
// folder, where the system makes it, and the key is kept and found there.
func TestRelativeKeyFolderUpFromALink(t *testing.T) {
	s := useKeyServer(t)
	base, _ := realDir(t.TempDir())
	work := filepath.Join(base, "store", "work")
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(base, "alias")
	if err := os.Symlink(work, alias); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(base, "kept"), 0o700); err != nil { // the twin a lexical ".." would pick
		t.Fatal(err)
	}
	t.Chdir(alias)
	t.Setenv("PWD", alias)
	t.Setenv("PHOENIX_KEY_DIR", "../kept")
	pub := s.ask(t)
	if pub == "" {
		t.Fatal("no key")
	}
	if files, _ := os.ReadDir(filepath.Join(base, "kept")); len(files) != 0 {
		t.Fatal("kept the key beside the link")
	}
	s.registered = &pub
	if k, err := loadSealKeyForRequest(); err != nil || k == nil || publicOf(k) != pub {
		t.Fatalf("not found again: %v", err)
	}
}

// The per-role key file is the role's, in the format keypair generate writes.
// A kept agent key at that path, which PHOENIX_KEY_DIR can make happen, is not.
func TestRoleKeyIsNeverAKeptKey(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("PHOENIX_SEAL_KEY", "")
	t.Setenv("PHOENIX_KEY_DIR", filepath.Join(home, ".phoenix"))
	kept, err := keptKeyPath("session-seal-worker")
	if err != nil || kept != filepath.Join(home, ".phoenix", "session-seal-worker-seal.key") {
		t.Fatalf("%s %v", kept, err)
	}
	if _, err := makeKeptKey(kept, "session-seal-worker"); err != nil {
		t.Fatal(err)
	}
	if priv, pub, err := ensureSealKey("worker-seal"); err == nil && (priv != nil || pub != "") {
		t.Fatal("the role took an agent's kept key")
	}
	t.Setenv("PHOENIX_SEAL_KEY", kept) // chosen on purpose: fine
	if priv, _, err := ensureSealKey("worker-seal"); err != nil || priv == nil {
		t.Fatalf("PHOENIX_SEAL_KEY: %v", err)
	}
}

// Through the local service the advice is about the identity's key, and asks
// nothing of the server.
func TestMissingKeyHintInSocketMode(t *testing.T) {
	t.Setenv("PHOENIX_SEAL_KEY", "")
	t.Setenv("PHOENIX_ROLE", "worker")
	asked := false
	useMockServer(t, func(w http.ResponseWriter, r *http.Request) { asked = true })
	socketChoice.Lock()
	socketChoice.path = "/run/phoenix/test.sock"
	socketChoice.Unlock()
	defer func() { socketChoice.Lock(); socketChoice.path = ""; socketChoice.Unlock() }()
	if hint := missingKeyHint(context.Background()); !strings.Contains(hint, "local Phoenix service") || asked {
		t.Fatalf("hint %q, asked the server: %v", hint, asked)
	}
}

// Only a file the CLI kept for this very agent is used. A key somebody saved at
// that path in the plain format, or another agent's, is refused, and nothing
// is sent with the request. PHOENIX_SEAL_KEY reads both formats.
func TestKeptKeyNamesItsAgent(t *testing.T) {
	s := useKeyServer(t)
	path, _ := keptKeyPath("courier")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	kp, _ := crypto.GenerateSealKeyPair()
	for _, content := range [][]byte{
		[]byte(crypto.EncodeSealKey(&kp.PrivateKey)),    // as keypair generate --output writes it
		crypto.KeptKeyFile("Courier", &kp.PrivateKey),   // another agent's
		crypto.KeptKeyFile("courier\n", &kp.PrivateKey), // close is not the same
	} {
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		if s.ask(t) != "" {
			t.Fatal("brought a key that is not this agent's kept key")
		}
		if _, err := loadKeptKey(path, "courier"); err == nil {
			t.Fatal("loaded it")
		}
	}
	// Registered already: the advice is about this agent's own file, not a new folder.
	registered := publicOf(&[32]byte{9})
	s.registered = &registered
	out, _ := mcpDispatchTool("phoenix_request_use", json.RawMessage(`{"paths":["infra/a"],"reason":"x"}`), nil)
	if !strings.Contains(out, "PHOENIX_SEAL_KEY") || strings.Contains(out, "PHOENIX_KEY_DIR") {
		t.Fatal("wrong advice for a registered agent")
	}
	none := ""
	s.registered = &none
	out, _ = mcpDispatchTool("phoenix_request_use", json.RawMessage(`{"paths":["infra/a"],"reason":"x"}`), nil)
	if !strings.Contains(out, "PHOENIX_KEY_DIR") {
		t.Fatal("wrong advice for a first key")
	}
	os.Remove(path)
	pub := s.ask(t)
	if pub == "" {
		t.Fatal("made no key")
	}
	t.Setenv("PHOENIX_SEAL_KEY", path)
	if k, err := loadSealKey(); err != nil || publicOf(k) != pub {
		t.Fatalf("PHOENIX_SEAL_KEY on a kept file: %v", err)
	}
}

// No kept key is a file keypair generate writes, or another agent's, also where
// file names ignore case.
func TestKeptKeyNamesMeetNoOthers(t *testing.T) {
	names := []string{"agent", "Agent", "AGENT", "agent.seal", "agent-seal", "agent-seal.key", "agent.seal.key", "a/b", "+x", ""}
	seen := map[string]string{}
	for _, n := range names {
		p, err := keptKeyPath(n)
		if err != nil {
			t.Fatal(err)
		}
		base := strings.ToLower(filepath.Base(p))
		if other, dup := seen[base]; dup {
			t.Errorf("%q and %q share %s", n, other, base)
		}
		seen[base] = n
		for _, g := range names {
			if strings.EqualFold(base, g+".seal.key") {
				t.Errorf("%q gets the file of keypair generate %q", n, g)
			}
		}
	}
}

// What is checked is what is read: a file put in its place after the folder was
// checked is refused by its own owner.
func TestKeptKeyCheckedOnTheOpenFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys", "courier"+keptKeyEnd)
	if _, err := makeKeptKey(path, "test"); err != nil {
		t.Fatal(err)
	}
	defer func() { trustedOwner = fsutil.TrustedOwner }()
	var foreign os.FileInfo
	trustedOwner = func(fi os.FileInfo) bool {
		if fi.IsDir() { // the moment after the folder passed
			kp, _ := crypto.GenerateSealKeyPair()
			os.Remove(path)
			if err := os.WriteFile(path, []byte(crypto.EncodeSealKey(&kp.PrivateKey)), 0o600); err != nil {
				t.Error(err)
			}
			foreign, _ = os.Stat(path)
			return true
		}
		return !os.SameFile(fi, foreign)
	}
	if _, err := loadKeptKey(path, "test"); err == nil {
		t.Fatal("read a file other than the one checked")
	}
}

// export opens sealed values like get does, in both formats, and an answer
// without one is an error, never an empty value.
func TestExportOpensSealedValues(t *testing.T) {
	kp, _ := crypto.GenerateSealKeyPair()
	file := filepath.Join(t.TempDir(), "k")
	if err := os.WriteFile(file, []byte(crypto.EncodeSealKey(&kp.PrivateKey)), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PHOENIX_SEAL_KEY", file)
	t.Setenv("PHOENIX_ROLE", "")
	empty := false
	useMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/"):
			json.NewEncoder(w).Encode(map[string]any{"paths": []string{"app/api-key"}})
		case empty:
			json.NewEncoder(w).Encode(map[string]any{"path": "app/api-key"})
		default:
			env, _ := crypto.SealValue("app/api-key", "", "fake-export", &kp.PublicKey)
			json.NewEncoder(w).Encode(map[string]any{"path": "app/api-key", "sealed_value": env})
		}
	})
	for format, want := range map[string]string{"env": "API_KEY=fake-export\n", "json": `{"API_KEY": "fake-export"}` + "\n"} {
		out := captureStdout(t, func() {
			if err := cmdExport([]string{"app/", "--format", format}); err != nil {
				t.Error(err)
			}
		})
		if out != want {
			t.Errorf("%s: wrong output", format)
		}
	}
	empty = true
	for _, key := range []string{file, ""} {
		t.Setenv("PHOENIX_SEAL_KEY", key)
		if err := cmdExport([]string{"app/"}); err == nil {
			t.Error("exported a value that was not there")
		}
	}
}
