package main

import (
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

// TestMain keeps every test away from the keys of whoever runs them.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "phoenix-keys-")
	if err != nil {
		panic(err)
	}
	os.Setenv("PHOENIX_KEY_DIR", filepath.Join(dir, "keys"))
	os.Unsetenv("PHOENIX_SEAL_KEY")
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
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
	file := filepath.Join(os.Getenv("PHOENIX_KEY_DIR"), "courier.seal.key")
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
	path := filepath.Join(t.TempDir(), "keys", "courier.seal.key")
	got := make([]string, 8)
	var wg sync.WaitGroup
	for i := range got {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if k, err := makeKeptKey(path); err != nil {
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
	if _, err := makeKeptKey(path); err == nil {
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
	c, _ := keptKeyPath(strings.TrimSuffix(filepath.Base(a), ".seal.key"))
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
	path := filepath.Join(t.TempDir(), "keys", "courier.seal.key")
	if _, err := makeKeptKey(path); err != nil {
		t.Fatal(err)
	}
	defer func() { trustedOwner = fsutil.TrustedOwner }()
	for _, foreign := range []string{path, filepath.Dir(path)} {
		trustedOwner = func(fi os.FileInfo) bool { return fi.Name() != filepath.Base(foreign) }
		if _, err := loadKeptKey(path); err == nil || !strings.Contains(err.Error(), "another account") {
			t.Errorf("used a key from another account's %s", filepath.Base(foreign))
		}
	}
	trustedOwner = func(os.FileInfo) bool { return false }
	if _, err := makeKeptKey(filepath.Join(filepath.Dir(path), "harbor.seal.key")); err == nil {
		t.Error("kept a key in another account's folder")
	}
}

// The key's folder and every one above it that may be new are synced before the
// public half is sent: by the run that made them, by one that came second and by
// a retry after a failed sync.
func TestKeyIsDurableBeforeItIsSent(t *testing.T) {
	s := useKeyServer(t)
	root := t.TempDir()
	dir := filepath.Join(root, "a", "b")
	t.Setenv("PHOENIX_KEY_DIR", dir)
	defer func() { syncDir = fsutil.SyncDir }()
	var mu sync.Mutex
	var synced []string
	var fail bool
	syncDir = func(d string) error {
		mu.Lock()
		defer mu.Unlock()
		if fail && d == root {
			return os.ErrInvalid
		}
		synced = append(synced, d)
		return nil
	}
	all := func() bool {
		return slices.Contains(synced, dir) && slices.Contains(synced, filepath.Join(root, "a")) && slices.Contains(synced, root)
	}
	fail = true
	if s.ask(t) != "" {
		t.Fatal("sent a key that may be lost")
	}
	fail, synced = false, nil
	if pub := s.ask(t); pub == "" || !all() { // the file is there already
		t.Fatalf("retry: synced %v", synced)
	}

	// Another run made everything and waits for its last sync.
	path := filepath.Join(dir, "other.seal.key")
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
		_, err := ensureKeptKey(path)
		done <- err
	}()
	<-entered
	synced = nil
	if _, err := ensureKeptKey(path); err != nil || !all() {
		t.Errorf("second run: %v, synced %v", err, synced)
	}
	close(release)
	if <-done == nil {
		t.Error("first run hid its failed sync")
	}
}

// A folder that this account could have made something in must be synced, or the
// key is not sent. One it can neither open nor write to does not matter.
func TestFailedFolderSyncKeepsTheKeyBack(t *testing.T) {
	defer func() { syncDir = fsutil.SyncDir }()
	root := t.TempDir()
	os.Chmod(root, 0o300) // ours, and only we can write to it
	defer os.Chmod(root, 0o700)
	path := filepath.Join(root, "a", "agent.seal.key")
	defer func() { cannotCreateIn = fsutil.CannotCreateIn }()
	cannotCreateIn = func(d string) bool { return d == root } // now; it may have been made before
	for _, err := range []error{os.ErrPermission, syscall.EINVAL, errors.ErrUnsupported} {
		syncDir = func(d string) error {
			if d == root { // ours
				return err
			}
			return nil
		}
		if _, got := ensureKeptKey(path); !errors.Is(got, err) {
			t.Errorf("%v: %v", err, got)
		}
	}
	cannotCreateIn = fsutil.CannotCreateIn
	// The first folder that is not ours (/tmp, or whatever holds it) is the last.
	last := ""
	syncDir = func(d string) error {
		last = d
		return nil
	}
	if _, err := ensureKeptKey(path); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(last)
	if err != nil || (fsutil.Owned(fi) && last != "/") {
		t.Fatalf("stopped at %s", last)
	}
	// It may be skipped only when nothing could be made in it.
	syncDir = func(d string) error {
		if d == last {
			return os.ErrPermission
		}
		return nil
	}
	for _, cannot := range []bool{true, false} {
		cannotCreateIn = func(d string) bool { return cannot && d == last }
		if _, err := ensureKeptKey(path); (err == nil) != (cannot && !fsutil.Owned(fi)) {
			t.Errorf("cannot create in %s: %v, got %v", last, cannot, err)
		}
	}
}

// Where file names ignore case, opening agent.seal.key opens Agent.seal.key. That
// is another agent's key, also when it turned up a moment ago.
func TestKeyFileOfAnotherSpelling(t *testing.T) {
	defer func() { readDir = os.ReadDir }()
	dir := t.TempDir()
	os.Chmod(dir, 0o700)
	path := filepath.Join(dir, "agent.seal.key")
	if _, err := makeKeptKey(path); err != nil {
		t.Fatal(err)
	}
	// As such a folder lists the file that was just opened.
	other := t.TempDir()
	if err := os.WriteFile(filepath.Join(other, "Agent.seal.key"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	readDir = func(string) ([]os.DirEntry, error) { return os.ReadDir(other) }
	if _, err := loadKeptKey(path); err == nil || !strings.Contains(err.Error(), "spelled differently") {
		t.Fatalf("took another agent's key file: %v", err)
	}
	// The right name turns up after another file was opened under it.
	readDir = func(d string) ([]os.DirEntry, error) {
		kp, _ := crypto.GenerateSealKeyPair()
		os.Rename(path, path+".moved")
		if err := os.WriteFile(path, []byte(crypto.EncodeSealKey(&kp.PrivateKey)), 0o600); err != nil {
			t.Error(err)
		}
		return os.ReadDir(d)
	}
	if _, err := loadKeptKey(path); err == nil {
		t.Fatal("read a file that is not the one listed")
	}
	readDir = os.ReadDir
	if _, err := loadKeptKey(path); err != nil {
		t.Fatal(err)
	}
}

// What is checked is what is read: a file put in its place after the folder was
// checked is refused by its own owner.
func TestKeptKeyCheckedOnTheOpenFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys", "courier.seal.key")
	if _, err := makeKeptKey(path); err != nil {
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
	if _, err := loadKeptKey(path); err == nil {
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
