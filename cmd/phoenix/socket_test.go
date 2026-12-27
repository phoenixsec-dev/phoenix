package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// TestMain lets a test run this program for real: the test binary, told to. The
// name must not start with PHOENIX_, which exec takes from its child.
func TestMain(m *testing.M) {
	if os.Getenv("RUN_PHOENIX_CLI") == "1" {
		os.Args[0] = "phoenix"
		main()
		os.Exit(0)
	}
	cleanup := useTestKeyDir()
	code := m.Run()
	cleanup()
	os.Exit(code)
}

// ran is how a run of the program ended.
type ran struct {
	exit        int
	out, errOut string
	took        time.Duration
}

// runCLI runs the program with this environment and no other PHOENIX_ setting.
func runCLI(t *testing.T, env []string, args ...string) ran {
	t.Helper()
	c := exec.Command(os.Args[0], args...)
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, "PHOENIX_") && !strings.HasPrefix(e, "HOME=") {
			c.Env = append(c.Env, e)
		}
	}
	c.Env = append(c.Env, "RUN_PHOENIX_CLI=1", "HOME="+t.TempDir())
	c.Env = append(c.Env, env...)
	var out, errOut bytes.Buffer
	c.Stdout, c.Stderr = &out, &errOut
	start := time.Now()
	err := c.Run()
	if c.ProcessState == nil {
		t.Fatal(err)
	}
	return ran{c.ProcessState.ExitCode(), out.String(), errOut.String(), time.Since(start)}
}

// fakeService is a local service: it records requests and answers with the next
// handler, or the last one again.
type fakeService struct {
	path string
	l    net.Listener
	mu   sync.Mutex
	reqs []*http.Request
	next []http.HandlerFunc
}

// newService listens on a short path, since a socket path has little room.
func newService(t *testing.T, answers ...http.HandlerFunc) *fakeService {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "phxc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	f := &fakeService{path: filepath.Join(dir, "s"), next: answers}
	f.listen(t)
	return f
}

func (f *fakeService) listen(t *testing.T) {
	os.Remove(f.path)
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: f.path, Net: "unix"})
	if err != nil {
		t.Error(err)
		return
	}
	l.SetUnlinkOnClose(false)
	f.l = l
	srv := &http.Server{Handler: f, ErrorLog: log.New(io.Discard, "", 0)}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
}

func (f *fakeService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(bytes.NewReader(body))
	f.mu.Lock()
	f.reqs = append(f.reqs, r)
	h := f.next[0]
	if len(f.next) > 1 {
		f.next = f.next[1:]
	}
	f.mu.Unlock()
	h(w, r)
}

// seen returns the requests so far.
func (f *fakeService) seen() []*http.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.reqs)
}

// says is a refusal as the local service writes it.
func says(status int, code, text string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(map[string]string{"error": "request_failed", "code": code, "detail": text, "next_step": "ask_user"})
	}
}

// resolves answers a resolve with one harmless value.
func resolves(w http.ResponseWriter, _ *http.Request) {
	io.WriteString(w, `{"values":{"phoenix://app/x":"dummy"}}`)
}

// drops ends the connection half-way through an answer.
func drops(w http.ResponseWriter, _ *http.Request) {
	c, _, _ := w.(http.Hijacker).Hijack()
	io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{")
	c.Close()
}

// execX runs one reference through exec, checking the value without showing it.
var execX = []string{"exec", "--env", "X=phoenix://app/x", "--", "sh", "-c", `test "$X" = dummy`}

const bare = "no auth configured: set PHOENIX_TOKEN (and optionally PHOENIX_ROLE)\n  next: " + noLoginHint

// T-C-1: which mode a run is in.
func TestAuthMode(t *testing.T) {
	f := newService(t, resolves)
	none := f.path + ".none"
	file := f.path + ".file"
	os.WriteFile(file, nil, 0600)
	oldToken := token
	t.Cleanup(func() { token, socketChoice.path = oldToken, "" })
	for _, auth := range []string{"", "socket", "token", "junk"} {
		for _, tok := range []string{"", "t"} {
			for _, role := range []string{"", "r"} {
				for _, sock := range []string{f.path, none, file} {
					t.Setenv("PHOENIX_AUTH", auth)
					t.Setenv("PHOENIX_TOKEN", tok)
					t.Setenv("PHOENIX_ROLE", role)
					t.Setenv("PHOENIX_SOCKET", sock)
					token, socketChoice.path = tok, ""
					want := ""
					if auth == "socket" || auth == "" && tok == "" && role == "" && sock == f.path {
						want = sock
					}
					got, err := authMode()
					if got != want || (err != nil) != (auth == "junk") {
						t.Errorf("auth %q token %v role %v socket %q: %q %v", auth, tok != "", role != "", filepath.Ext(sock), got, err)
					}
				}
			}
		}
	}
	// A run that began with a socket stays with it.
	t.Setenv("PHOENIX_AUTH", "")
	t.Setenv("PHOENIX_SOCKET", f.path)
	token, socketChoice.path = "", ""
	os.Unsetenv("PHOENIX_TOKEN")
	os.Unsetenv("PHOENIX_ROLE")
	if !usesSocket() {
		t.Fatal("no socket")
	}
	t.Setenv("PHOENIX_SOCKET", none)
	if !usesSocket() {
		t.Error("it went looking for a token")
	}

	for _, args := range [][]string{execX, {"whoami"}, {"get", "app/x"}, {"pending"}} {
		r := runCLI(t, []string{"PHOENIX_AUTH=junk", "PHOENIX_SOCKET=" + f.path}, args...)
		if r.exit != 2 || r.errOut != "error: PHOENIX_AUTH must be socket or token\n" {
			t.Errorf("junk, %s: exit %d %q", args[0], r.exit, r.errOut)
		}
	}
	if n := len(f.seen()); n != 0 {
		t.Errorf("%d requests", n)
	}
}

// T-C-2: without a token, a role or a socket nothing is different.
func TestNoAuth(t *testing.T) {
	env := []string{"PHOENIX_SOCKET=/nonexistent/s"}
	policy := filepath.Join(t.TempDir(), "p.json")
	os.WriteFile(policy, []byte(`{"attestation":{}}`), 0600)
	for _, args := range [][]string{{"version"}, {"help"}, {"policy", "show", "app/x", "--file", policy}, {"policy", "test", "-a", "app", "-i", "192.0.2.1", "app/x"}} {
		for _, auth := range []string{"", "socket", "junk"} { // none of them asks
			if r := runCLI(t, append(env, "PHOENIX_POLICY="+policy, "PHOENIX_AUTH="+auth), args...); r.exit != 0 {
				t.Errorf("%v %q: exit %d %q", args, auth, r.exit, r.errOut)
			}
		}
	}
	for _, auth := range []string{"", "token"} {
		if r := runCLI(t, append(env, "PHOENIX_AUTH="+auth), execX...); r.exit != 1 || r.errOut != "error: "+bare+"\n" {
			t.Errorf("%q: exit %d %q", auth, r.exit, r.errOut)
		}
	}
}

// T-C-3, T-C-4, T-C-4b: a token, a role and their settings change nothing over a
// socket, and none of it is sent or read.
func TestSocketSendsNoCredential(t *testing.T) {
	var tokenHits int
	ts := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { tokenHits++ }))
	defer ts.Close()
	denied := func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"values":{},"errors":{"phoenix://app/x":"denied"},"error_codes":{"phoenix://app/x":{"code":"ACL_DENIED"}}}`)
	}
	for name, c := range map[string]struct {
		h    http.HandlerFunc
		exit int
	}{"good": {resolves, 0}, "denied": {denied, 1}} {
		f := newService(t, c.h)
		home := t.TempDir()
		os.MkdirAll(filepath.Join(home, ".phoenix"), 0700)
		os.WriteFile(filepath.Join(home, ".phoenix", "session-seal-worker.key"), []byte("not a key"), 0600)
		r := runCLI(t, []string{"HOME=" + home, "PHOENIX_AUTH=socket", "PHOENIX_SOCKET=" + f.path, "PHOENIX_TOKEN=fake-token", "PHOENIX_ROLE=worker",
			"PHOENIX_CA_CERT=/nonexistent/ca.pem", "PHOENIX_CLIENT_CERT=/nonexistent/c.pem", "PHOENIX_SERVER=" + ts.URL}, execX...)
		if r.exit != c.exit || strings.Contains(r.errOut, "warning") || strings.Contains(r.errOut, "key") || c.exit == 0 && r.errOut != "" {
			t.Errorf("%s: exit %d %q", name, r.exit, r.errOut)
		}
		reqs := f.seen()
		if len(reqs) != 1 {
			t.Fatalf("%s: %d requests", name, len(reqs))
		}
		want := []string{"Content-Length", "Content-Type", "User-Agent"}
		var got []string
		for h := range reqs[0].Header {
			got = append(got, h)
		}
		slices.Sort(got)
		if reqs[0].RequestURI != "/v1/resolve" || reqs[0].Method != "POST" || !slices.Equal(slices.DeleteFunc(got, func(h string) bool { return h == "Connection" || h == "Accept-Encoding" }), want) {
			t.Errorf("%s: %s %s with %v", name, reqs[0].Method, reqs[0].RequestURI, got)
		}
		if entries, _ := os.ReadDir(filepath.Join(home, ".phoenix")); len(entries) != 1 {
			t.Errorf("%s: something was written to the home folder", name)
		}
	}
	if tokenHits != 0 {
		t.Error("the server was asked directly")
	}
	// Only PHOENIX_SEAL_KEY is used for sealing.
	f := newService(t, resolves)
	if r := runCLI(t, []string{"PHOENIX_SOCKET=" + f.path, "PHOENIX_SEAL_KEY=/nonexistent/k"}, execX...); r.exit != 1 || !strings.Contains(r.errOut, "seal key") || len(f.seen()) != 0 {
		t.Errorf("seal key: exit %d %q", r.exit, r.errOut)
	}
}

// T-C-4: the plaintext warning belongs to the server's address, not to a socket.
func TestNoPlaintextWarning(t *testing.T) {
	f := newService(t, resolves)
	env := []string{"PHOENIX_SERVER=http://phoenix.example:9090", "PHOENIX_SOCKET=" + f.path}
	if r := runCLI(t, env, execX...); r.exit != 0 || r.errOut != "" {
		t.Errorf("exit %d %q", r.exit, r.errOut)
	}
	if r := runCLI(t, append(env, "PHOENIX_AUTH=token"), execX...); !strings.Contains(r.errOut, "phoenix.example") {
		t.Error("a token run is not warned")
	}
}

// T-C-5: every command that needs a token says so and sends nothing. The list is
// all commands there are, so a new one is refused too.
func TestSocketRefusesCommands(t *testing.T) {
	f := newService(t, resolves)
	works := []string{"list", "info", "request", "request status", "grants", "grants revoke", "exec", "resolve", "verify", "openclaw-exec-provider", "whoami", "skill", "version", "help", "policy show", "policy test", "emergency get"}
	parents := []string{"agent", "policy", "emergency", "sessions", "keypair", "machine"}
	env := filepath.Join(t.TempDir(), "x.env")
	os.WriteFile(env, []byte("A=b\n"), 0600)
	rq := "req_" + strings.Repeat("a1", 16)
	args := map[string]string{
		"get": "app/x", "generate": "app/x", "set": "app/x --value-stdin", "delete": "app/x", "describe": "app/x -d y", "export": "app/ -f env", "import": env + " -p app/",
		"agent create": "x --no-token --acl app/*:list", "agent set": "x --who y", "agent show": "x", "agent delete": "x", "agent set-token": "x --token-stdin", "agent remove-token": "x",
		"machine add": "nas", "machine confirm": "nas e-f", "machine remove": "nas", "machine addresses": "nas any", "machine allow": "nas --socket a --as b", "machine disallow": "nas --socket a",
		"machine recognize": "nas --login dev --as b", "machine forget": "nas --rule 0a0b0c0d",
		"sessions info": "x", "sessions revoke": "x", "keypair generate": "x", "keypair show": "x",
		"approve": rq + " --yes", "deny": rq, "ssh": "nas",
		"agent permissions": "x add app/*:list", "policy set": "app/* --require-sealed", "policy remove": "app/*", "policy add-source-ip": "app/* 192.0.2.1",
		"changes status": "chr_x", "changes undo": "chg_x", "reload": "acl",
	}
	n := 0
	for _, name := range append(allCommands, "agent set", "agent show") {
		if slices.Contains(works, name) || slices.Contains(parents, name) || strings.HasPrefix(name, "-") {
			continue
		}
		n++
		argv := append(strings.Fields(name), strings.Fields(args[name])...)
		want := "error: `phoenix " + name + "` is not available through the local Phoenix service yet. Use a secret with `phoenix exec`; for anything else ask the user or Phoenix operator.\n"
		for _, env := range [][]string{{"PHOENIX_AUTH=socket", "PHOENIX_TOKEN=phxs_fake"}, {"PHOENIX_AUTH=socket", "PHOENIX_TOKEN=fake-token"}, {}} {
			if r := runCLI(t, append(env, "PHOENIX_SOCKET="+f.path), argv...); r.exit != 2 || r.errOut != want || r.out != "" {
				t.Errorf("%s: exit %d %q %q", name, r.exit, r.errOut, r.out)
			}
		}
	}
	// policy show works through a socket only with --file; live it needs a token.
	if r := runCLI(t, []string{"PHOENIX_SOCKET=" + f.path}, "policy", "show", "app/x"); r.exit != 2 ||
		r.errOut != "error: `phoenix policy show` is not available through the local Phoenix service yet. Use a secret with `phoenix exec`; for anything else ask the user or Phoenix operator.\n" {
		t.Errorf("live policy show through a socket: exit %d %q", r.exit, r.errOut)
	}
	for _, args := range [][]string{{"ssh"}, {"ssh", "--list"}} {
		for _, tok := range []string{"", "fake-token", "phxs_fake"} {
			r := runCLI(t, []string{"PHOENIX_AUTH=socket", "PHOENIX_SOCKET=/nonexistent/s", "PHOENIX_TOKEN=" + tok}, args...)
			if r.exit != 2 || !strings.Contains(r.errOut, "`phoenix ssh` is not available through") {
				t.Errorf("%v: exit %d %q", args, r.exit, r.errOut)
			}
		}
	}
	if n < 30 || len(f.seen()) != 0 {
		t.Errorf("%d commands, %d requests", n, len(f.seen()))
	}
	// And each command there is was in one list or the other.
	for name := range cmdSpecs {
		if !slices.Contains(allCommands, name) && !slices.Contains(parents, name) && name != "agent set" && name != "agent show" {
			t.Errorf("%s is not covered", name)
		}
	}
}

const notThere = "error: Phoenix's local service isn't answering on this machine ("

// A command deadline that wins just before a dial means nothing was sent.
func TestSocketDeadlineBeforeDial(t *testing.T) {
	f := newService(t, resolves)
	ctx, cancel := context.WithDeadline(context.Background(), time.Time{})
	defer cancel()
	_, err := sendOverSocket(ctx, f.path, "POST", "/v1/resolve", nil, true, nil)
	var cli *cliError
	if !errors.As(err, &cli) || cli.exit != 69 || !strings.Contains(cli.text, "Nothing was sent.") || len(f.seen()) != 0 {
		t.Fatalf("deadline before dial: %v, %d requests", err, len(f.seen()))
	}
}

// A sandbox around the CLI is not the service being down, and is never something
// to be turned off or got around.
func TestSocketNotPermitted(t *testing.T) {
	for _, call := range []string{"socket", "connect"} { // sandboxes stop either one
		err := notDialed("/run/x.sock", &net.OpError{Op: "dial", Net: "unix", Err: os.NewSyscallError(call, syscall.EPERM)})
		var cli *cliError
		if !errors.As(err, &cli) || cli.exit != 69 || strings.Contains(cli.text, "isn't answering") ||
			!strings.Contains(cli.text, "(/run/x.sock: operation not permitted). Most likely it runs in a sandbox") || !strings.Contains(cli.text, "Nothing was sent.\n  next: tell the user") {
			t.Errorf("%s: %v", call, err)
		}
	}
	// The section it sends people to is there.
	if !strings.Contains(sandboxHint, "docs/local-service.md, \"Inside a coding agent's sandbox\"") ||
		!strings.Contains(readDoc(t, "../../docs/local-service.md"), "\n### Inside a coding agent's sandbox\n") {
		t.Error("the section on sandboxes has another name")
	}
	// File permissions are another matter.
	err := notDialed("/run/x.sock", &net.OpError{Op: "dial", Net: "unix", Err: os.NewSyscallError("connect", syscall.EACCES)})
	if want := "Phoenix's local service isn't answering on this machine (/run/x.sock: permission denied). Nothing was sent."; err.Error() != want {
		t.Errorf("no permission: %v", err)
	}
}

// T-C-6: waiting for the service.
func TestSocketWait(t *testing.T) {
	stopped := func() *fakeService {
		f := newService(t, resolves)
		f.l.Close()
		return f
	}
	f := stopped()
	go func() { time.Sleep(time.Second); f.listen(t) }()
	if r := runCLI(t, []string{"PHOENIX_SOCKET=" + f.path}, execX...); r.exit != 0 || r.took < 900*time.Millisecond {
		t.Errorf("started later: exit %d after %v %q", r.exit, r.took, r.errOut)
	}
	for name, c := range map[string]struct {
		path, wait string
		args       []string
		min, max   time.Duration
	}{
		"no waiting":   {stopped().path, "0", execX, 0, 900 * time.Millisecond},
		"whole budget": {stopped().path, "1", execX, 700 * time.Millisecond, 2 * time.Second},
		"whoami":       {stopped().path, "0", []string{"whoami"}, 0, 900 * time.Millisecond},
		"own timeout":  {stopped().path, "30", append([]string{"exec", "--timeout", "1s"}, execX[1:]...), 700 * time.Millisecond, 2 * time.Second},
		"no socket":    {"/nonexistent/s", "30", execX, 0, 900 * time.Millisecond},
		"not a socket": {"/dev/null", "1", execX, 0, 2 * time.Second},
		"default wait": {"/nonexistent/s", "", []string{"resolve", "phoenix://app/x"}, 0, 900 * time.Millisecond},
	} {
		r := runCLI(t, []string{"PHOENIX_AUTH=socket", "PHOENIX_SOCKET=" + c.path, "PHOENIX_SOCKET_WAIT=" + c.wait}, c.args...)
		if r.exit != 69 || !strings.HasPrefix(r.errOut, notThere+c.path+": ") || !strings.HasSuffix(r.errOut, "). Nothing was sent.\n") {
			t.Errorf("%s: exit %d %q", name, r.exit, r.errOut)
		}
		if r.took < c.min || r.took > c.max+2*time.Second {
			t.Errorf("%s: took %v", name, r.took)
		}
	}
	for _, bad := range []string{"x", "-1", "1.5", "99999999"} {
		if r := runCLI(t, []string{"PHOENIX_AUTH=socket", "PHOENIX_SOCKET=/nonexistent/s", "PHOENIX_SOCKET_WAIT=" + bad}, execX...); r.exit != 2 || r.errOut != "error: PHOENIX_SOCKET_WAIT must be a whole number of seconds up to 65535\n" {
			t.Errorf("wait %q: exit %d %q", bad, r.exit, r.errOut)
		}
	}
}

// T-C-7, T-C-8: which answers are asked for again, and how often.
func TestSocketRetries(t *testing.T) {
	lost, busy := says(504, "NO_ANSWER", "No answer. Try again."), says(503, "BUSY", "Busy. Try again.")
	for name, c := range map[string]struct {
		answers  []http.HandlerFunc
		wait     string
		exit     int
		requests int
		says     string
	}{
		"no answer once": {[]http.HandlerFunc{lost, resolves}, "", 1, 1, answerLost},
		"busy once":      {[]http.HandlerFunc{busy, resolves}, "", 0, 2, ""},
		"busy":           {[]http.HandlerFunc{busy}, "", 1, 3, "error: Busy. Try again.\n"},
		"dropped":        {[]http.HandlerFunc{drops}, "", 1, 1, answerLost},
		"not recognized": {[]http.HandlerFunc{says(403, "NOT_RECOGNIZED", "Not recognized. (ref a1b2c3d4)")}, "", 1, 1, "error: Not recognized. (ref a1b2c3d4)\n"},
		"not set up":     {[]http.HandlerFunc{says(503, "NOT_SET_UP", "Not set up. (ref a1b2c3d4)")}, "", 1, 1, "error: Not set up. (ref a1b2c3d4)\n"},
		"not available":  {[]http.HandlerFunc{says(403, "OPERATION_NOT_AVAILABLE", "Not yet.")}, "", 1, 1, "error: Not yet.\n"},
		"unreachable":    {[]http.HandlerFunc{says(502, "SERVER_UNREACHABLE", "Can't be reached.")}, "", 1, 1, "error: Can't be reached.\n"},
		"server's own":   {[]http.HandlerFunc{says(403, "IDENTITY_CHANGED", "Changed.")}, "", 1, 1, "[IDENTITY_CHANGED] Changed."},
	} {
		f := newService(t, c.answers...)
		r := runCLI(t, []string{"PHOENIX_SOCKET=" + f.path, "PHOENIX_SOCKET_WAIT=" + c.wait}, execX...)
		if r.exit != c.exit || len(f.seen()) != c.requests || !strings.Contains(r.errOut, c.says) || strings.HasPrefix(c.says, "error: ") && r.errOut != c.says {
			t.Errorf("%s: exit %d, %d requests, %q", name, r.exit, len(f.seen()), r.errOut)
		}
		if r.took > 4*time.Second {
			t.Errorf("%s: took %v", name, r.took)
		}
	}
}

// T-C-7: a service that fell silent holds a command for one try and no longer,
// whatever the budget is, and begins no other try once that is spent.
func TestSilentService(t *testing.T) {
	if socketTry != time.Minute {
		t.Error("a try may take", socketTry)
	}
	old := socketTry
	socketTry = 300 * time.Millisecond
	t.Cleanup(func() { socketTry = old })
	silent := func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }
	half := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100")
		io.WriteString(w, "{")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}
	for name, c := range map[string]struct {
		h              http.HandlerFunc
		wait           string
		timeout        time.Duration
		requests       int
		atLeast, under time.Duration
	}{
		"no budget":   {silent, "0", 0, 1, 300 * time.Millisecond, time.Second},
		"half a body": {half, "0", 0, 1, 300 * time.Millisecond, time.Second},
		"budget":      {silent, "1", 0, 2, 600 * time.Millisecond, 1400 * time.Millisecond},
		"own timeout": {silent, "9", 100 * time.Millisecond, 1, 100 * time.Millisecond, 290 * time.Millisecond},
	} {
		f := newService(t, c.h)
		t.Setenv("PHOENIX_SOCKET_WAIT", c.wait)
		ctx := context.Background()
		if c.timeout > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, c.timeout)
			defer cancel()
		}
		start := time.Now()
		_, err := sendOverSocket(ctx, f.path, "GET", "/v1/whoami", nil, false, nil)
		took := time.Since(start)
		if c.timeout > 0 && !errors.Is(err, context.DeadlineExceeded) || c.timeout == 0 && (err == nil || err.Error() != noAnswer) {
			t.Errorf("%s: %v", name, err)
		}
		if took < c.atLeast || took > c.under+500*time.Millisecond || len(f.seen()) != c.requests {
			t.Errorf("%s: %d requests in %v", name, len(f.seen()), took)
		}
	}
}

// T-C-9: a child of exec gets none of the settings, and so not the parent's own
// socket.
func TestExecChildHasNoSocket(t *testing.T) {
	got := childEnv([]string{"PHOENIX_AUTH=socket", "PHOENIX_SOCKET=/x", "PHOENIX_SOCKET_WAIT=3", "A=b"}, false)
	if !slices.Equal(got, []string{"A=b"}) {
		t.Errorf("the child gets %v", got)
	}
	if _, err := os.Stat(defaultSocket); err == nil {
		t.Skip("this machine has a socket at the default path")
	}
	f := newService(t, resolves)
	r := runCLI(t, []string{"PHOENIX_AUTH=socket", "PHOENIX_SOCKET=" + f.path}, "exec", "--env", "X=phoenix://app/x", "--", os.Args[0], "whoami")
	if r.exit != 1 || r.errOut != "error: "+bare+"\n" || len(f.seen()) != 1 {
		t.Errorf("exit %d %q", r.exit, r.errOut)
	}
}

// T-C-10: a token is used although there is a socket.
func TestTokenBeatsSocket(t *testing.T) {
	var auth string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		resolves(w, r)
	}))
	defer ts.Close()
	f := newService(t, resolves)
	if r := runCLI(t, []string{"PHOENIX_SOCKET=" + f.path, "PHOENIX_SERVER=" + ts.URL, "PHOENIX_TOKEN=fake-token"}, execX...); r.exit != 0 {
		t.Errorf("exit %d %q", r.exit, r.errOut)
	}
	if auth != "Bearer fake-token" || len(f.seen()) != 0 {
		t.Error("the token was not used")
	}
}

// T-C-10: the same at the default path, with nothing else set.
func TestTokenBeatsDefaultSocket(t *testing.T) {
	f := newService(t, resolves)
	old, oldToken := defaultSocket, token
	t.Cleanup(func() { defaultSocket, token, socketChoice.path = old, oldToken, "" })
	if defaultSocket != "/run/phoenix/phoenix.sock" {
		t.Error("the default path is", defaultSocket)
	}
	defaultSocket = f.path
	for _, name := range []string{"PHOENIX_AUTH", "PHOENIX_SOCKET", "PHOENIX_TOKEN", "PHOENIX_ROLE"} {
		t.Setenv(name, "")
		os.Unsetenv(name)
	}
	for want, env := range map[string][2]string{"": {"PHOENIX_TOKEN", "fake-token"}, f.path: {"UNRELATED", "x"}} {
		t.Setenv(env[0], env[1])
		token, socketChoice.path = os.Getenv("PHOENIX_TOKEN"), ""
		if got, err := authMode(); got != want || err != nil {
			t.Errorf("%s: socket used %v, %v", env[0], got != "", err)
		}
		os.Unsetenv(env[0])
	}
}

// T-C-12 and the other commands that work over a socket.
func TestSocketCommands(t *testing.T) {
	file := filepath.Join(t.TempDir(), "refs")
	os.WriteFile(file, []byte("a: phoenix://app/x\nb: phoenix://app/sealed\n"), 0600)
	f := newService(t, func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"values":{"phoenix://app/x":"dummy"},"errors":{"phoenix://app/sealed":"sealed required"}}`)
	})
	for target, args := range map[string][]string{"/v1/resolve": {"verify", file}, "/v1/resolve?dry_run=true": {"verify", file, "--dry-run"}} {
		r := runCLI(t, []string{"PHOENIX_SOCKET=" + f.path}, args...)
		ok, bad := strings.Contains(r.out, "phoenix://app/x "), strings.Contains(r.out, "FAIL (sealed required)")
		if reqs := f.seen(); r.exit != 1 || !ok || !bad || !strings.Contains(r.out, "1 OK, 1 FAIL") || reqs[len(reqs)-1].RequestURI != target {
			t.Errorf("%v: exit %d", args, r.exit)
		}
	}
	f = newService(t, resolves)
	if r := runCLI(t, []string{"PHOENIX_SOCKET=" + f.path}, "resolve", "phoenix://app/x"); r.exit != 0 || r.out != "dummy" {
		t.Errorf("resolve: exit %d", r.exit)
	}
	blank := strings.Repeat(" ", 400)
	for _, missing := range []string{`{}`, `{"agent":"app","machine":"nas"}`, `{"agent":"app","socket":"a"}`, `{"machine":"nas","socket":"a"}`, `{"agent":"\u0007","machine":"\u0007","socket":"\u0007"}`, `{"agent":"app","machine":" ","socket":"a"}`,
		`{"agent":"` + blank + `","machine":"nas","socket":"a"}`, `{"agent":"app","machine":"` + blank + `","socket":"a"}`, `{"agent":"app","machine":"nas","socket":"` + blank + `"}`} {
		f = newService(t, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, missing) })
		if r := runCLI(t, []string{"PHOENIX_SOCKET=" + f.path}, "whoami"); r.exit != 1 || r.out != "" {
			t.Errorf("whoami %s: exit %d", missing, r.exit)
		}
	}
	for authority, line := range map[string]string{"service-admin": "identity:  app   (authority service-admin)", "": "identity:  app"} {
		f = newService(t, func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprintf(w, `{"agent":"app","auth_method":"local-service","machine":"nas","socket":"a","who":"","authority":%q,"attested":true,`+
				`"acl":[{"path":"app/*","actions":["list","read_value"]},{"path":"b/*","actions":["read_value"]}],"note":"x"}`, authority)
		})
		want := "auth:      local service\nmachine:   nas\nsocket:    a\n" + line + "\naccess:    app/*  list,read_value\naccess:    b/*  read_value\n"
		r := runCLI(t, []string{"PHOENIX_SOCKET=" + f.path}, "whoami")
		if reqs := f.seen(); r.exit != 0 || r.out != want || len(reqs) != 1 || reqs[0].Method+reqs[0].RequestURI != "GET/v1/whoami" || reqs[0].ContentLength != 0 {
			t.Errorf("whoami: exit %d %q", r.exit, r.out)
		}
	}
}

// What an agent sees of these refusals is the sentence, not the code, so the
// guide's table has to name words of it. The server's side is in
// internal/api/recognize_test.go.
func TestGuideNamesWhatIsSaid(t *testing.T) {
	guide := readDoc(t, "../../phoenix-skill/SKILL.md")
	for words, body := range map[string]string{
		"Phoenix can't tell": `{"code":"CALLER_UNCLEAR","detail":"Phoenix can't tell what codex is. Nothing was read."}`,
		"was started by":     `{"code":"AGENT_IN_AGENT","detail":"Codex was started by Claude Code. Nothing was read."}`,
	} {
		f := newService(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(403); io.WriteString(w, body) })
		r := runCLI(t, []string{"PHOENIX_SOCKET=" + f.path}, "whoami")
		if r.exit != 1 || !strings.Contains(r.errOut, words) || !strings.Contains(guide, "| `"+words+"`") {
			t.Errorf("%q: exit %d, %q", words, r.exit, r.errOut)
		}
	}
}

// For a caller without a socket of its own whoami shows what it was recognized by.
func TestWhoamiRecognized(t *testing.T) {
	f := newService(t, func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"agent":"coder","machine":"box","rule":"0a0b0c0d","uid":1001,"login":"dev","program":"Codex","folder":"/srv/app","authority":"","acl":[]}`)
	})
	want := "auth:      local service\nmachine:   box\nlogin:     dev\nprogram:   Codex\nfolder:    /srv/app\nrule:      0a0b0c0d\nidentity:  coder\n           " + nameTagNote + "\n"
	if r := runCLI(t, []string{"PHOENIX_SOCKET=" + f.path}, "whoami"); r.exit != 0 || r.out != want {
		t.Errorf("exit %d %q", r.exit, r.out)
	}
}

// T-E-5: phoenix audit shows which machine and socket a read came in on, for
// callers Phoenix checked itself only.
func TestAuditShowsSocket(t *testing.T) {
	for text, want := range map[string]string{
		`{"host":"nas","attested":true,"metadata":{"machine":"mch_0123456789ab","socket":"app"}}`:                                                                                                               `  who=-  host="nas"  authority=-  attested=yes  machine="mch_0123456789ab"  socket="app"`,
		`{"host":"nas","attested":true,"metadata":{"machine":"mch_0123456789ab","uid":"1001","login":"dev","program":"codex","folder":"/srv/a b","match":"program-file","rule":"0a0b0c0d","list_version":"1"}}`: `  who=-  host="nas"  authority=-  attested=yes  machine="mch_0123456789ab"  login="dev"  program="codex"  folder="/srv/a b"  match="program-file"  rule="0a0b0c0d"  list_version="1"`,
		`{"attested":true,"metadata":{"machine":"m","login":"dev","rule":"0a0b0c0d"}}`:                                                                                                                          `  who=-  host=-  authority=-  attested=yes  machine="m"  login="dev"  rule="0a0b0c0d"`,
		`{"host":"nas","attested":true,"metadata":{"uid":"7"}}`:                                                                                                                                                 `  who=-  host="nas"  authority=-  attested=yes`,
		`{"attested":false,"metadata":{"machine":"mch_0123456789ab","socket":"app"}}`:                                                                                                                           `  who=-  host=-  authority=-  attested=no`,
		`{"attested":true,"metadata":{"machine":"mch_0123456789ab\u001b[2J","socket":"a\u0007pp"}}`:                                                                                                             `  who=-  host=-  authority=-  attested=yes  machine="mch_0123456789ab[2J"  socket="app"`,
	} {
		var c auditCaller
		if err := json.Unmarshal([]byte(text), &c); err != nil || c.suffix() != want {
			t.Errorf("%s: %q %v", text, c.suffix(), err)
		}
	}
}

// TestSocketRequestCommands uses an isolated socket and unusable token settings.
// The request cannot propose a key, even with PHOENIX_SEAL_KEY configured.
func TestSocketRequestCommands(t *testing.T) {
	id := "req_" + strings.Repeat("b", 32)
	grantID := "gnt_" + strings.Repeat("c", 32)
	for _, c := range []struct{ cmd, path, reply string }{
		{"list app --names", "/v1/metadata/app/", `{"secrets":[{"path":"app/x"}]}`},
		{"list --tag blue", "/v1/metadata/?tag=blue", `{"secrets":[]}`},
		{"info app/x", "/v1/metadata/app/x", `{"path":"app/x"}`},
		{"request app/x --reason job", "/v1/access-requests", `{"id":"` + id + `","status":"pending"}`},
		{"request status " + id, "/v1/access-requests/" + id, `{"status":"pending"}`},
		{"grants --all", "/v1/grants?include=inactive", `{"grants":[]}`},
		{"grants revoke " + grantID, "/v1/grants/" + grantID + "/revoke", "{}"},
	} {
		f := newService(t, func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			if r.RequestURI != c.path || r.Header.Get("Authorization") != "" || bytes.Contains(body, []byte("seal_public_key")) {
				t.Errorf("unexpected socket request for %s", c.cmd)
			}
			io.WriteString(w, c.reply)
		})
		env := []string{"PHOENIX_AUTH=socket", "PHOENIX_SOCKET=" + f.path, "PHOENIX_ROLE=worker", "PHOENIX_TOKEN=phxs_fake", "PHOENIX_CA_CERT=/nonexistent", "PHOENIX_SERVER=invalid"}
		if strings.HasPrefix(c.cmd, "request") {
			env = append(env, "PHOENIX_SEAL_KEY=/nonexistent")
		}
		if r := runCLI(t, env, strings.Fields(c.cmd)...); r.exit != 0 || len(f.seen()) != 1 {
			t.Errorf("%s exited %d, sent %d", c.cmd, r.exit, len(f.seen()))
		}
	}
}

// TestSocketLostRequest ensures a lost reply never submits a second request.
func TestSocketLostRequest(t *testing.T) {
	f := newService(t, drops)
	r := runCLI(t, []string{"PHOENIX_SOCKET=" + f.path}, "request", "app/x", "--reason", "job")
	if r.exit != 1 || !strings.Contains(r.errOut, answerLost) || len(f.seen()) != 1 {
		t.Fatal("ambiguous request retried or unreported")
	}
}

// TestSocketSafeRetry keeps retries for reads that cannot consume a use.
func TestSocketSafeRetry(t *testing.T) {
	f := newService(t, says(504, "NO_ANSWER", "Try again."), func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"agent":"app","machine":"box","socket":"jobs"}`)
	})
	r := runCLI(t, []string{"PHOENIX_SOCKET=" + f.path}, "whoami")
	if r.exit != 0 || len(f.seen()) != 2 {
		t.Fatal("whoami did not retry once")
	}
}

// TestSocketLook: phoenix resolve over a socket fetches an approved look by
// itself, and says how to ask when there is none.
func TestSocketLook(t *testing.T) {
	refused := func(field string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			io.WriteString(w, `{"values":{},"errors":{"phoenix://app/x":"no"},"error_codes":{"phoenix://app/x":{"code":"USE_OR_ASK","next_step":"use_exec","`+field+`":true}}}`)
		}
	}
	f := newService(t, refused("look_approved"), resolves)
	r := runCLI(t, []string{"PHOENIX_SOCKET=" + f.path}, "resolve", "phoenix://app/x")
	if seen := f.seen(); r.exit != 0 || r.out != "dummy" || len(seen) != 2 || seen[1].URL.Path != "/v1/resolve-look" {
		t.Fatalf("exit %d, %d requests, %q", r.exit, len(seen), r.errOut)
	}
	f = newService(t, refused("look_requestable"))
	r = runCLI(t, []string{"PHOENIX_SOCKET=" + f.path}, "resolve", "phoenix://app/x")
	if r.exit != 1 || r.out != "" || !strings.Contains(r.errOut, "phoenix request app/x --look") || len(f.seen()) != 1 {
		t.Fatalf("exit %d, %q", r.exit, r.errOut)
	}
	// The answer to a request names a command this caller has.
	id := "req_" + strings.Repeat("b", 32)
	f = newService(t, func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"id":"`+id+`","status":"approved","action":"look","next_step":"use_exec","paths":["app/x"],"granted_paths":["app/x"]}`)
	})
	r = runCLI(t, []string{"PHOENIX_SOCKET=" + f.path}, "request", "status", id)
	if r.exit != 0 || !strings.Contains(r.out, "phoenix resolve phoenix://app/x") || strings.Contains(r.out, "phoenix get") {
		t.Fatalf("exit %d, %q", r.exit, r.out)
	}
}
