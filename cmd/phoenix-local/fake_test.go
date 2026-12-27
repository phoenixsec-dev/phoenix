//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/phoenixsec/phoenix/internal/machine"
)

// fakeServer plays the Phoenix server and remembers what it was sent.
type fakeServer struct {
	*testing.T
	ts *httptest.Server

	mu      sync.Mutex
	reqs    []*http.Request
	bodies  []string
	sockets []string
	config  http.HandlerFunc // instead of "active"
	data    http.HandlerFunc // instead of an empty answer
}

func newFake(t *testing.T, sockets ...string) *fakeServer {
	f := &fakeServer{T: t, sockets: sockets}
	f.ts = httptest.NewUnstartedServer(http.HandlerFunc(f.serve))
	f.ts.Config.ErrorLog = log.New(io.Discard, "", 0)
	f.ts.StartTLS()
	t.Cleanup(f.ts.Close)
	return f
}

func (f *fakeServer) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(bytes.NewReader(body))
	f.mu.Lock()
	f.reqs, f.bodies = append(f.reqs, r), append(f.bodies, string(body))
	h := f.data
	if r.URL.Path == "/v1/machine/config" {
		if h = f.config; h == nil {
			names := append([]string{}, f.sockets...)
			h = func(w http.ResponseWriter, _ *http.Request) {
				json.NewEncoder(w).Encode(map[string]any{"status": "active", "name": "nas", "sockets": names})
			}
		}
	}
	f.mu.Unlock()
	if h == nil {
		h = func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "{}") }
	}
	h(w, r)
}

func (f *fakeServer) set(fn func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn()
}

// seen returns the requests other than config polls.
func (f *fakeServer) seen() (out []*http.Request, bodies []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, r := range f.reqs {
		if r.URL.Path != "/v1/machine/config" {
			out, bodies = append(out, r), append(bodies, f.bodies[i])
		}
	}
	return out, bodies
}

// keys returns the different Authorization values that arrived.
func (f *fakeServer) keys() map[string]bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]bool{}
	for _, r := range f.reqs {
		out[r.Header.Get("Authorization")] = true
	}
	return out
}

// total is how many requests arrived, config polls included.
func (f *fakeServer) total() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.reqs)
}

func (f *fakeServer) caPEM() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.ts.Certificate().Raw}))
}

// enrolment is a machine file for this server.
func (f *fakeServer) enrolment(id string) *machineFile {
	return &machineFile{Server: f.ts.URL, CAPEM: f.caPEM(), MachineID: id, Key: machine.NewKey()}
}

// gate makes a refusal as the server's front gate does.
func gate(status int, code, ref string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(denialHeader, denialOrigin)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		fmt.Fprintf(w, `{"code":%q,"detail":"SECRET DETAIL of %s","ref":%q,"error":"access_denied"}`, code, code, ref)
	}
}

const testID = "mch_0123456789ab"

// rig is a keeper in a temporary folder.
type rig struct {
	*testing.T
	p      paths
	k      *keeper
	opt    options
	logs   *safeBuffer
	delays chan time.Duration
	cancel func()
}

// safeBuffer is a log several goroutines write.
type safeBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *safeBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func newRig(t *testing.T) *rig {
	t.Helper()
	// Short: a socket path has little room.
	dir, err := os.MkdirTemp("/tmp", "phxl")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	p := paths{machine: filepath.Join(dir, "etc", "machine.json"), state: filepath.Join(dir, "st")}
	for d, m := range map[string]os.FileMode{p.settings(): 0755, p.state: 0700} {
		if err := os.Mkdir(d, m); err != nil {
			t.Fatal(err)
		}
		os.Chmod(d, m)
	}
	return &rig{T: t, p: p, opt: options{paths: p, poll: time.Hour}, logs: &safeBuffer{}}
}

func (r *rig) newLog() *log.Logger { return log.New(r.logs, "", 0) }

func (r *rig) write(path string, m *machineFile) {
	r.Helper()
	b, _ := json.Marshal(m)
	if err := os.WriteFile(path, b, 0640); err != nil {
		r.Fatal(err)
	}
	os.Chmod(path, 0640)
	os.Chown(path, -1, os.Getegid())
}

// cache writes sockets.json.
func (r *rig) cache(id string, names ...string) {
	r.Helper()
	if err := writeSocketCache(r.p.cache(), id, names, false); err != nil {
		r.Fatal(err)
	}
}

// start runs a keeper and, if poll is set, waits for its first question.
func (r *rig) start(poll bool) {
	r.Helper()
	r.delays = make(chan time.Duration, 100)
	r.opt.onDelay = func(d time.Duration) { r.delays <- d }
	r.k = newKeeper(r.opt, log.New(r.logs, "", 0))
	if err := r.k.start(); err != nil {
		r.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	k := r.k
	r.cancel = sync.OnceFunc(func() { cancel(); <-done; k.stop() })
	r.Cleanup(r.cancel)
	if poll {
		go func() { defer close(done); k.loop(ctx) }()
		r.delay()
	} else {
		close(done)
	}
}

// delay waits for the next time the config loop goes to sleep, and for how long.
func (r *rig) delay() time.Duration {
	r.Helper()
	select {
	case d := <-r.delays:
		return d
	case <-time.After(5 * time.Second):
		r.Fatal("the config loop did not go to sleep")
	}
	return 0
}

// reload is SIGHUP, and waits for the poll it causes.
func (r *rig) reload() {
	r.Helper()
	r.k.reload()
	r.delay()
}

// raw writes bytes to a socket and returns everything that comes back.
func (r *rig) raw(socket, text string) string {
	r.Helper()
	c, err := net.Dial("unix", r.p.sock(socket))
	if err != nil {
		r.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	io.WriteString(c, text)
	b, err := io.ReadAll(c)
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		r.Error("the connection was not closed")
	}
	return string(b)
}

// reply is one parsed answer.
type gotReply struct {
	status int
	header http.Header
	body   string
	err    error
}

func (g gotReply) code() string {
	var d struct{ Code string }
	json.Unmarshal([]byte(g.body), &d)
	return d.Code
}

func parse(text string) gotReply {
	resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(text)), nil)
	if err != nil {
		return gotReply{err: err}
	}
	b, err := io.ReadAll(resp.Body)
	return gotReply{resp.StatusCode, resp.Header, string(b), err}
}

// ask sends one ordinary request.
func (r *rig) ask(socket, method, target, body string, headers ...string) gotReply {
	r.Helper()
	t := method + " " + target + " HTTP/1.1\r\nHost: phoenix-local\r\n"
	if body != "" {
		t += fmt.Sprintf("Content-Type: application/json\r\nContent-Length: %d\r\n", len(body))
	}
	for _, h := range headers {
		t += h + "\r\n"
	}
	return parse(r.raw(socket, t+"\r\n"+body))
}

func (r *rig) want(g gotReply, status int, code string) {
	r.Helper()
	if g.err != nil || g.status != status || g.code() != code {
		r.Errorf("%d %s (%v), want %d %s", g.status, g.code(), g.err, status, code)
	}
	if g.header.Get("Content-Length") != fmt.Sprint(len(g.body)) || g.body != "" && code != "" && !json.Valid([]byte(g.body)) {
		r.Errorf("%d %s: not one whole answer", g.status, g.code())
	}
}

const oneRef = `{"refs":["phoenix://a/b"]}`

// eventually waits for something that happens in the background.
func (r *rig) eventually(what string, ok func() bool) {
	r.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return
		}
	}
	r.Errorf("never: %s", what)
}

// admitting reports whether new callers are passed on.
func (k *keeper) admitting() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return !k.stopped && k.cur != nil
}

// ready is a keeper with a working enrolment and these sockets.
func ready(t *testing.T, sockets ...string) (*rig, *fakeServer) {
	t.Helper()
	f := newFake(t, sockets...)
	r := newRig(t)
	r.write(r.p.machine, f.enrolment(testID))
	r.start(true)
	return r, f
}
