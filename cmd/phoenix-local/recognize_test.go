//go:build linux

package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/phoenixsec/phoenix/internal/looker"
	"github.com/phoenixsec/phoenix/internal/recognize"
)

// madeUp is the part that looks at processes, saying the same of each.
type madeUp struct{}

func (madeUp) See(int) (looker.View, error) {
	ok := recognize.Path{Path: "/usr/local/bin/codex", State: recognize.OK}
	return looker.View{Program: ok, Folder: recognize.Path{Path: "/srv/app", State: recognize.OK}, Normal: true}, nil
}

// needHandles skips on a kernel that cannot say which process connected. There
// recognizing is off, which TestRecognizingOff's check stands for.
func needHandles(t *testing.T) {
	t.Helper()
	for _, c := range looker.Check(madeUp{}, 0) {
		if errors.Is(c.Err, looker.ErrNoHandle) {
			t.Skip(c.Err)
		}
	}
}

// inLookup, if set, runs while a caller's login is looked up.
var inLookup atomic.Pointer[func()]

// recognizing is a keeper that serves the common socket and "app". broken is
// what the check finds.
func recognizing(t *testing.T, broken *atomic.Pointer[error]) (*rig, *fakeServer) {
	t.Helper()
	needHandles(t)
	f := newFake(t, "app")
	f.config = func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"status":"active","name":"nas","sockets":["app"],"recognize":true}`)
	}
	r := newRig(t)
	r.p.common = filepath.Join(filepath.Dir(r.p.state), "run")
	r.opt.paths = r.p
	r.opt.rec = &recognizer{off: errors.New("not checked"), login: func(uid uint32) (string, error) {
		if f := inLookup.Load(); f != nil {
			(*f)()
		}
		return loginName(uid)
	}, log: func(s string) { r.newLog().Print(s) },
		dial: func() (looker.Seer, func(), error) { return madeUp{}, func() {}, nil },
		check: func() error {
			if broken != nil && broken.Load() != nil {
				return *broken.Load()
			}
			return nil
		}}
	r.write(r.p.machine, f.enrolment(testID))
	r.start(true)
	return r, f
}

func TestCommonSocket(t *testing.T) {
	r, f := recognizing(t, nil)
	r.want(r.ask(common, "POST", "/v1/resolve", oneRef), 200, "")
	r.want(r.ask("app", "POST", "/v1/resolve", oneRef), 200, "")
	reqs, _ := f.seen()
	if len(reqs) != 2 {
		t.Fatalf("%d requests arrived", len(reqs))
	}
	facts, err := recognize.ParseFacts(reqs[0].Header.Get("X-Phoenix-Caller"))
	if err != nil || facts.UID != uint32(os.Getuid()) || len(facts.Chain) == 0 || facts.Chain[0].Folder.Path != "/srv/app" {
		t.Errorf("facts %+v %v", facts, err)
	}
	if name, _ := loginName(facts.UID); facts.Login != name {
		t.Errorf("login %q", facts.Login)
	}
	if _, err := recognize.ParseFacts(reqs[1].Header.Get("X-Phoenix-Caller")); err == nil {
		t.Error("a caller on a socket of its own is still known by that socket")
	}

	// What the server says to a refused caller, made safe to show.
	f.set(func() {
		f.data = func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set(denialHeader, denialOrigin)
			w.WriteHeader(403)
			io.WriteString(w, `{"code":"AGENT_IN_AGENT","detail":"Codex was started by\u001b[2J Claude Code.","ref":"0a0b0c0d"}`)
		}
	})
	g := r.ask(common, "GET", "/v1/whoami", "")
	r.want(g, 403, "AGENT_IN_AGENT")
	if !strings.Contains(g.body, "Codex was started by [2J Claude Code. Nothing was read. (ref 0a0b0c0d)") {
		t.Errorf("%s", g.body)
	}

	// No rule left: the socket goes, and the other one stays.
	f.set(func() { f.config, f.data = nil, nil })
	r.reload()
	if _, err := os.Stat(r.p.sock(common)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the common socket is still there: %v", err)
	}
	r.want(r.ask("app", "GET", "/v1/whoami", ""), 200, "")
}

// A failed check turns recognizing off with its reason, and only that.
func TestRecognizingOff(t *testing.T) {
	var broken atomic.Pointer[error]
	no := errors.New("the kernel is too old")
	broken.Store(&no)
	r, f := recognizing(t, &broken)
	g := r.ask(common, "GET", "/v1/whoami", "")
	r.want(g, 503, "RECOGNIZING_OFF")
	if reqs, _ := f.seen(); len(reqs) != 0 || !strings.Contains(g.body, "too old") || !strings.Contains(r.logs.String(), "recognizing programs is off: the kernel is too old") {
		t.Errorf("sent %d; %s", len(reqs), g.body)
	}
	r.want(r.ask("app", "GET", "/v1/whoami", ""), 200, "")
	broken.Store(nil)
	r.reload()
	r.want(r.ask(common, "GET", "/v1/whoami", ""), 200, "")

	// One caller that cannot be looked at does not turn it off for the others.
	dial := r.k.rec.dial
	r.k.rec.dial = func() (looker.Seer, func(), error) { return nil, nil, looker.ErrNoEye }
	r.want(r.ask(common, "GET", "/v1/whoami", ""), 503, "RECOGNIZING_OFF")
	r.k.rec.dial = dial
	r.want(r.ask(common, "GET", "/v1/whoami", ""), 200, "")
}

// A file that is not Phoenix's, at the place of the common socket, stays.
func TestCommonSocketIsNotAFile(t *testing.T) {
	r, _ := recognizing(t, nil)
	r.cancel()
	os.Remove(r.p.sock(common))
	if err := os.WriteFile(r.p.sock(common), []byte("mine"), 0600); err != nil {
		t.Fatal(err)
	}
	r.start(true)
	if b, _ := os.ReadFile(r.p.sock(common)); string(b) != "mine" || !strings.Contains(r.logs.String(), "not a socket") {
		t.Errorf("%q\n%s", b, r.logs)
	}
	r.want(r.ask("app", "GET", "/v1/whoami", ""), 200, "")
}

// connectedBy returns a connection that another process made and that this one
// still holds after end ended that process.
func connectedBy(t *testing.T, path string) (c net.Conn, end func()) {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	f := os.NewFile(uintptr(fd), "socket")
	defer f.Close()
	child := program()
	child.Env = append(child.Env, "PHOENIX_LOCAL_TEST_CONNECT="+path)
	child.ExtraFiles = []*os.File{f}
	in, _ := child.StdinPipe()
	out, _ := child.StdoutPipe()
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(out, make([]byte, 1)); err != nil {
		t.Fatal("it did not connect")
	}
	if c, err = net.FileConn(f); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(10 * time.Second))
	return c, func() { in.Close(); child.Wait() }
}

// connectAndWait is the other process.
func connectAndWait(path string) {
	if err := syscall.Connect(3, &syscall.SockaddrUnix{Name: path}); err != nil {
		os.Exit(1)
	}
	fmt.Print(".")
	io.Copy(io.Discard, os.Stdin)
}

// A caller that ends in the middle of its request gets nothing, and neither does
// whoever holds its connection.
func TestCallerEnds(t *testing.T) {
	r, f := recognizing(t, nil)
	const ask = "GET /v1/whoami HTTP/1.1\r\nHost: x\r\n\r\n"

	c, end := connectedBy(t, r.p.sock(common))
	time.Sleep(50 * time.Millisecond) // accepted
	end()
	io.WriteString(c, ask)
	if b, _ := io.ReadAll(c); len(b) != 0 {
		t.Errorf("before the request: %q", b)
	}
	if reqs, _ := f.seen(); len(reqs) != 0 {
		t.Error("a request of an ended caller was passed on")
	}

	// It ends while its login is looked up, after its processes were.
	c, end = connectedBy(t, r.p.sock(common))
	stop := end
	inLookup.Store(&stop)
	defer inLookup.Store(nil)
	io.WriteString(c, ask)
	if b, _ := io.ReadAll(c); len(b) != 0 {
		t.Errorf("during the lookup: %q", b)
	}
	if reqs, _ := f.seen(); len(reqs) != 0 {
		t.Error("a request was passed on after its caller ended")
	}
	inLookup.Store(nil)

	asked, goOn := make(chan bool), make(chan bool)
	f.set(func() {
		f.data = func(w http.ResponseWriter, _ *http.Request) {
			asked <- true
			<-goOn
			io.WriteString(w, `{"agent":"x"}`)
		}
	})
	c, end = connectedBy(t, r.p.sock(common))
	io.WriteString(c, ask)
	select {
	case <-asked:
	case <-time.After(10 * time.Second):
		t.Fatal("the request never reached the server")
	}
	end()
	close(goOn)
	if b, _ := io.ReadAll(c); len(b) != 0 {
		t.Errorf("before the answer: %q", b)
	}
}

// Somebody who fills the common socket keeps nobody waiting on the others.
func TestCommonSocketLimit(t *testing.T) {
	r, _ := recognizing(t, nil)
	for range commonLimits.perUID {
		c, err := net.Dial("unix", r.p.sock(common))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
	r.eventually("full", func() bool { return r.ask(common, "GET", "/v1/whoami", "").code() == "BUSY" })
	r.want(r.ask("app", "GET", "/v1/whoami", ""), 200, "")
}

// eyes answers for one process, and for every other as madeUp.
type eyes struct {
	pid  int
	view looker.View
}

func (e eyes) See(pid int) (looker.View, error) {
	if pid == e.pid {
		return e.view, nil
	}
	return madeUp{}.See(pid)
}

// The service and doctor make the same check of the service's own private view,
// so doctor cannot say ok to what turned recognizing off.
func TestCheckSeesTheService(t *testing.T) {
	needHandles(t)
	private := looker.View{Program: recognize.Path{Path: installedBinary, State: recognize.Foreign}}
	normal, _ := madeUp{}.See(1)
	for name, c := range map[string]struct {
		view looker.View
		pid  int
		ok   bool
	}{"told apart": {private, 4242, true}, "not told apart": {normal, 4242, false}, "no service": {normal, 0, true}} {
		if err := looker.Failed(looker.Check(eyes{4242, c.view}, c.pid)); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Each login has its own count, numbers without a name share one, and it is
// forgotten with time.
func TestRefusals(t *testing.T) {
	r, now := newRefusals(), time.Unix(1000, 0)
	r.now = func() time.Time { return now }
	for i := range refusalBurst {
		if r.full(1001) {
			t.Fatalf("full after %d", i)
		}
		r.add(1001)
	}
	if !r.full(1001) || r.full(1002) {
		t.Errorf("full: %v, another login: %v", r.full(1001), r.full(1002))
	}
	if refusalKey(100001, "") != refusalKey(100002, "") || refusalKey(1001, "dev") == refusalKey(1002, "eve") {
		t.Error("the wrong callers share a count")
	}
	if now = now.Add(refusalEvery); r.full(1001) {
		t.Error("one more after a while")
	}
	if r.add(1001); !r.full(1001) {
		t.Error("only one more")
	}
	now = now.Add(refusalBurst * refusalEvery)
	if r.add(1002); len(r.spent) != 1 {
		t.Errorf("%d logins are remembered", len(r.spent))
	}
}

// A login that hammers the common socket does not fill the server's audit log,
// and keeps nobody else waiting.
func TestRefusedAgainAndAgain(t *testing.T) {
	r, f := recognizing(t, nil)
	f.set(func() { f.data = gate(403, "NOT_RECOGNIZED", "0a0b0c0d") })
	for range refusalBurst {
		r.want(r.ask(common, "GET", "/v1/whoami", ""), 403, "NOT_RECOGNIZED")
	}
	before := len(r.logs.String())
	for range 10 {
		g := r.ask(common, "GET", "/v1/whoami", "")
		if r.want(g, 503, "BUSY"); !strings.Contains(g.body, "too often") {
			t.Fatal(g.body)
		}
	}
	if reqs, _ := f.seen(); len(reqs) != refusalBurst || len(r.logs.String()) != before {
		t.Errorf("%d requests were passed on, %d bytes logged", len(reqs), len(r.logs.String())-before)
	}
	f.set(func() { f.data = nil })
	r.want(r.ask("app", "GET", "/v1/whoami", ""), 200, "")
	r.k.refusals.now = func() time.Time { return time.Now().Add(time.Hour) }
	r.want(r.ask(common, "GET", "/v1/whoami", ""), 200, "")
}

// The privileged part does not start for a person, nor as the wrong login.
func TestLookNeedsSystemd(t *testing.T) {
	if out, err := program("look", "--service-uid", "4242").CombinedOutput(); err == nil || !strings.Contains(string(out), "systemd starts this") {
		t.Errorf("%v %s", err, out)
	}
}
