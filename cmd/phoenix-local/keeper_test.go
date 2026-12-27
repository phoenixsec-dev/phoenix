//go:build linux

package main

import (
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/phoenixsec/phoenix/internal/machine"
)

func inode(t *testing.T, path string) uint64 {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Sys().(*syscall.Stat_t).Ino
}

func mode(t *testing.T, path string) os.FileMode {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return modeBits(fi)
}

// deadServer is a machine file for an address where nothing listens.
func deadServer(t *testing.T) *machineFile {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return &machineFile{Server: "https://" + l.Addr().String(), CAPEM: "system", MachineID: testID, Key: machine.NewKey()}
}

// T-K-1: cached sockets are served with no server, with the right modes.
func TestStartsFromCache(t *testing.T) {
	old := syscall.Umask(0077)
	defer syscall.Umask(old)
	r := newRig(t)
	r.write(r.p.machine, deadServer(t))
	r.cache(testID, "a", "b")
	r.opt.poll = 0
	r.start(true)
	for _, n := range []string{"a", "b"} {
		if mode(t, r.p.leaf(n)) != 0755 || mode(t, r.p.sock(n)) != 0666 {
			t.Errorf("%s: folder %v, socket %v", n, mode(t, r.p.leaf(n)), mode(t, r.p.sock(n)))
		}
		r.want(r.ask(n, "GET", "/v1/whoami", ""), 502, "SERVER_UNREACHABLE")
	}
	if mode(t, r.p.endpoints()) != 0700 {
		t.Errorf("endpoints %v", mode(t, r.p.endpoints()))
	}
	if d := r.delay(); d != 2*backoffMin { // after the first wait of backoffMin
		t.Errorf("second wait %v", d)
	}
}

// T-K-2, 3: names come and go; a folder that exists stays the same folder.
func TestReconcile(t *testing.T) {
	f := newFake(t, "b", "c")
	r := newRig(t)
	r.write(r.p.machine, f.enrolment(testID))
	r.cache(testID, "a", "b")
	os.MkdirAll(r.p.endpoints(), 0700)
	for _, n := range []string{"a", "b"} {
		os.Mkdir(r.p.leaf(n), 0755)
		os.Chmod(r.p.leaf(n), 0755)
	}
	ino := map[string]uint64{"a": inode(t, r.p.leaf("a")), "b": inode(t, r.p.leaf("b"))}
	r.start(false)
	for n, i := range ino {
		if inode(t, r.p.leaf(n)) != i {
			t.Errorf("%s: another folder after start", n)
		}
	}
	backoff := backoffMin
	if d := r.k.poll(t.Context(), &backoff); d != time.Hour {
		t.Errorf("wait %v", d)
	}
	if _, err := os.Lstat(r.p.sock("a")); !errors.Is(err, os.ErrNotExist) {
		t.Error("a's socket file is still there")
	}
	for _, n := range []string{"b", "c"} {
		r.want(r.ask(n, "GET", "/v1/whoami", ""), 200, "")
	}
	names, id, note := readSocketCache(r.p.cache(), testID)
	if !reflect.DeepEqual(names, []string{"b", "c"}) || id != testID || note != "" || mode(t, r.p.cache()) != 0600 {
		t.Errorf("cache %v %s %q", names, id, note)
	}
	r.cancel()
	for n, i := range ino {
		if inode(t, r.p.leaf(n)) != i {
			t.Errorf("%s: another folder", n)
		}
	}
	// A name that comes back is served in the same folder.
	f.set(func() { f.sockets = []string{"a"} })
	r.start(true)
	if r.want(r.ask("a", "GET", "/v1/whoami", ""), 200, ""); inode(t, r.p.leaf("a")) != ino["a"] {
		t.Error("a: another folder")
	}
}

// T-K-4: stopping leaves the socket file, which refuses; starting answers.
func TestStopLeavesSocketFile(t *testing.T) {
	r, _ := ready(t, "a")
	signals := make(chan os.Signal, 1)
	r.cancel()
	k := newKeeper(r.opt, r.k.log)
	done := make(chan error)
	go func() { done <- k.run(signals) }()
	r.eventually("served again", func() bool { return strings.Contains(r.raw1("a"), "200") })
	signals <- syscall.SIGTERM
	if err := <-done; err != nil {
		t.Error(err)
	}
	if _, err := net.Dial("unix", r.p.sock("a")); !errors.Is(err, syscall.ECONNREFUSED) {
		t.Errorf("after stop: %v", err)
	}
	r.start(true)
	r.want(r.ask("a", "GET", "/v1/whoami", ""), 200, "")
}

// raw1 is one whoami that may fail to connect.
func (r *rig) raw1(socket string) string {
	c, err := net.Dial("unix", r.p.sock(socket))
	if err != nil {
		return ""
	}
	defer c.Close()
	io.WriteString(c, "GET /v1/whoami HTTP/1.1\r\nHost: x\r\n\r\n")
	b, _ := io.ReadAll(c)
	return string(b)
}

// otherIno is the folder that belongs to somebody else in a test.
var otherIno = map[string]uint64{}

func badIno(r *rig) uint64 { return otherIno[r.p.state] }

// T-K-5: a folder that is not right is left alone, named with the remedy, and
// the others are served.
func TestLeafProblems(t *testing.T) {
	for name, make := range map[string]func(r *rig){
		"symlink": func(r *rig) { os.Symlink(r.p.state, r.p.leaf("bad")) },
		"file":    func(r *rig) { os.WriteFile(r.p.leaf("bad"), nil, 0755) },
		"0700":    func(r *rig) { os.Mkdir(r.p.leaf("bad"), 0700) },
		"0777":    func(r *rig) { os.Mkdir(r.p.leaf("bad"), 0777); os.Chmod(r.p.leaf("bad"), 0777) },
		"another's": func(r *rig) {
			os.Mkdir(r.p.leaf("bad"), 0755)
			os.Chmod(r.p.leaf("bad"), 0755)
			real := leafOwner
			leafOwner = func(n string, fi os.FileInfo) int {
				if n == "bad" && inode(r.T, r.p.leaf("bad")) == badIno(r) {
					return os.Geteuid() + 1
				}
				return real(n, fi)
			}
			r.Cleanup(func() { leafOwner = real })
			otherIno[r.p.state] = inode(r.T, r.p.leaf("bad"))
		},
		"setgid": func(r *rig) { os.Mkdir(r.p.leaf("bad"), 0755); os.Chmod(r.p.leaf("bad"), 0755|os.ModeSetgid) },
	} {
		for _, strict := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s strict %v", name, strict), func(t *testing.T) {
				r := newRig(t)
				f := newFake(t, "bad", "good")
				lookup := serviceOwners
				if strict {
					r.strict()
					lookup = func() (owners, error) { return me(), nil }
				}
				r.write(r.p.machine, f.enrolment(testID))
				if err := os.Mkdir(r.p.endpoints(), 0700); err != nil {
					t.Fatal(err)
				}
				make(r)
				before, _ := os.Lstat(r.p.leaf("bad"))
				r.start(true)
				after, _ := os.Lstat(r.p.leaf("bad"))
				if before.Mode() != after.Mode() || inode(t, r.p.leaf("bad")) != before.Sys().(*syscall.Stat_t).Ino {
					t.Error("it was changed")
				}
				if _, err := os.Lstat(r.p.sock("bad")); err == nil || r.raw1("bad") != "" {
					t.Error("it is served")
				}
				r.want(r.ask("good", "GET", "/v1/whoami", ""), 200, "")
				var out strings.Builder
				if err := cmdStatus(r.p, lookup, &out); err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(out.String(), "socket bad: its folder is ") || !strings.Contains(out.String(), "remove the folder as root") || !strings.Contains(out.String(), "socket good: ok") {
					t.Error("status does not say what is wrong")
				}
				if !strings.Contains(r.logs.String(), "socket bad: its folder is ") {
					t.Error("not in the log")
				}
				// Fixed and reloaded: served.
				os.RemoveAll(r.p.leaf("bad"))
				delete(otherIno, r.p.state)
				r.reload()
				r.want(r.ask("bad", "GET", "/v1/whoami", ""), 200, "")
			})
		}
	}
	if why := leafProblem(newRig(t).p, "x", 0); why == "" {
		t.Error("a missing folder is fine")
	}
	r := newRig(t)
	os.MkdirAll(r.p.leaf("other"), 0755)
	if why := leafProblem(r.p, "other", os.Geteuid()+1); !strings.Contains(why, "owned by") {
		t.Errorf("another owner: %q", why)
	}
}

// T-K-6: a damaged cache, or another machine's, is empty.
func TestBadCache(t *testing.T) {
	for name, write := range map[string]func(r *rig){
		"garbage": func(r *rig) { os.WriteFile(r.p.cache(), []byte("{"), 0600) },
		"another": func(r *rig) { r.cache("mch_ffffffffffff", "a") },
	} {
		r := newRig(t)
		r.write(r.p.machine, deadServer(t))
		write(r)
		r.start(false)
		if _, err := os.Lstat(r.p.sock("a")); err == nil || strings.Count(r.logs.String(), "\n") != 1 {
			t.Errorf("%s: served %v, log %q", name, err == nil, r.logs.String())
		}
	}
}

// T-K-7: a socket path that is too long is refused; the rest goes on.
func TestLongPath(t *testing.T) {
	r := newRig(t)
	r.write(r.p.machine, deadServer(t))
	p := r.p
	p.state = filepath.Join(r.p.state, strings.Repeat("x", 40))
	if err := os.Mkdir(p.state, 0700); err != nil {
		t.Fatal(err)
	}
	r.p, r.opt.paths = p, p
	long := strings.Repeat("a", 48)
	r.cache(testID, long, "b")
	r.start(false)
	if r.k.served[long] != nil || !strings.Contains(r.k.problems[long], "bytes long") || r.k.served["b"] == nil {
		t.Errorf("served %v, problems %v", len(r.k.served), r.k.problems)
	}
}

// A socket name is checked again here, whatever the server sent.
func TestServerNamesChecked(t *testing.T) {
	r, _ := ready(t, "../x", "", "UP", "good", strings.Repeat("a", 49), "good")
	if len(r.k.served) != 1 || r.k.served["good"] == nil {
		t.Errorf("served %v", len(r.k.served))
	}
	if entries, _ := os.ReadDir(r.p.endpoints()); len(entries) != 1 {
		t.Errorf("%d folders", len(entries))
	}
}

// T-K-13: after one "unknown" no new request is sent on, and the next question
// is five minutes away. T-K-8 is in serve_test.go.
func TestStopsAfterUnknown(t *testing.T) {
	r, f := ready(t, "a")
	f.set(func() { f.data = gate(401, "MACHINE_UNKNOWN", "a1b2c3d4") })
	r.want(r.ask("a", "GET", "/v1/whoami", ""), 503, "NOT_SET_UP")
	if d := r.delay(); d != pollStopped {
		t.Errorf("next question in %v", d)
	}
	n := f.total()
	for range 20 {
		r.want(r.ask("a", "GET", "/v1/whoami", ""), 503, "NOT_SET_UP")
	}
	if f.total() != n {
		t.Errorf("%d more requests were sent", f.total()-n)
	}
	// Only an active answer resumes.
	f.set(func() { f.data, f.config = nil, gate(401, "MACHINE_UNKNOWN", "a1b2c3d4") })
	r.reload()
	r.want(r.ask("a", "GET", "/v1/whoami", ""), 503, "NOT_SET_UP")
	f.set(func() { f.config = nil })
	r.reload()
	r.want(r.ask("a", "GET", "/v1/whoami", ""), 200, "")
}

// T-K-13: an "unknown" that the gate did not mark changes nothing.
func TestUnmarkedUnknownIsAHandlerAnswer(t *testing.T) {
	r, f := ready(t, "a")
	f.set(func() {
		f.data = func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(401)
			io.WriteString(w, `{"code":"MACHINE_UNKNOWN"}`)
		}
	})
	r.want(r.ask("a", "GET", "/v1/whoami", ""), 401, "MACHINE_UNKNOWN")
	if !r.k.admitting() {
		t.Error("forwarding stopped")
	}
}

// T-K-13, overlap: requests already under way finish; no new one is admitted.
func TestOverlapAtUnknown(t *testing.T) {
	r, f := ready(t, "a")
	release := make(chan struct{})
	f.set(func() {
		f.data = func(w http.ResponseWriter, req *http.Request) {
			if req.Method == "POST" {
				<-release
				io.WriteString(w, `{"values":{}}`)
				return
			}
			gate(401, "MACHINE_UNKNOWN", "")(w, req)
		}
	})
	var wg sync.WaitGroup
	results := make(chan gotReply, 4)
	for range 4 {
		wg.Add(1)
		go func() { defer wg.Done(); results <- r.ask("a", "POST", "/v1/resolve", oneRef) }()
	}
	r.eventually("four under way", func() bool { reqs, _ := f.seen(); return len(reqs) == 4 })
	r.want(r.ask("a", "GET", "/v1/whoami", ""), 503, "NOT_SET_UP")
	r.want(r.ask("a", "GET", "/v1/whoami", ""), 503, "NOT_SET_UP")
	close(release)
	wg.Wait()
	for range 4 {
		r.want(<-results, 200, "")
	}
	if reqs, _ := f.seen(); len(reqs) != 5 {
		t.Errorf("%d requests, want the four and the fifth", len(reqs))
	}
	if r.k.admitting() {
		t.Error("a late answer resumed forwarding")
	}
}

// T-K-13, reload: a late answer for an older key neither resumes nor stops.
func TestLateAnswerAfterReload(t *testing.T) {
	for name, late := range map[string]http.HandlerFunc{
		"ok": func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "{}") }, "unknown": gate(401, "MACHINE_UNKNOWN", ""),
	} {
		r, f := ready(t, "a")
		release := make(chan struct{})
		f.set(func() {
			f.data = func(w http.ResponseWriter, req *http.Request) { <-release; late(w, req) }
			f.config = gate(401, "MACHINE_UNKNOWN", "")
		})
		done := make(chan gotReply, 1)
		go func() { done <- r.ask("a", "GET", "/v1/whoami", "") }()
		r.eventually("under way", func() bool { reqs, _ := f.seen(); return len(reqs) == 1 })
		r.reload() // the key is dead
		r.write(r.p.machine, f.enrolment(testID))
		r.reload() // another one, not confirmed
		close(release)
		<-done
		if r.k.admitting() {
			t.Errorf("%s: the late answer resumed forwarding", name)
		}
		f.set(func() { f.data, f.config = nil, nil })
		r.reload()
		if r.want(r.ask("a", "GET", "/v1/whoami", ""), 200, ""); !r.k.admitting() {
			t.Errorf("%s: not resumed by an active answer", name)
		}
	}
}

// T-K-13, reload: the old key's "unknown", arriving late, does not stop the new.
func TestLateUnknownDoesNotStopNewKey(t *testing.T) {
	r, f := ready(t, "a")
	release := make(chan struct{})
	f.set(func() {
		f.data = func(w http.ResponseWriter, req *http.Request) { <-release; gate(401, "MACHINE_UNKNOWN", "")(w, req) }
	})
	done := make(chan gotReply, 1)
	go func() { done <- r.ask("a", "GET", "/v1/whoami", "") }()
	r.eventually("under way", func() bool { reqs, _ := f.seen(); return len(reqs) == 1 })
	r.write(r.p.machine, f.enrolment(testID))
	r.reload()
	close(release)
	r.want(<-done, 503, "NOT_SET_UP")
	if !r.k.admitting() {
		t.Error("the new key was stopped")
	}
	f.set(func() { f.data = nil })
	r.want(r.ask("a", "GET", "/v1/whoami", ""), 200, "")
}

// Nothing older than TLS 1.3 is spoken.
func TestTLSVersion(t *testing.T) {
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	ts.Config.ErrorLog = newRig(t).newLog()
	ts.TLS = &tls.Config{MaxVersion: tls.VersionTLS12}
	ts.StartTLS()
	defer ts.Close()
	f := &fakeServer{T: t, ts: ts}
	cred, err := newCredential(f.enrolment(testID))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cred.do(t.Context(), "GET", "/v1/whoami", nil, cred.authorize); !errors.Is(err, errUnreachable) {
		t.Errorf("a TLS 1.2 server: %v", err)
	}
}

// T-K-17: not enrolled is a healthy state.
func TestNotEnrolled(t *testing.T) {
	r := newRig(t)
	r.start(true)
	if entries, _ := os.ReadDir(r.p.endpoints()); len(entries) != 0 {
		t.Error("a socket exists")
	}
	r.cancel()

	f := newFake(t, "a")
	r.cache(testID, "a")
	r.start(true)
	r.want(r.ask("a", "GET", "/v1/whoami", ""), 503, "NOT_SET_UP")
	r.write(r.p.machine, f.enrolment(testID))
	r.reload()
	r.want(r.ask("a", "GET", "/v1/whoami", ""), 200, "")
}

// Cached sockets served while not enrolled were another machine's: they close.
func TestNotEnrolledThenAnotherMachine(t *testing.T) {
	f := newFake(t)
	f.config = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) }
	r := newRig(t)
	r.cache("mch_ffffffffffff", "a")
	r.start(true)
	r.write(r.p.machine, f.enrolment(testID))
	r.reload()
	if len(r.k.served) != 0 {
		t.Error("another machine's socket is still served")
	}
}

// T-K-19: a staged enrolment the server confirmed is used, at every start,
// whatever its age. One that waits is not.
func TestStagedEnrolment(t *testing.T) {
	for _, live := range []bool{true, false} {
		for _, status := range []string{"active", "awaiting_confirm"} {
			t.Run(fmt.Sprintf("live %v, staged %s", live, status), func(t *testing.T) {
				f := newFake(t)
				staged := f.enrolment(testID)
				staged.StagedAt = time.Now().Add(-time.Hour)
				f.config = func(w http.ResponseWriter, req *http.Request) {
					if strings.HasSuffix(req.Header.Get("Authorization"), staged.Key) {
						fmt.Fprintf(w, `{"status":%q,"name":"nas","sockets":["a"]}`, status)
						return
					}
					gate(401, "MACHINE_UNKNOWN", "")(w, req)
				}
				r := newRig(t)
				if live {
					r.write(r.p.machine, f.enrolment(testID))
				}
				r.write(r.p.staged(), staged)
				for range 3 { // start, and twice again
					r.start(true)
					if got := r.k.admitting(); got != (status == "active") {
						t.Fatalf("used: %v", got)
					}
					if status == "active" {
						r.want(r.ask("a", "GET", "/v1/whoami", ""), 200, "")
						if !strings.Contains(r.logs.String(), "run 'phoenix-local enroll --finish'") {
							t.Error("the log does not say how to finish")
						}
					}
					r.cancel()
				}
				if status != "active" {
					return
				}
				// A reload with nothing new keeps it; finishing it is seamless.
				r.start(true)
				r.reload()
				r.want(r.ask("a", "GET", "/v1/whoami", ""), 200, "")
				if err := os.Rename(r.p.staged(), r.p.machine); err != nil {
					t.Fatal(err)
				}
				r.reload()
				if r.want(r.ask("a", "GET", "/v1/whoami", ""), 200, ""); r.k.cur != r.k.live {
					t.Error("still the staged one")
				}
			})
		}
	}
}

// A staged enrolment also takes over when a caller's request finds the key dead.
func TestStagedTakesOverAtOnce(t *testing.T) {
	f := newFake(t, "a")
	r := newRig(t)
	live, staged := f.enrolment(testID), f.enrolment(testID)
	r.write(r.p.machine, live)
	r.start(true)
	r.write(r.p.staged(), staged)
	f.set(func() {
		f.data = func(w http.ResponseWriter, req *http.Request) {
			if strings.HasSuffix(req.Header.Get("Authorization"), live.Key) {
				gate(401, "MACHINE_UNKNOWN", "")(w, req)
				return
			}
			io.WriteString(w, "{}")
		}
	})
	r.want(r.ask("a", "GET", "/v1/whoami", ""), 503, "NOT_SET_UP")
	r.delay()
	r.want(r.ask("a", "GET", "/v1/whoami", ""), 200, "")
}

// T-K-20: after a move to another server nothing goes to the old one.
func TestMoveToAnotherServer(t *testing.T) {
	r, old := ready(t, "a")
	fresh := newFake(t, "b")
	m := fresh.enrolment("mch_ffffffffffff")
	fresh.config = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) }
	n := old.total()
	r.write(r.p.machine, m)
	r.reload()
	if len(r.k.served) != 0 {
		t.Error("the old record's sockets are still served")
	}
	fresh.set(func() { fresh.config = nil })
	r.reload()
	r.want(r.ask("b", "GET", "/v1/whoami", ""), 200, "")
	if old.total() != n {
		t.Error("the old server got a request")
	}
	r.cancel()
	r.start(false)
	if r.k.served["b"] == nil || r.k.served["a"] != nil {
		t.Error("the cache is not the new machine's")
	}
}

// A reload that cannot read the file carries on; a file that cannot be used at
// start stops it.
func TestBadMachineFile(t *testing.T) {
	r, _ := ready(t, "a")
	os.WriteFile(r.p.machine, []byte("{"), 0640)
	r.reload()
	r.want(r.ask("a", "GET", "/v1/whoami", ""), 200, "")
	for name, m := range map[string]*machineFile{
		"http":   {Server: "http://x", CAPEM: "system", MachineID: testID, Key: machine.NewKey()},
		"path":   {Server: "https://x/y", CAPEM: "system", MachineID: testID, Key: machine.NewKey()},
		"user":   {Server: "https://u@x", CAPEM: "system", MachineID: testID, Key: machine.NewKey()},
		"no CA":  {Server: "https://x", MachineID: testID, Key: machine.NewKey()},
		"no id":  {Server: "https://x", CAPEM: "system", Key: machine.NewKey()},
		"bad id": {Server: "https://x", CAPEM: "system", MachineID: "x", Key: machine.NewKey()},
		"no key": {Server: "https://x", CAPEM: "system", MachineID: testID},
	} {
		r := newRig(t)
		r.write(r.p.machine, m)
		err := newKeeper(r.opt, r.newLog()).start()
		if !errors.As(err, new(checkError)) || (m.Key != "" && strings.Contains(err.Error(), m.Key)) {
			t.Errorf("%s: not refused, or the key was shown", name)
		}
	}
}

// T-K-22: READY=1 once every socket was tried, also with one that cannot be.
func TestNotifyReady(t *testing.T) {
	r := newRig(t)
	r.write(r.p.machine, deadServer(t))
	r.cache(testID, "a", "bad")
	os.MkdirAll(r.p.leaf("bad"), 0700)
	os.Chmod(r.p.endpoints(), 0700)
	long := "c" + strings.Repeat("d", 47)
	r.cache(testID, "a", "bad", long, "z")
	for _, name := range []string{filepath.Join(r.p.settings(), "n"), "@phxl-" + filepath.Base(filepath.Dir(r.p.state))} {
		c, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: name, Net: "unixgram"})
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv("NOTIFY_SOCKET", name)
		k := newKeeper(r.opt, r.newLog())
		count, early := 0, 0
		k.opt.onBind = func(string) {
			if count++; count == 4 { // the last one is only starting
				c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
				early, _ = c.Read(make([]byte, 64))
			}
		}
		signals := make(chan os.Signal, 1)
		done := make(chan error, 1)
		go func() { done <- k.run(signals) }()
		tried := func() int {
			k.mu.Lock()
			defer k.mu.Unlock()
			return len(k.served) + len(k.problems)
		}
		for end := time.Now().Add(5 * time.Second); tried() < 4; time.Sleep(time.Millisecond) {
			select {
			case err := <-done:
				t.Fatalf("it ended: %v", err)
			default:
			}
			if time.Now().After(end) {
				t.Fatal("not every socket was tried")
			}
		}
		if early != 0 {
			t.Error("ready before the last socket was tried")
		}
		buf := make([]byte, 64)
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, _ := c.Read(buf)
		if string(buf[:n]) != "READY=1" {
			t.Errorf("notified %q", buf[:n])
		}
		k.mu.Lock()
		if k.served["a"] == nil || k.problems["bad"] == "" || k.served["z"] == nil || k.served[long] == nil {
			t.Error("ready before every socket was tried")
		}
		k.mu.Unlock()
		signals <- syscall.SIGTERM
		if err := <-done; err != nil {
			t.Error(err)
		}
		c.Close()
	}
	t.Setenv("NOTIFY_SOCKET", "")
	if err := notifyReady(); err != nil {
		t.Error(err)
	}
}

// Other answers to the config question change nothing and back off.
func TestConfigBackoff(t *testing.T) {
	r, f := ready(t, "a")
	for name, h := range map[string]http.HandlerFunc{
		"429": gate(429, "MACHINE_RATE_LIMITED", ""), "address": gate(403, "MACHINE_ADDRESS", "a1b2c3d4"),
		"500": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) }, "nonsense": func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "x") },
		"unmarked": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(401)
			io.WriteString(w, `{"code":"MACHINE_UNKNOWN"}`)
		},
	} {
		f.set(func() { f.config = h })
		r.k.reload()
		if d := r.delay(); d > backoffMax || d < backoffMin || !r.k.admitting() || r.k.served["a"] == nil {
			t.Errorf("%s: wait %v, forwarding %v", name, d, r.k.admitting())
		}
	}
	backoff := backoffMin
	var waits []time.Duration
	for range 7 {
		waits = append(waits, r.k.poll(t.Context(), &backoff))
	}
	if waits[0] != 2*time.Second || waits[1] != 4*time.Second || waits[6] != time.Minute {
		t.Errorf("waits %v", waits)
	}
}

// T-K-16: proxy settings in the environment are ignored.
func TestNoProxy(t *testing.T) {
	hits := 0
	proxy := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits++ }))
	defer proxy.Close()
	for _, v := range []string{"HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"} {
		t.Setenv(v, proxy.URL)
	}
	f := newFake(t, "a")
	cred, err := newCredential(f.enrolment(testID))
	if err != nil {
		t.Fatal(err)
	}
	if cred.client.Transport.(*http.Transport).Proxy != nil || cred.fetchConfig(t.Context()).state != configActive || hits != 0 {
		t.Errorf("%d requests went to the proxy", hits)
	}
}

// T-K-8: the facts are exactly the socket and the user, for every socket at
// once, and each caller gets the answer to its own.
func TestFacts(t *testing.T) {
	r, f := ready(t, "a", "b", "c")
	f.set(func() {
		f.data = func(w http.ResponseWriter, req *http.Request) {
			b, _ := base64.RawURLEncoding.DecodeString(req.Header.Get("X-Phoenix-Caller"))
			time.Sleep(5 * time.Millisecond)
			w.Write(b)
		}
	})
	var wg sync.WaitGroup
	for _, n := range []string{"a", "b", "c"} {
		for range 2 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				want := fmt.Sprintf(`{"v":1,"socket":%q,"uid":%d}`, n, os.Getuid())
				if g := r.ask(n, "GET", "/v1/whoami", ""); g.body != want {
					t.Errorf("facts of %s: %s", n, g.body)
				}
			}()
		}
	}
	wg.Wait()
}

// A caller still sending when its socket was closed gets nothing, whatever the
// name means by then.
func TestOldConnectionDoesNotGetNewCredential(t *testing.T) {
	for _, same := range []bool{true, false} { // the same name on the new record, or none
		r, old := ready(t, "a")
		c, err := net.Dial("unix", r.p.sock("a"))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		io.WriteString(c, "POST /v1/resolve HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\n")
		r.eventually("connected", func() bool { r.k.gauge.mu.Lock(); defer r.k.gauge.mu.Unlock(); return r.k.gauge.total == 1 })
		fresh := newFake(t)
		if same {
			fresh.sockets = []string{"a"}
		}
		r.write(r.p.machine, fresh.enrolment("mch_ffffffffffff"))
		r.reload()
		io.WriteString(c, "{}")
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		b, _ := io.ReadAll(c)
		if g := parse(string(b)); g.status == 200 {
			t.Errorf("same name %v: answered", same)
		}
		n, _ := fresh.seen()
		o, _ := old.seen()
		if len(n)+len(o) != 0 {
			t.Errorf("same name %v: a request was sent", same)
		}
		if same {
			r.want(r.ask("a", "GET", "/v1/whoami", ""), 200, "")
		}
	}
}

// A config answer that was under way when something newer happened counts for
// nothing: not "active" after the key was refused, not "unknown" after a reload.
func TestLateConfigAnswers(t *testing.T) {
	// hold makes the next config question wait.
	hold := func(f *fakeServer, late http.HandlerFunc) (asked, release chan struct{}) {
		asked, release = make(chan struct{}), make(chan struct{})
		var once sync.Once
		f.set(func() {
			normal := f.config
			f.config = func(w http.ResponseWriter, req *http.Request) {
				first := false
				once.Do(func() { first = true })
				if first {
					close(asked)
					<-release
					late(w, req)
					return
				}
				if normal == nil {
					fmt.Fprint(w, `{"status":"active","name":"nas","sockets":["a"]}`)
					return
				}
				normal(w, req)
			}
		})
		return asked, release
	}
	active := func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"status":"active","name":"nas","sockets":["a"]}`)
	}

	// Active, then refused through a caller, then the active answer arrives.
	r, f := ready(t, "a")
	f.config = gate(401, "MACHINE_UNKNOWN", "")
	asked, release := hold(f, active)
	r.k.reload()
	<-asked
	f.set(func() { f.data = gate(401, "MACHINE_UNKNOWN", "") })
	r.want(r.ask("a", "GET", "/v1/whoami", ""), 503, "NOT_SET_UP")
	close(release)
	if d := r.delay(); d != pollStopped || r.k.admitting() {
		t.Errorf("after a late active: wait %v, forwarding %v", d, r.k.admitting())
	}

	// Unknown for the old key, arriving after a reload; a staged file is there.
	r, f = ready(t, "a")
	asked, release = hold(f, gate(401, "MACHINE_UNKNOWN", ""))
	r.k.reload()
	<-asked
	r.write(r.p.machine, f.enrolment(testID))
	r.write(r.p.staged(), f.enrolment(testID))
	r.k.reload()
	want := r.k.live
	close(release)
	r.delay()
	r.eventually("settled", func() bool { r.k.mu.Lock(); defer r.k.mu.Unlock(); return !r.k.stopped })
	if r.k.mu.Lock(); r.k.cur != want || r.k.cur.file.sameEnrolment(stagedOf(t, r)) {
		t.Error("a late answer for the old key replaced the new one")
	}
	r.k.mu.Unlock()

	// A refusal of the old key does not make the new one wait five minutes.
	r, f = ready(t, "a")
	asked, release = hold(f, active)
	r.k.reload()
	<-asked // the loop is busy
	f.set(func() { f.data = gate(401, "MACHINE_UNKNOWN", "") })
	r.ask("a", "GET", "/v1/whoami", "")
	f.set(func() { f.data = nil })
	r.write(r.p.machine, f.enrolment(testID))
	r.k.reload()
	close(release)
	if d := r.delay(); d == pollStopped {
		t.Error("the new key waits for five minutes")
	}
	r.want(r.ask("a", "GET", "/v1/whoami", ""), 200, "")
}

func stagedOf(t *testing.T, r *rig) *machineFile {
	t.Helper()
	m, err := readMachineFile(r.p.staged())
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// T-K-19e: a confirmed enrolment for another server is used while the old one
// gives no usable answer, at every start, and then kept until a reload decides
// again. Each key only ever goes to its own server.
func TestStagedForAnotherServer(t *testing.T) {
	bad := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) }
	old, fresh := newFake(t, "a"), newFake(t, "a", "b")
	old.config = bad
	r := newRig(t)
	live, staged := old.enrolment(testID), fresh.enrolment("mch_ffffffffffff")
	staged.StagedAt = time.Now().Add(-time.Hour)
	r.write(r.p.machine, live)
	r.write(r.p.staged(), staged)
	using := func() *machineFile { r.k.mu.Lock(); defer r.k.mu.Unlock(); return r.k.cur.file }
	for range 3 {
		r.start(true)
		if !using().sameEnrolment(staged) || !r.k.admitting() {
			t.Fatal("the staged one is not used")
		}
		r.want(r.ask("b", "GET", "/v1/whoami", ""), 200, "")
		r.cancel()
	}
	// The old server comes back: no flapping, until a reload decides again.
	r.start(true)
	old.set(func() { old.config = nil })
	backoff := backoffMin
	for range 3 {
		r.k.poll(t.Context(), &backoff)
		if !using().sameEnrolment(staged) {
			t.Fatal("it went back by itself")
		}
	}
	r.reload()
	if !using().sameEnrolment(live) {
		t.Error("a reload did not decide again")
	}
	r.want(r.ask("a", "GET", "/v1/whoami", ""), 200, "")
	// Old one active from the start: the staged one waits for --finish.
	r.cancel()
	r.start(true)
	if !using().sameEnrolment(live) {
		t.Error("the staged one was preferred")
	}
	// A refusal that is an answer does not bring the staged one in.
	for _, h := range []http.HandlerFunc{gate(403, "MACHINE_ADDRESS", ""), gate(429, "MACHINE_RATE_LIMITED", "")} {
		old.set(func() { old.config = h })
		r.reload()
		if !using().sameEnrolment(live) {
			t.Error("a refusal brought the staged one in")
		}
	}
	// Gone for good.
	r.cancel()
	old.ts.Close()
	r.start(true)
	if !using().sameEnrolment(staged) {
		t.Error("not used although the old server is gone")
	}
	for name, c := range map[string]struct {
		f    *fakeServer
		mine *machineFile
	}{"old": {old, live}, "new": {fresh, staged}} {
		if got := c.f.keys(); len(got) != 1 || !got["PhoenixMachine "+c.mine.MachineID+":"+c.mine.Key] {
			t.Errorf("the %s server saw %d keys, or another one's", name, len(got))
		}
	}
	// Not confirmed, or its CA does not match: not used, nothing sent there.
	fresh2 := newFake(t)
	for name, change := range map[string]func(m *machineFile){
		"waiting": func(*machineFile) {
			fresh2.config = func(w http.ResponseWriter, _ *http.Request) {
				io.WriteString(w, `{"status":"awaiting_confirm","name":"nas"}`)
			}
		},
		"other CA": func(m *machineFile) { m.CAPEM = newOtherCA(t) },
	} {
		r := newRig(t)
		r.write(r.p.machine, live) // its server is gone
		m := fresh2.enrolment("mch_ffffffffffff")
		change(m)
		r.write(r.p.staged(), m)
		r.start(true)
		r.k.mu.Lock()
		if !r.k.cur.file.sameEnrolment(live) {
			t.Errorf("%s: used", name)
		}
		r.k.mu.Unlock()
	}
}

// A staged enrolment that dies while in use leads back to the live one.
func TestStagedDies(t *testing.T) {
	f := newFake(t, "a")
	r := newRig(t)
	live, staged := f.enrolment(testID), f.enrolment(testID)
	dead := ""
	f.config = func(w http.ResponseWriter, req *http.Request) {
		if strings.HasSuffix(req.Header.Get("Authorization"), dead) {
			gate(401, "MACHINE_UNKNOWN", "")(w, req)
			return
		}
		fmt.Fprint(w, `{"status":"active","name":"nas","sockets":["a"]}`)
	}
	dead = live.Key
	r.write(r.p.machine, live)
	r.write(r.p.staged(), staged)
	r.start(true)
	f.set(func() { dead = staged.Key })
	backoff := backoffMin
	for r.k.poll(t.Context(), &backoff) == again {
	}
	r.k.mu.Lock()
	defer r.k.mu.Unlock()
	if r.k.stopped || !r.k.cur.file.sameEnrolment(live) {
		t.Error("not back on the live one")
	}
}

// A folder changed or replaced under a served socket: no longer served as it
// was, and nothing of the replacement is touched.
func TestServedLeafIsChecked(t *testing.T) {
	for name, do := range map[string]func(r *rig){
		"mode": func(r *rig) { os.Chmod(r.p.leaf("a"), 0777) },
		"symlink": func(r *rig) {
			os.Rename(r.p.leaf("a"), r.p.leaf("a")+".old")
			os.Symlink(r.p.settings(), r.p.leaf("a"))
		},
		"replaced": func(r *rig) {
			os.Rename(r.p.leaf("a"), r.p.leaf("a")+".old")
			os.Mkdir(r.p.leaf("a"), 0700)
			os.WriteFile(r.p.sock("a"), []byte("mine"), 0600)
		},
	} {
		for _, drop := range []bool{false, true} { // the server also drops the name
			r, f := ready(t, "a", "b")
			do(r)
			before, _ := os.Lstat(r.p.leaf("a"))
			if drop {
				f.set(func() { f.sockets = []string{"b"} })
			}
			r.reload()
			r.k.mu.Lock()
			served := r.k.served["a"] != nil
			r.k.mu.Unlock()
			after, _ := os.Lstat(r.p.leaf("a"))
			if served || before.Mode() != after.Mode() {
				t.Errorf("%s, dropped %v: served %v, mode %v", name, drop, served, after.Mode())
			}
			if name == "mode" && idOf(r.p.sock("a")) == (fileID{}) {
				t.Errorf("dropped %v: the socket file of a folder that is not right was removed", drop)
			}
			if b, err := os.ReadFile(r.p.sock("a")); name == "replaced" && string(b) != "mine" {
				t.Errorf("%s, dropped %v: the replacement was touched: %v", name, drop, err)
			}
			r.want(r.ask("b", "GET", "/v1/whoami", ""), 200, "")
		}
	}
	// A socket file that went missing is made again.
	r, _ := ready(t, "a")
	os.Remove(r.p.sock("a"))
	r.reload()
	r.want(r.ask("a", "GET", "/v1/whoami", ""), 200, "")
}

// An active answer without a list is not an empty list.
func TestActiveNeedsSockets(t *testing.T) {
	r, f := ready(t, "a")
	for _, body := range []string{`{"status":"active","name":"nas"}`, `{"status":"active","name":"nas","sockets":null}`, `{"status":"active","sockets":"a"}`} {
		f.set(func() { f.config = func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, body) } })
		r.reload()
		r.want(r.ask("a", "GET", "/v1/whoami", ""), 200, "")
	}
	f.set(func() {
		f.config = func(w http.ResponseWriter, _ *http.Request) {
			io.WriteString(w, `{"status":"active","name":"nas","sockets":[]}`)
		}
	})
	r.reload()
	if _, err := os.Lstat(r.p.sock("a")); err == nil {
		t.Error("an empty list is not taken")
	}
}

// The service's own folder may hold anything: no link is followed, no pipe
// waited for, nothing endless read.
func TestHostileStateFolder(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "cache")
	if err := writeSocketCache(outside, testID, []string{"stolen"}, false); err != nil {
		t.Fatal(err)
	}
	for name, do := range map[string]func(r *rig){
		"link": func(r *rig) { os.Symlink(outside, r.p.cache()) },
		"pipe": func(r *rig) { syscall.Mkfifo(r.p.cache(), 0600) },
		"big":  func(r *rig) { os.WriteFile(r.p.cache(), []byte(strings.Repeat(" ", maxFile+1)), 0600) },
	} {
		r := newRig(t)
		r.write(r.p.machine, deadServer(t))
		do(r)
		var out strings.Builder
		if err := cmdStatus(r.p, serviceOwners, &out); err != nil || strings.Contains(out.String(), "stolen") {
			t.Errorf("%s: status: %v", name, err)
		}
		r.start(false)
		if len(r.k.served) != 0 {
			t.Errorf("%s: served", name)
		}
		r.cancel()
	}
	r := newRig(t)
	os.Symlink("/", r.p.endpoints())
	if hasEntries(r.p.endpoints()) {
		t.Error("a linked folder was read")
	}
}

// status tells what the service is really doing.
func TestStatus(t *testing.T) {
	show := func(r *rig) string {
		var out strings.Builder
		if err := cmdStatus(r.p, serviceOwners, &out); err != nil {
			t.Error(err)
		}
		return out.String()
	}
	r := newRig(t)
	r.cache(testID, "a")
	r.start(true)
	if s := show(r); !strings.Contains(s, "enrolled:  no") || !strings.Contains(s, "socket a: ok") {
		t.Error("cache only")
	}
	for _, withLive := range []bool{true, false} {
		f := newFake(t)
		staged := f.enrolment(testID)
		f.config = func(w http.ResponseWriter, req *http.Request) {
			if !strings.HasSuffix(req.Header.Get("Authorization"), staged.Key) {
				gate(401, "MACHINE_UNKNOWN", "")(w, req)
				return
			}
			io.WriteString(w, `{"status":"active","name":"nas","sockets":["a"]}`)
		}
		r := newRig(t)
		if withLive {
			r.write(r.p.machine, f.enrolment(testID))
		}
		r.write(r.p.staged(), staged)
		r.start(true)
		s := show(r)
		for what, ok := range map[string]bool{
			"staged": strings.Contains(s, "the staged enrolment is confirmed"), "socket": strings.Contains(s, "socket a: ok"),
			"no key": !strings.Contains(s, staged.Key), "enrolled": strings.Contains(s, "enrolled:  no") != withLive,
		} {
			if !ok {
				t.Errorf("live %v: %s", withLive, what)
			}
		}
	}
	r, _ = ready(t, "a", strings.Repeat("a", 48))
	long := r.p
	long.state = filepath.Join(r.p.state, strings.Repeat("x", 80))
	if why := socketStatus(long, "a"); !strings.Contains(why, "bytes long") {
		t.Errorf("too long: %q", why)
	}
	r.cancel()
	if s := show(r); !strings.Contains(s, "socket a: not served") {
		t.Error("stopped")
	}

	// On a staged one for another server when the old server is back: what is
	// really served is shown, and what is not is not called ok.
	old, fresh := newFake(t, "oldone"), newFake(t, "newone")
	old.config = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) }
	r = newRig(t)
	r.write(r.p.machine, old.enrolment(testID))
	r.write(r.p.staged(), fresh.enrolment("mch_ffffffffffff"))
	r.start(true)
	old.set(func() { old.config = nil })
	if s := show(r); !strings.Contains(s, "socket newone: ok") || !strings.Contains(s, "socket oldone: not there yet") {
		t.Error("while on the staged one")
	}
	os.Remove(r.p.cache())
	if s := show(r); !strings.Contains(s, "socket newone: ok") {
		t.Error("the staged one's own list is not shown")
	}
	r.cancel()
	if s := show(r); !strings.Contains(s, "socket newone: not served") || strings.Contains(s, ": ok") {
		t.Error("stopped, staged")
	}
}

// Root's commands look at nothing below a folder that was swapped for a link.
func TestLinkedEndpoints(t *testing.T) {
	r, _ := ready(t, "a")
	r.cancel()
	outside, err := os.MkdirTemp("/tmp", "phxo")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(outside)
	os.Mkdir(filepath.Join(outside, "a"), 0700) // itself wrong, so a look would show
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(outside, "a", "phoenix.sock"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	os.RemoveAll(r.p.endpoints())
	os.Symlink(outside, r.p.endpoints())
	var out strings.Builder
	if err := cmdStatus(r.p, serviceOwners, &out); err != nil || strings.Contains(out.String(), ": ok") {
		t.Errorf("status: %v", err)
	}
	out.Reset()
	if err := cmdDoctor(r.p, systemAccounts, serviceOwners, "", &out); err == nil || strings.Contains(out.String(), "socket a") {
		t.Errorf("doctor: %v", err)
	}
	l.SetDeadline(time.Now().Add(100 * time.Millisecond))
	if c, err := l.Accept(); err == nil {
		c.Close()
		t.Error("something connected to a socket outside")
	}
}

// R: a reload chooses what a fresh start from the same files would.
func TestReloadIsLikeAStart(t *testing.T) {
	bad := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) }
	for name, c := range map[string]struct {
		noLive bool
		do     func(r *rig, old, fresh *fakeServer)
		want   string // live, staged, other or none
	}{
		"unchanged":           {want: "staged"},
		"live active":         {do: func(_ *rig, old, _ *fakeServer) { old.set(func() { old.config = nil }) }, want: "live"},
		"live: wrong address": {do: func(_ *rig, old, _ *fakeServer) { old.set(func() { old.config = gate(403, "MACHINE_ADDRESS", "") }) }, want: "live"},
		"live: too often": {do: func(_ *rig, old, _ *fakeServer) {
			old.set(func() { old.config = gate(429, "MACHINE_RATE_LIMITED", "") })
		}, want: "live"},
		"live: marked 500": {do: func(_ *rig, old, _ *fakeServer) { old.set(func() { old.config = gate(500, "MACHINE_ADDRESS", "") }) }, want: "staged"},
		"live: unknown":    {do: func(_ *rig, old, _ *fakeServer) { old.set(func() { old.config = gate(401, "MACHINE_UNKNOWN", "") }) }, want: "staged"},
		"both gone": {do: func(r *rig, old, _ *fakeServer) {
			old.set(func() { old.config = gate(401, "MACHINE_UNKNOWN", "") })
			os.Remove(r.p.staged())
		}, want: "live stopped"},
		"staged removed":         {do: func(r *rig, _, _ *fakeServer) { os.Remove(r.p.staged()) }, want: "live"},
		"staged unreadable":      {do: func(r *rig, _, _ *fakeServer) { os.WriteFile(r.p.staged(), []byte("{"), 0640) }, want: "live"},
		"staged replaced":        {do: func(r *rig, _, fresh *fakeServer) { r.write(r.p.staged(), fresh.enrolment("mch_eeeeeeeeeeee")) }, want: "other"},
		"no live, unchanged":     {noLive: true, want: "staged"},
		"no live, removed":       {noLive: true, do: func(r *rig, _, _ *fakeServer) { os.Remove(r.p.staged()) }, want: "none"},
		"no live, replaced":      {noLive: true, do: func(r *rig, _, fresh *fakeServer) { r.write(r.p.staged(), fresh.enrolment("mch_eeeeeeeeeeee")) }, want: "other"},
		"no live, staged silent": {noLive: true, do: func(_ *rig, _, fresh *fakeServer) { fresh.set(func() { fresh.config = bad }) }, want: "none"},
	} {
		old, fresh := newFake(t, "a"), newFake(t, "a")
		old.config = bad
		r := newRig(t)
		live, staged := old.enrolment(testID), fresh.enrolment("mch_ffffffffffff")
		if !c.noLive {
			r.write(r.p.machine, live)
		}
		r.write(r.p.staged(), staged)
		r.start(true)
		which := func() string {
			r.k.mu.Lock()
			defer r.k.mu.Unlock()
			switch {
			case r.k.cur == nil:
				return "none"
			case r.k.cur.file.sameEnrolment(live) && r.k.stopped:
				return "live stopped"
			case r.k.cur.file.sameEnrolment(live):
				return "live"
			case r.k.cur.file.sameEnrolment(staged):
				return "staged"
			}
			return "other"
		}
		if which() != "staged" {
			t.Fatalf("%s: begins with %s", name, which())
		}
		if c.do != nil {
			c.do(r, old, fresh)
		}
		r.reload()
		got := which()
		r.cancel()
		r.start(true)
		if fresh := which(); got != c.want || got != fresh {
			t.Errorf("%s: reload %s, start %s, want %s", name, got, fresh, c.want)
		}
		r.cancel()
	}
}

// A staged enrolment that is the only one is asked about again soon when its
// server did not answer, as after a reboot before the network is up.
func TestOnlyStagedIsRetriedSoon(t *testing.T) {
	f := newFake(t, "a")
	f.config = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) }
	r := newRig(t)
	r.write(r.p.staged(), f.enrolment(testID))
	r.start(false)
	backoff := backoffMin
	if a, b := r.k.poll(t.Context(), &backoff), r.k.poll(t.Context(), &backoff); a != backoffMin || b != 2*backoffMin {
		t.Errorf("waits %v, %v", a, b)
	}
	f.set(func() { f.config = nil })
	if r.k.poll(t.Context(), &backoff); !r.k.admitting() {
		t.Error("not used")
	}
}

// A caller's refusal that belongs to an earlier time stops nothing now, even if
// the same credential is in use again.
func TestLateRefusalAfterRecovery(t *testing.T) {
	r, f := ready(t, "a")
	release := make(chan struct{})
	f.set(func() {
		f.data = func(w http.ResponseWriter, req *http.Request) { <-release; gate(401, "MACHINE_UNKNOWN", "")(w, req) }
	})
	done := make(chan gotReply, 1)
	go func() { done <- r.ask("a", "GET", "/v1/whoami", "") }()
	r.eventually("under way", func() bool { reqs, _ := f.seen(); return len(reqs) == 1 })
	f.set(func() { f.config = gate(401, "MACHINE_UNKNOWN", "") })
	r.reload() // refused
	f.set(func() { f.config = nil })
	r.reload() // and confirmed again
	close(release)
	r.want(<-done, 503, "NOT_SET_UP")
	if !r.k.admitting() {
		t.Error("a refusal from before stopped it")
	}
}

// A reload while an answer is on its way: the files of now count, not the answer.
func TestReloadDuringPoll(t *testing.T) {
	for _, withLive := range []bool{true, false} {
		for _, inUse := range []bool{true, false} {
			f, dead := newFake(t, "a"), newFake(t)
			dead.config = gate(401, "MACHINE_UNKNOWN", "")
			if !inUse {
				f.config = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) }
			}
			r := newRig(t)
			if withLive {
				r.write(r.p.machine, dead.enrolment(testID))
			}
			r.write(r.p.staged(), f.enrolment("mch_ffffffffffff"))
			r.start(true)
			if r.k.admitting() != inUse {
				t.Fatalf("live %v: begins in use %v", withLive, !inUse)
			}
			release, asked := make(chan struct{}), make(chan struct{}, 9)
			f.set(func() {
				f.config = func(w http.ResponseWriter, _ *http.Request) {
					asked <- struct{}{}
					<-release
					io.WriteString(w, `{"status":"active","name":"nas","sockets":["a"]}`)
				}
			})
			free := sync.OnceFunc(func() { close(release) })
			t.Cleanup(free)
			r.k.pollNow()
			select {
			case <-asked:
			case <-time.After(5 * time.Second):
				t.Fatal("the staged one was not asked about")
			}
			os.Remove(r.p.staged())
			r.k.reload()
			free()
			for end := time.Now().Add(5 * time.Second); r.delay() != pollStopped; {
				if time.Now().After(end) {
					t.Fatal("it did not settle")
				}
			}
			if r.k.admitting() {
				t.Errorf("live %v, in use %v: the removed staged one is used", withLive, inUse)
			}
			r.cancel()
		}
	}
}

// With only a staged enrolment, whatever a reload finds is what is used: nothing
// more goes to the one that was replaced, and one that was refused is asked again.
func TestReloadOnlyStaged(t *testing.T) {
	a, b := newFake(t, "a"), newFake(t, "a")
	b.config = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) }
	r := newRig(t)
	r.write(r.p.staged(), a.enrolment(testID))
	r.start(true)
	r.want(r.ask("a", "GET", "/v1/whoami", ""), 200, "")
	n := a.total()
	r.write(r.p.staged(), b.enrolment("mch_ffffffffffff"))
	r.reload()
	r.want(r.ask("a", "GET", "/v1/whoami", ""), 503, "NOT_SET_UP")
	r.k.pollNow()
	r.delay()
	if a.total() != n || r.k.admitting() {
		t.Error("the replaced one is still used")
	}
	b.set(func() { b.config = nil })
	r.k.pollNow()
	r.delay()
	r.want(r.ask("a", "GET", "/v1/whoami", ""), 200, "")
	if reqs, _ := b.seen(); len(reqs) != 1 || a.total() != n {
		t.Error("the new one is not used by itself")
	}

	b.set(func() { b.config = gate(401, "MACHINE_UNKNOWN", "") })
	r.k.pollNow()
	if d := r.delay(); d != pollStopped || r.k.admitting() {
		t.Fatalf("after a refusal: %v", d)
	}
	b.set(func() { b.config = nil })
	r.reload()
	r.want(r.ask("a", "GET", "/v1/whoami", ""), 200, "")
}

// Waits with a refused live enrolment grow while the staged one's server is
// silent, however that began, and start over after a good answer.
func TestStagedSilentWaits(t *testing.T) {
	live, staged := newFake(t, "a"), newFake(t, "a")
	silent := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) }
	live.config, staged.config = gate(401, "MACHINE_UNKNOWN", ""), silent
	r := newRig(t)
	r.write(r.p.machine, live.enrolment(testID))
	r.write(r.p.staged(), staged.enrolment("mch_ffffffffffff"))
	r.start(false)
	backoff := backoffMin
	grows := func(when string) {
		t.Helper()
		for i := range 3 {
			if d := r.k.poll(t.Context(), &backoff); d != backoffMin<<i {
				t.Errorf("%s, wait %d: %v", when, i, d)
			}
		}
	}
	grows("start")
	for _, f := range []*fakeServer{staged, live} {
		f.set(func() { f.config = nil })
		if d := r.k.poll(t.Context(), &backoff); d != r.opt.poll || backoff != backoffMin {
			t.Errorf("good: %v", d)
		}
		live.set(func() { live.config = gate(401, "MACHINE_UNKNOWN", "") })
		staged.set(func() { staged.config = silent })
		r.k.reload()
		grows("reload")
	}
}

// A refusal by the gate stops forwarding only with its own status.
func TestStopNeedsItsStatus(t *testing.T) {
	for code, statuses := range map[string][]int{"MACHINE_UNKNOWN": {400, 403, 500}, "MACHINE_NOT_CONFIRMED": {400, 401, 500}} {
		for _, status := range statuses {
			r, f := ready(t, "a")
			f.set(func() { f.data = gate(status, code, "") })
			r.want(r.ask("a", "GET", "/v1/whoami", ""), 503, "NOT_SET_UP")
			if !r.k.admitting() {
				t.Errorf("%d %s stopped it", status, code)
			}
		}
	}
}
