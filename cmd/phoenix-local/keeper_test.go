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
	r.start(false)
	ino := map[string]uint64{"a": inode(t, r.p.leaf("a")), "b": inode(t, r.p.leaf("b"))}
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

// T-K-5: a folder that is not right is left alone, named with the remedy, and
// the others are served.
func TestLeafProblems(t *testing.T) {
	for name, make := range map[string]func(r *rig){
		"symlink": func(r *rig) { os.Symlink(r.p.state, r.p.leaf("bad")) },
		"file":    func(r *rig) { os.WriteFile(r.p.leaf("bad"), nil, 0755) },
		"0700":    func(r *rig) { os.Mkdir(r.p.leaf("bad"), 0700) },
		"0777":    func(r *rig) { os.Mkdir(r.p.leaf("bad"), 0777); os.Chmod(r.p.leaf("bad"), 0777) },
		"setgid":  func(r *rig) { os.Mkdir(r.p.leaf("bad"), 0755); os.Chmod(r.p.leaf("bad"), 0755|os.ModeSetgid) },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			f := newFake(t, "bad", "good")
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
			r.want(r.ask("good", "GET", "/v1/whoami", ""), 200, "")
			var out strings.Builder
			if err := cmdStatus(r.p, &out); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), "socket bad: its folder is ") || !strings.Contains(out.String(), "remove the folder as root") || !strings.Contains(out.String(), "socket good: ok") {
				t.Errorf("status:\n%s", out.String())
			}
			if !strings.Contains(r.logs.String(), "socket bad: its folder is ") {
				t.Error("not in the log")
			}
			// Fixed and reloaded: served.
			os.RemoveAll(r.p.leaf("bad"))
			r.reload()
			r.want(r.ask("bad", "GET", "/v1/whoami", ""), 200, "")
		})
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
	if r.k.admit() == nil {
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
	if r.k.admit() != nil {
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
		if r.k.admit() != nil {
			t.Errorf("%s: the late answer resumed forwarding", name)
		}
		f.set(func() { f.data, f.config = nil, nil })
		r.reload()
		if r.want(r.ask("a", "GET", "/v1/whoami", ""), 200, ""); r.k.admit() == nil {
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
	if r.k.admit() == nil {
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
					if got := r.k.admit() != nil; got != (status == "active") {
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
	for _, name := range []string{filepath.Join(r.p.settings(), "n"), "@phxl-" + filepath.Base(filepath.Dir(r.p.state))} {
		c, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: name, Net: "unixgram"})
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv("NOTIFY_SOCKET", name)
		k := newKeeper(r.opt, r.newLog())
		signals := make(chan os.Signal, 1)
		done := make(chan error, 1)
		go func() { done <- k.run(signals) }()
		buf := make([]byte, 64)
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, _ := c.Read(buf)
		if string(buf[:n]) != "READY=1" {
			t.Errorf("notified %q", buf[:n])
		}
		k.mu.Lock()
		if k.served["a"] == nil || k.problems["bad"] == "" {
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
		if d := r.delay(); d > backoffMax || d < backoffMin || r.k.admit() == nil || r.k.served["a"] == nil {
			t.Errorf("%s: wait %v, forwarding %v", name, d, r.k.admit() != nil)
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

// T-K-8: the facts are exactly the socket and the user.
func TestFacts(t *testing.T) {
	r, f := ready(t, "a")
	r.want(r.ask("a", "GET", "/v1/whoami", ""), 200, "")
	reqs, _ := f.seen()
	b, err := base64.RawURLEncoding.DecodeString(reqs[0].Header.Get("X-Phoenix-Caller"))
	if want := fmt.Sprintf(`{"v":1,"socket":"a","uid":%d}`, os.Getuid()); err != nil || string(b) != want {
		t.Errorf("facts %s, want %s", b, want)
	}
}
