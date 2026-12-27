//go:build linux

package looker

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/phoenixsec/phoenix/internal/recognize"
)

// An ordinary login may look at its own processes, so most of this runs without
// root. For it, process 1 is out of bounds: a stand-in with the same view (this
// test's) takes its place. What needs another login or the real permission is in
// tests/e2e/scenario-36-recognize-programs.sh.

// TestMain lets the test program play the parts of other processes.
func TestMain(m *testing.M) {
	switch os.Getenv("LOOKER_TEST") {
	case "":
		os.Exit(m.Run())
	case "connect": // connect to argv[1] and wait to be told to end
		if root := os.Getenv("LOOKER_ROOT"); root != "" {
			if syscall.Chroot(root) != nil || syscall.Chdir("/") != nil {
				os.Exit(1)
			}
		}
		c, err := net.Dial("unix", os.Args[1])
		if err != nil {
			os.Exit(1)
		}
		defer c.Close()
		io.Copy(io.Discard, os.Stdin)
	case "locked":
		lockedMain()
	case "threads":
		threadsMain()
	}
	os.Exit(0)
}

// standIn is an Eye that takes this test's own process for process 1.
func standIn(t *testing.T) *Eye {
	t.Helper()
	old := first
	first = "/proc/" + strconv.Itoa(os.Getpid())
	t.Cleanup(func() { first = old })
	e, err := NewEye()
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// self is this test program playing a part.
func self(part string, args ...string) *exec.Cmd {
	c := exec.Command(os.Args[0], args...)
	c.Env = append(os.Environ(), "LOOKER_TEST="+part)
	return c
}

// connected starts "connect" as the given program and returns the service's side.
func connected(t *testing.T, change func(c *exec.Cmd)) (uid uint32, h *Handle, c *exec.Cmd, end func()) {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "s")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c = self("connect", sock)
	in, _ := c.StdinPipe()
	if change != nil {
		change(c)
	}
	if err := c.Start(); err != nil {
		t.Skipf("cannot start it here: %v", err)
	}
	end = func() { in.Close(); c.Wait() }
	t.Cleanup(end)
	l.SetDeadline(time.Now().Add(10 * time.Second))
	conn, err := l.AcceptUnix()
	if err != nil && (c.SysProcAttr != nil || filepath.Base(c.Path) == "unshare") {
		t.Skip("user namespaces give an ordinary login no rights here")
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	uid, h, err = Caller(conn)
	if errors.Is(err, ErrNoHandle) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Close)
	return uid, h, c, end
}

// copyOf puts a copy of the test program somewhere else.
func copyOf(t *testing.T, to string) string {
	t.Helper()
	b, err := os.ReadFile(os.Args[0])
	if err == nil {
		err = os.MkdirAll(filepath.Dir(to), 0755)
	}
	if err == nil {
		err = os.WriteFile(to, b, 0755)
	}
	if err != nil {
		t.Fatal(err)
	}
	return to
}

func walked(t *testing.T, s Seer, h *Handle, uid uint32) recognize.Facts {
	t.Helper()
	f, err := Walk(s, h, uid)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Chain) == 0 {
		t.Fatalf("no processes: %+v", f)
	}
	return f
}

func TestWalk(t *testing.T) {
	eye := standIn(t)
	dir := t.TempDir()
	file := copyOf(t, filepath.Join(dir, "claude"))
	uid, h, c, end := connected(t, func(c *exec.Cmd) { c.Path, c.Dir = file, dir })
	f := walked(t, eye, h, uid)
	want := recognize.Process{Program: recognize.Path{Path: file, State: recognize.OK}, Folder: recognize.Path{Path: dir, State: recognize.OK}, Normal: true}
	if uid != uint32(os.Getuid()) || f.UID != uid || f.Chain[0] != want {
		t.Errorf("the caller: %+v", f.Chain[0])
	}
	me, _ := os.Readlink("/proc/self/exe")
	if len(f.Chain) < 2 || f.Chain[1].Program.Path != me {
		t.Errorf("its parent is this test: %+v", f.Chain)
	}

	// Its file is replaced, as an update or an attacker would.
	copyOf(t, file+".new")
	if err := os.Rename(file+".new", file); err != nil {
		t.Fatal(err)
	}
	if p := walked(t, eye, h, uid).Chain[0]; p.Program != (recognize.Path{Path: file, State: recognize.Deleted}) {
		t.Errorf("a replaced program: %+v", p)
	}
	if !h.Alive() {
		t.Error("it runs")
	}
	if closed, err := Open(c.Process.Pid); err != nil {
		t.Error(err)
	} else if closed.Close(); closed.Alive() {
		t.Error("a closed handle says that it runs")
	}

	// It ends: nothing about it is told any more, whoever gets its number next.
	pid := c.Process.Pid
	end()
	if h.Alive() {
		t.Error("it has ended")
	}
	if _, err := Walk(eye, h, uid); !errors.Is(err, ErrGone) {
		t.Errorf("an ended caller: %v", err)
	}
	if _, err := Open(pid); !errors.Is(err, ErrGone) {
		t.Skipf("the number %d is in use again", pid)
	}
}

// A caller that ended but was not collected still has its number, and is gone.
func TestEndedCaller(t *testing.T) {
	eye := standIn(t)
	uid, h, c, _ := connected(t, nil)
	c.Process.Signal(syscall.SIGKILL)
	for end := time.Now().Add(5 * time.Second); h.Alive() && time.Now().Before(end); time.Sleep(time.Millisecond) {
	}
	if _, err := os.Stat("/proc/" + strconv.Itoa(c.Process.Pid)); err != nil {
		t.Fatal("it was collected already")
	}
	if _, err := Walk(eye, h, uid); !errors.Is(err, ErrGone) {
		t.Errorf("%v", err)
	}
}

// A number that belongs to another process by now is never described: the handle
// is the caller's, and says that it ended.
func TestReusedNumber(t *testing.T) {
	eye := standIn(t)
	uid, h, _, end := connected(t, nil)
	other := exec.Command("sleep", "60")
	if err := other.Start(); err != nil {
		t.Skip(err)
	}
	defer func() { other.Process.Kill(); other.Wait() }()
	// The privileged part is told another process's number the moment the caller
	// ends, as if it had been given out again.
	s := seer(func(int) (View, error) { end(); return eye.See(other.Process.Pid) })
	if f, err := Walk(s, h, uid); !errors.Is(err, ErrGone) {
		t.Errorf("%+v, %v", f, err)
	}
}

type seer func(pid int) (View, error)

func (s seer) See(pid int) (View, error) { return s(pid) }

// A process that is somebody else's is not described, and neither is anything
// further up.
func TestStopsAtAnotherLogin(t *testing.T) {
	_, h, _, _ := connected(t, nil)
	s := seer(func(int) (View, error) { t.Error("asked about another login's process"); return View{}, nil })
	f, err := Walk(s, h, 4242)
	if err != nil || len(f.Chain) != 0 || !f.Broken {
		t.Errorf("a caller that is not who it was: %+v, %v", f, err)
	}
}

// A program and a folder that never were together are not put together.
func TestChangesWhileLooking(t *testing.T) {
	eye := standIn(t)
	uid, h, c, _ := connected(t, nil)
	n := 0
	s := seer(func(pid int) (View, error) {
		v, err := eye.See(pid)
		if n++; pid == c.Process.Pid && n < 1000 {
			v.Program.Path = "/changed/" + strconv.Itoa(n)
		}
		return v, err
	})
	if f := walked2(s, h, uid); !f.Broken || len(f.Chain) != 0 {
		t.Errorf("always changing: %+v", f)
	}
	n = 1001 - 3
	if f := walked2(s, h, uid); f.Broken || len(f.Chain) == 0 || strings.HasPrefix(f.Chain[0].Program.Path, "/changed") {
		t.Errorf("changed once: %+v", f)
	}
}

func walked2(s Seer, h *Handle, uid uint32) recognize.Facts { f, _ := Walk(s, h, uid); return f }

// unshared runs a shell line in a private mount namespace.
func unshared(t *testing.T, line string, args ...string) *exec.Cmd {
	t.Helper()
	if exec.Command("unshare", "-Urm", "true").Run() != nil {
		t.Skip("no private mount namespaces for an ordinary login here")
	}
	return exec.Command("unshare", append([]string{"-Urm", "sh", "-c", line, "sh"}, args...)...)
}

// A path inside a private mount namespace is not the machine's, however it is
// started: from in there, or from the normal namespace through /proc.
func TestFakedPath(t *testing.T) {
	eye := standIn(t)
	target, err := exec.LookPath("env") // a system program, played by this test's
	if err != nil {
		t.Skip(err)
	}
	fake, _ := os.Readlink("/proc/self/exe")
	hold := unshared(t, `mount --bind "$1" "$2" && echo ready && exec sleep 60`, fake, target)
	out, _ := hold.StdoutPipe()
	if err := hold.Start(); err != nil {
		t.Skip(err)
	}
	defer func() { hold.Process.Kill(); hold.Wait() }()
	if n, _ := io.ReadFull(out, make([]byte, 6)); n != 6 {
		t.Skip("cannot mount in a private namespace here")
	}

	through := fmt.Sprintf("/proc/%d/root%s", hold.Process.Pid, target)
	uid, h, _, _ := connected(t, func(c *exec.Cmd) { c.Path = through })
	p := walked(t, eye, h, uid).Chain[0]
	if p.Program.State != recognize.Foreign {
		t.Errorf("started from the normal namespace: %+v", p)
	}
	if !p.Normal || p.Program.Path != target {
		t.Logf("the attack did not look as real as it should: %+v", p)
	}

	// Inside, with the folder there too.
	sock := ""
	uid, h, _, _ = connected(t, func(c *exec.Cmd) {
		sock = c.Args[1]
		in := unshared(t, `mount --bind "$1" "$2" && exec "$2" "$3"`, fake, target, sock)
		c.Path, c.Args = in.Path, in.Args
	})
	p = walked(t, eye, h, uid).Chain[0]
	if p.Program.State != recognize.Foreign || p.Normal || p.Folder.State != recognize.Foreign {
		t.Errorf("started inside: %+v", p)
	}
}

// Another root folder is not the machine's view either.
func TestOtherRoot(t *testing.T) {
	eye := standIn(t)
	uid, h, _, _ := connected(t, func(c *exec.Cmd) {
		c.Env = append(c.Env, "LOOKER_ROOT="+filepath.Dir(c.Args[1]))
		c.Args[1] = "/s"
		c.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWUSER,
			UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}}}
	})
	if p := walked(t, eye, h, uid).Chain[0]; p.Normal || p.Program.State != recognize.OK {
		t.Errorf("%+v", p)
	}
}

// The name a process gives itself is never looked at: not the one lists show,
// nor the first word of its command line.
func TestFakedName(t *testing.T) {
	eye := standIn(t)
	uid, h, _, _ := connected(t, func(c *exec.Cmd) { c.Args[0] = "/usr/local/bin/codex" })
	me, _ := os.Readlink("/proc/self/exe")
	p := walked(t, eye, h, uid).Chain[0]
	if p.Program.Path != me || p.Script != nil {
		t.Errorf("%+v", p)
	}
	// An interpreter by its file, whose command line is made up.
	node := copyOf(t, filepath.Join(t.TempDir(), "node"))
	uid, h, _, _ = connected(t, func(c *exec.Cmd) { c.Path, c.Args[0] = node, "codex running" })
	p = walked(t, eye, h, uid).Chain[0]
	if p.Script == nil || p.Script.State != recognize.Unreadable {
		t.Errorf("a made-up command line: %+v", p.Script)
	}
}

func TestUnit(t *testing.T) {
	for text, want := range map[string]string{
		"0::/system.slice/backup.service\n":                                           "backup.service",
		"0::/system.slice/backup.service/worker/evil.service\n":                       "backup.service",
		"0::/a.slice/a-b.slice/backup@1.service\n":                                    "backup@1.service",
		"0::/user.slice/user-1001.slice/user@1001.service/app.slice/backup.service\n": "user@1001.service",
		"0::/user.slice/user-1001.slice/session-3.scope\n":                            "",
		"0::/system.slice/docker-0a1b.scope/system.slice/backup.service\n":            "",
		"0::/\n":                            "",
		"0::/../../x.service\n":             "?",
		"0::/a.slice/b.service (deleted)\n": "?",
		"1:name=systemd:/system.slice/backup.service\n0::/\n": "?",
		"": "?",
	} {
		name, read := unitIn(text)
		if !read {
			name = "?"
		}
		if name != want {
			t.Errorf("%q: %q, want %q", text, name, want)
		}
	}
}

// packetSocket is the privileged part's socket.
func packetSocket(t *testing.T) (*net.UnixListener, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "look")
	l, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l, path
}

func TestExchange(t *testing.T) {
	eye := standIn(t)
	l, path := packetSocket(t)
	go Serve(l, uint32(os.Getuid()), eye)
	s, err := Dial(path, time.Now().Add(10*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	uid, h, _, end := connected(t, nil)
	a, b := walked(t, s, h, uid), walked(t, eye, h, uid)
	if a.Encode() != b.Encode() {
		t.Errorf("asked: %+v\nseen: %+v", a, b)
	}
	end()
	if _, err := Walk(s, h, uid); !errors.Is(err, ErrGone) {
		t.Errorf("ended: %v", err)
	}
	if _, err := s.See(1 << 29); !errors.Is(err, ErrGone) {
		t.Errorf("no such process: %v", err)
	}
	// Anything that is not a question ends the connection without an answer.
	for _, msg := range []string{"\x00\x00\x00\x00", "\xff\xff\xff\xff", "\x00\x00\x01", "\x00\x00\x00\x01\x00", "GET / HTTP/1.1\r\n\r\n"} {
		s, err := Dial(path, time.Now().Add(10*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		s.c.Write([]byte(msg))
		if n, err := s.c.Read(make([]byte, 100)); n != 0 || err == nil {
			t.Errorf("%q was answered with %d bytes", msg, n)
		}
		s.Close()
	}
}

// Whoever is not the service gets nothing, not even an error.
func TestServesOnlyTheService(t *testing.T) {
	eye := standIn(t)
	l, path := packetSocket(t)
	go Serve(l, uint32(os.Getuid())+1, eye)
	s, err := Dial(path, time.Now().Add(10*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if v, err := s.See(os.Getpid()); err == nil {
		t.Errorf("answered: %+v", v)
	}
}

// lockedMain is the privileged part after Lock, trying what it must not do.
func lockedMain() {
	first = "/proc/self"
	parent := os.Getppid()
	eye, err := NewEye()
	if err == nil {
		err = Lock()
	}
	if err != nil {
		fmt.Println("lock:", err)
		return
	}
	if v, err := eye.See(parent); err != nil || v.Program.State != recognize.OK || !v.Normal {
		fmt.Printf("cannot look any more: %+v %v\n", v, err)
	}
	tries := map[string]func() error{
		"read a file":             func() error { _, err := os.ReadFile("/etc/hostname"); return err },
		"read a process's status": func() error { _, err := os.ReadFile("/proc/self/status"); return err },
		"open its own memory":     func() error { _, err := os.OpenFile("/proc/self/mem", os.O_RDWR, 0); return err },
		"write a file":            func() error { _, err := os.Create(os.TempDir() + "/looker-must-not"); return err },
		"open a socket":           func() error { _, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0); return err },
		"start a program":         func() error { return exec.Command("/bin/true").Run() },
		"signal its parent":       func() error { return syscall.Kill(parent, 0) },
		"list a folder":           func() error { _, err := os.ReadDir("/proc"); return err },
		"re-open what it refers to": func() error {
			fd, err := syscall.Open("/etc/hostname", openFlags, 0)
			if err != nil {
				return nil
			}
			_, err = os.ReadFile("/proc/self/fd/" + strconv.Itoa(fd))
			return err
		},
		"trace": func() error { return raw(syscall.SYS_PTRACE, 16, uintptr(parent)) },
		"read another's memory": func() error {
			return raw(map[string]uintptr{"amd64": 310, "arm64": 270}[runtime.GOARCH], uintptr(parent))
		},
		"take another's handle": func() error { return raw(438, 0) },
		"io_uring":              func() error { return raw(425, 1) },
		"open with openat2":     func() error { return raw(437, 0) },
	}
	for name, try := range tries {
		if err := try(); !errors.Is(err, syscall.EPERM) {
			fmt.Printf("%s: %v\n", name, err)
		}
	}
	done := make(chan bool) // threads and timers still work
	go func() { time.Sleep(10 * time.Millisecond); close(done) }()
	<-done
	fmt.Println("done")
}

// raw makes one system call by its number.
func raw(nr uintptr, args ...uintptr) error {
	a := append(args, make([]uintptr, 6)...)
	if _, _, e := syscall.Syscall6(nr, a[0], a[1], a[2], a[3], a[4], a[5]); e != 0 {
		return e
	}
	return nil
}

func TestLock(t *testing.T) {
	if sysStatx == 0 {
		t.Skip("not built for this processor")
	}
	out, err := self("locked").CombinedOutput()
	if strings.TrimSpace(string(out)) != "done" || err != nil {
		t.Errorf("%v\n%s", err, out)
	}
}

// threadsMain is the privileged part after Lock, when it needs many more threads
// than it had before.
func threadsMain() {
	if err := Lock(); err != nil {
		fmt.Println("lock:", err)
		return
	}
	const many = 40
	for range 3 { // again, with what the ended ones left behind
		ids := make(chan int, many)
		release := make(chan bool)
		var ended sync.WaitGroup
		for range many {
			ended.Go(func() {
				runtime.LockOSThread() // never unlocked, so the thread ends with this
				ids <- syscall.Gettid()
				<-release
			})
		}
		threads := map[int]bool{}
		for range many {
			threads[<-ids] = true
		}
		close(release)
		ended.Wait()
		if len(threads) != many {
			fmt.Printf("%d threads at once, want %d\n", len(threads), many)
		}
	}
	// A thread, but still no process. ForkExec opens no file first, which would be
	// refused by itself.
	if _, err := syscall.ForkExec("/bin/true", []string{"true"}, nil); !errors.Is(err, syscall.EPERM) {
		fmt.Println("start a process:", err)
	}
	if err := raw(435); !errors.Is(err, syscall.ENOSYS) {
		fmt.Println("clone3:", err)
	}
	fmt.Println("done")
}

// The locked part can still start threads, and nothing else. With cgo, which -race
// needs, the C library starts them, and this fails if the filter gives clone3 the
// wrong answer. Without cgo Go starts them itself, always with clone: the threads
// work either way, and only the direct question about clone3 can fail.
func TestLockedThreads(t *testing.T) {
	if sysStatx == 0 {
		t.Skip("not built for this processor")
	}
	out, err := self("threads").CombinedOutput()
	if strings.TrimSpace(string(out)) != "done" || err != nil {
		t.Errorf("%v\n%.2000s", err, out)
	}
}
