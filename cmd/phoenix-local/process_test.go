//go:build linux

package main

import (
	"bytes"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// TestMain lets a test run this program for real: the test binary, told to.
func TestMain(m *testing.M) {
	if path := os.Getenv("PHOENIX_LOCAL_TEST_CONNECT"); path != "" {
		connectAndWait(path)
		os.Exit(0)
	}
	if len(os.Args) == 2 && os.Args[1] == "version" { // looker.Check starts this program
		os.Exit(0)
	}
	if os.Getenv("PHX_PART") == "1" {
		rootPart(os.Args[1:])
		os.Exit(0)
	}
	if os.Getenv("PHOENIX_LOCAL_TEST_RUN") == "1" {
		os.Exit(command(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
	}
	os.Exit(m.Run())
}

// program is phoenix-local with these arguments.
func program(args ...string) *exec.Cmd {
	c := exec.Command(os.Args[0], args...)
	c.Env = append(os.Environ(), "PHOENIX_LOCAL_TEST_RUN=1", "NOTIFY_SOCKET=")
	return c
}

// T-K-21 for the whole process: bytes a server sends that nobody asked for reach
// neither the service's log nor a command's screen.
func TestStrayServerBytes(t *testing.T) {
	const stray = "stray-bytes-from-the-server"
	f := newFake(t, "a")
	f.config = func(w http.ResponseWriter, _ *http.Request) {
		c, _, _ := w.(http.Hijacker).Hijack()
		body := `{"status":"active","name":"nas","sockets":["a"]}`
		fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
		time.Sleep(50 * time.Millisecond) // the client's connection is idle now
		fmt.Fprint(c, stray)
		time.Sleep(50 * time.Millisecond)
		c.Close()
	}
	r := newRig(t)
	r.write(r.p.machine, f.enrolment(testID))
	flags := []string{"--machine-file", r.p.machine, "--state-dir", r.p.state, "--strict-paths=false"}
	for _, args := range [][]string{{"run", "--poll-interval", "100ms"}, {"status"}} {
		c := program(append(args, flags...)...)
		var out bytes.Buffer
		c.Stdout, c.Stderr = &out, &out
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		if args[0] == "run" {
			n := f.total()
			r.eventually("polled", func() bool { return f.total() >= n+3 })
			time.Sleep(200 * time.Millisecond)
			c.Process.Signal(syscall.SIGTERM)
		}
		if err := c.Wait(); err != nil {
			t.Errorf("%s: %v", args[0], err)
		}
		if strings.Contains(out.String(), stray) || out.Len() == 0 {
			t.Errorf("%s: stray bytes shown, or nothing was", args[0])
		}
	}
}

// ioctl is one terminal call.
func ioctl(f *os.File, req uintptr, arg unsafe.Pointer) error {
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), req, uintptr(arg)); e != 0 {
		return e
	}
	return nil
}

// An interrupt while the code is asked for leaves the terminal as it was and
// the lock free.
func TestInterruptAtPrompt(t *testing.T) {
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skip(err)
	}
	defer master.Close()
	var unlock, n int32
	if err := ioctl(master, syscall.TIOCSPTLCK, unsafe.Pointer(&unlock)); err != nil {
		t.Skip(err)
	}
	if err := ioctl(master, syscall.TIOCGPTN, unsafe.Pointer(&n)); err != nil {
		t.Skip(err)
	}
	tty, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skip(err)
	}
	defer tty.Close()
	echo := func() bool {
		var tio syscall.Termios
		if err := ioctl(tty, syscall.TCGETS, unsafe.Pointer(&tio)); err != nil {
			t.Fatal(err)
		}
		return tio.Lflag&syscall.ECHO != 0
	}
	if !echo() {
		t.Skip("no echo to begin with")
	}
	x := newEnrolRig(t)
	c := program("enroll", "--server", x.f.ts.URL, "--ca", "system", "--machine-file", x.p.machine, "--state-dir", x.p.state, "--strict-paths=false", "--no-reload")
	c.Stdin, c.Stdout, c.Stderr = tty, tty, tty
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	x.eventually("asking", func() bool { return !echo() })
	c.Process.Signal(os.Interrupt)
	if err := c.Wait(); err == nil || c.ProcessState.ExitCode() != 130 || !echo() {
		t.Errorf("exit %d, echo %v", c.ProcessState.ExitCode(), echo())
	}
	unlockFile, err := lockSettings(x.p)
	if err != nil {
		t.Fatalf("the lock is still held: %v", err)
	}
	unlockFile()
	if x.staged() != nil || len(x.hashes) != 0 {
		t.Error("something was done")
	}
}
