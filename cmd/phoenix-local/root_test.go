//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/phoenixsec/phoenix/internal/looker"
	"github.com/phoenixsec/phoenix/internal/recognize"
)

// The service and its privileged part for real, each under a login of its own,
// asked by processes of two more. It needs root and puts files into
// /usr/local/bin, so it runs only where that is allowed: in the throwaway
// container of tests/e2e/scenario-36-recognize-programs.sh.

// Four user numbers nobody has.
const (
	uidLook    = 61990
	uidService = 61991
	uidDev     = 61992
	uidEve     = 61993
)

// rootPart is the test program playing one of the processes. The parts are run
// one inside the other: "agent sudo ask".
func rootPart(args []string) {
	next := func(change func(*exec.Cmd)) {
		c := exec.Command(os.Getenv("PHX_SELF"), args[1:]...)
		c.Stdout, c.Stderr = os.Stdout, os.Stderr
		if change != nil {
			change(c)
		}
		if err := c.Run(); err != nil {
			fmt.Print("failed: ", err)
		}
	}
	switch args[0] {
	case "agent": // whatever this file is called
		next(nil)
	case "claude": // the other agent
		next(func(c *exec.Cmd) { c.Path = "/usr/local/bin/claude"; c.Args[0] = "claude" })
	case "codex":
		next(func(c *exec.Cmd) { c.Path = "/usr/local/bin/codex"; c.Args[0] = "codex" })
	case "sudo": // a set-user-ID root program that goes back to who called it
		if os.Geteuid() != 0 {
			fmt.Print("not root")
			return
		}
		next(func(c *exec.Cmd) {
			c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(os.Getuid()), Gid: uint32(os.Getgid())}}
		})
	case "replaced": // its own file is replaced while it runs
		os.Remove(os.Getenv("PHX_GONE"))
		next(nil)
	case "private": // a fake at the path of the real one, in a private mount namespace
		next(func(c *exec.Cmd) {
			line := `mount --bind "$PHX_SELF" /usr/local/bin/codex && exec /usr/local/bin/codex "$@"`
			c.Path, c.Args = "/usr/bin/unshare", append([]string{"unshare", "-Urm", "sh", "-c", line, "sh"}, args[1:]...)
		})
	case "through": // the same fake, started from the normal namespace
		c := exec.Command("/usr/bin/unshare", "-Urm", "sh", "-c", `mount --bind "$PHX_SELF" /usr/local/bin/codex && echo ready && exec sleep 60`)
		out, _ := c.StdoutPipe()
		c.Start()
		defer c.Process.Kill()
		if n, _ := io.ReadFull(out, make([]byte, 6)); n != 6 {
			fmt.Print("no private namespace")
			return
		}
		next(func(n *exec.Cmd) { n.Path = fmt.Sprintf("/proc/%d/root/usr/local/bin/codex", c.Process.Pid) })
	case "peek": // ask the privileged part directly
		s, err := looker.Dial(os.Getenv("PHX_LOOK"), time.Now().Add(5*time.Second))
		if err == nil {
			_, err = s.See(1)
		}
		fmt.Print(map[bool]string{true: "ANSWERED", false: "nothing"}[err == nil])
	case "ask":
		c, err := net.Dial("unix", os.Getenv("PHX_COMMON"))
		if err != nil {
			fmt.Print(err)
			return
		}
		fmt.Fprint(c, "GET /v1/whoami HTTP/1.1\r\nHost: x\r\n\r\n")
		b, _ := io.ReadAll(c)
		_, body, _ := strings.Cut(string(b), "\r\n\r\n")
		var a struct{ Agent, Code string }
		json.Unmarshal([]byte(body), &a)
		fmt.Print(a.Agent + a.Code)
	}
}

func TestRecognizeAsRoot(t *testing.T) {
	if os.Geteuid() != 0 || os.Getenv("PHOENIX_E2E_ALLOW_ROOT") != "1" {
		t.Skip("needs root and PHOENIX_E2E_ALLOW_ROOT=1 in a throwaway container")
	}
	f := newFake(t)
	rules := []recognize.Rule{
		{ID: "1", Login: strconv.Itoa(uidDev), Program: "codex", Identity: "codex", Serial: "1"},
		{ID: "2", Login: strconv.Itoa(uidDev), Program: "claude-code", Identity: "claude", Serial: "2"},
	}
	f.config = func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"status":"active","name":"box","sockets":[],"recognize":true}`)
	}
	f.data = func(w http.ResponseWriter, r *http.Request) { // the server's part, with the same rules
		facts, err := recognize.ParseFacts(r.Header.Get("X-Phoenix-Caller"))
		d := recognize.Judge(facts, rules)
		if err == nil && d.Outcome == recognize.Allowed {
			fmt.Fprintf(w, `{"agent":%q}`, d.Rule.Identity)
			return
		}
		gate(403, map[recognize.Outcome]string{recognize.NotRecognized: "NOT_RECOGNIZED", recognize.Unclear: "CALLER_UNCLEAR", recognize.AgentInAgent: "AGENT_IN_AGENT"}[d.Outcome], "")(w, r)
	}

	r := newRig(t)
	dir := filepath.Dir(r.p.state)
	r.p.common, r.p.look = filepath.Join(dir, "run"), filepath.Join(dir, "look.sock")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	r.write(r.p.machine, f.enrolment(testID))
	must(os.Chown(r.p.machine, 0, uidService))
	must(os.Chmod(dir, 0755))
	must(os.Mkdir(r.p.common, 0755))
	must(os.Chown(r.p.common, uidService, uidService))
	must(os.Chown(r.p.state, uidService, uidService))

	// The programs: copies of this one.
	me, err := os.ReadFile("/proc/self/exe")
	must(err)
	self := filepath.Join(dir, "self")
	must(os.WriteFile(self, me, 0755))
	sudo := filepath.Join(dir, "sudo")
	must(os.WriteFile(sudo, me, 0755))
	must(os.Chmod(sudo, 0755|os.ModeSetuid))
	for _, p := range []string{"/usr/local/bin/codex", "/usr/local/bin/claude"} {
		if _, err := os.Lstat(p); err == nil {
			t.Fatal(p + " is here already; this needs a throwaway container")
		}
		must(os.WriteFile(p, me, 0755))
		t.Cleanup(func() { os.Remove(p) })
	}
	// One in the login's own folder, named by its path.
	gone := filepath.Join(dir, "dev", "tool")
	must(os.Mkdir(filepath.Dir(gone), 0755))
	must(os.WriteFile(gone, me, 0755))
	must(os.Chown(filepath.Dir(gone), uidDev, uidDev))
	rules = append(rules, recognize.Rule{ID: "3", Login: strconv.Itoa(uidDev), Program: gone, Identity: "tool", Serial: "3"})

	// The privileged part, as systemd starts it.
	l, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: r.p.look, Net: "unixpacket"})
	must(err)
	must(os.Chown(r.p.look, uidService, uidService))
	must(os.Chmod(r.p.look, 0600))
	lf, err := l.File()
	must(err)
	l.SetUnlinkOnClose(false)
	l.Close()
	const sysPtrace = 19
	look := exec.Command("/bin/sh", "-c", `LISTEN_PID=$$ LISTEN_FDS=1 exec "$0" look --service-uid "$1"`, self, strconv.Itoa(uidService))
	look.Env = []string{"PHOENIX_LOCAL_TEST_RUN=1"}
	look.ExtraFiles, look.Stderr = []*os.File{lf}, os.Stderr
	look.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uidLook, Gid: uidLook}, AmbientCaps: []uintptr{sysPtrace}}
	must(look.Start())
	defer func() { look.Process.Kill(); look.Wait() }()

	// The service, with no permission at all.
	run := exec.Command(self, "run", "--machine-file", r.p.machine, "--state-dir", r.p.state, "--common-dir", r.p.common, "--look-socket", r.p.look, "--strict-paths=false", "--poll-interval", "200ms")
	run.Env = []string{"PHOENIX_LOCAL_TEST_RUN=1"}
	run.Stderr = r.logs
	run.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uidService, Gid: uidService}}
	must(run.Start())
	defer func() { run.Process.Kill(); run.Wait() }()
	r.eventually("the common socket", func() bool { _, err := os.Stat(r.p.sock(common)); return err == nil })

	as := func(uid uint32, file string, parts ...string) string {
		t.Helper()
		c := exec.Command(file, parts...)
		c.Dir = "/"
		c.Env = []string{"PATH=/usr/bin:/bin", "PHX_PART=1", "PHX_SELF=" + self, "PHX_COMMON=" + r.p.sock(common), "PHX_LOOK=" + r.p.look, "PHX_GONE=" + gone}
		c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
		out, err := c.CombinedOutput()
		if err != nil {
			t.Errorf("%s %v: %v", file, parts, err)
		}
		return string(out)
	}
	const codex, claude = "/usr/local/bin/codex", "/usr/local/bin/claude"
	for _, c := range []struct {
		what  string
		uid   uint32
		file  string
		parts string
		want  string
	}{
		{"another login's agent is seen for what it is", uidDev, codex, "agent ask", "codex"},
		{"the other agent", uidDev, claude, "agent ask", "claude"},
		{"the same program under another login", uidEve, codex, "agent ask", "NOT_RECOGNIZED"},
		{"no agent", uidDev, self, "agent ask", "NOT_RECOGNIZED"},
		{"an agent started by another agent", uidDev, claude, "codex agent ask", "AGENT_IN_AGENT"},
		{"sudo back to the same login", uidDev, sudo, "sudo ask", "NOT_RECOGNIZED"},
		{"a program named by its path", uidDev, gone, "agent ask", "tool"},
		{"its file is replaced", uidDev, gone, "replaced ask", "CALLER_UNCLEAR"},
		{"a fake in a private mount namespace", uidDev, self, "private agent ask", "CALLER_UNCLEAR"},
		{"the fake from outside, through /proc", uidDev, self, "through agent ask", "CALLER_UNCLEAR"},
		{"the privileged part asked by an agent", uidDev, self, "peek", "nothing"},
		{"the privileged part asked by root", 0, self, "peek", "nothing"},
		{"the privileged part asked by the service", uidService, self, "peek", "ANSWERED"},
	} {
		if got := as(c.uid, c.file, strings.Fields(c.parts)...); got != c.want {
			t.Errorf("%s: %q, want %q", c.what, got, c.want)
		}
	}
	// Only the name is codex's.
	named := exec.Command(self, "agent", "ask")
	named.Args[0] = codex
	named.Env = []string{"PHX_PART=1", "PHX_SELF=" + self, "PHX_COMMON=" + r.p.sock(common)}
	named.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uidDev, Gid: uidDev}}
	if out, _ := named.Output(); string(out) != "NOT_RECOGNIZED" {
		t.Errorf("a faked name: %q", out)
	}

	// What the privileged part has and has not.
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", look.Process.Pid))
	must(err)
	for _, want := range []string{"Uid:\t61990\t61990\t61990\t61990", "CapPrm:\t0000000000080000", "CapEff:\t0000000000080000", "NoNewPrivs:\t1", "Seccomp:\t2"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("the privileged part does not have %q", want)
		}
	}
	t.Log(strings.TrimSpace(r.logs.String()))
}
