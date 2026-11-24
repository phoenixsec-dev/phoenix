//go:build linux

// Command phoenix-local is Phoenix's per-machine service. It holds one key for
// this machine and passes a few read-only requests from local sockets on to the
// Phoenix server, saying which socket each came in on.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"github.com/phoenixsec/phoenix/internal/crypto"
	"github.com/phoenixsec/phoenix/internal/machine"
	"github.com/phoenixsec/phoenix/internal/version"
)

const usageText = `phoenix-local: Phoenix's service on this machine

  phoenix-local enroll --server <https url> --ca <file|system> [--code-stdin]
                              Enrol this machine (root; asks for the code)
  phoenix-local enroll --finish
                              Put a confirmed, staged enrolment in place (root)
  phoenix-local run           The service; systemd starts it
  phoenix-local status        What this machine is and how its sockets are (root)
  phoenix-local doctor        The start-up checks, without starting (root)
  phoenix-local version
`

// Exit codes.
const (
	exitFailed = 1
	exitUsage  = 2
	exitConfig = 78 // a start-up check failed
)

func main() { os.Exit(command(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }

// command runs one command and returns its exit code.
func command(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usageText)
		return exitUsage
	}
	name, args := args[0], args[1:]
	fs := flag.NewFlagSet("phoenix-local "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usageText) }
	p := paths{}
	// For tests: an ordinary user in a temporary folder.
	fs.StringVar(&p.machine, "machine-file", "/etc/phoenix-local/machine.json", "")
	fs.StringVar(&p.state, "state-dir", "/var/lib/phoenix-local", "")
	fs.BoolVar(&p.strict, "strict-paths", true, "")
	var server, ca string
	var codeStdin, finish, noReload bool
	var poll time.Duration
	switch name {
	case "enroll":
		fs.StringVar(&server, "server", "", "")
		fs.StringVar(&ca, "ca", "", "")
		fs.BoolVar(&codeStdin, "code-stdin", false, "")
		fs.BoolVar(&finish, "finish", false, "")
		fs.BoolVar(&noReload, "no-reload", false, "")
	case "run":
		fs.DurationVar(&poll, "poll-interval", 0, "")
	case "status", "doctor":
	case "version", "--version":
		fmt.Fprintf(stdout, "phoenix-local %s\n", version.Version)
		return 0
	case "help", "--help", "-h":
		fmt.Fprint(stdout, usageText)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command: %s\n%s", name, usageText)
		return exitUsage
	}
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "phoenix-local %s takes no %q\n", name, "argument")
		return exitUsage
	}
	var err error
	switch name {
	case "enroll":
		if finish == (server != "" || ca != "" || codeStdin) {
			fmt.Fprint(stderr, usageText)
			return exitUsage
		}
		err = cmdEnroll(p, server, ca, codeStdin, finish, noReload, stdin, stdout)
	case "run":
		err = cmdRun(p, poll, stderr)
	case "status":
		err = cmdStatus(p, stdout)
	case "doctor":
		err = cmdDoctor(p, systemAccounts, stdout)
	}
	if err == nil {
		return 0
	}
	fmt.Fprintf(stderr, "phoenix-local: %v\n", err)
	if errors.As(err, new(checkError)) {
		return exitConfig
	}
	return exitFailed
}

// needRoot is for the commands that write or read the settings.
func needRoot(p paths) error {
	if p.strict && os.Geteuid() != 0 {
		return errors.New("run this as root")
	}
	return nil
}

// cmdEnroll is phoenix-local enroll.
func cmdEnroll(p paths, server, ca string, codeStdin, finish, noReload bool, stdin io.Reader, stdout io.Writer) error {
	if err := needRoot(p); err != nil {
		return err
	}
	e := &enroller{paths: p, files: osFiles, out: stdout, now: time.Now, poll: enrolPoll, patient: stagedLife}
	if !noReload {
		e.reload = func() error { return exec.Command("systemctl", "reload", serviceName+".service").Run() }
	}
	var err error
	if e.owners, err = enrollOwners(p, systemAccounts, serviceOwners); err != nil {
		return err
	}
	unlock, err := lockSettings(p)
	if err != nil {
		return err
	}
	defer unlock()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if finish {
		return e.finish(ctx)
	}
	if server, err = checkServerURL(server); err != nil {
		return err
	}
	caPEM, err := readCA(ca)
	if err != nil {
		return fmt.Errorf("--ca: %w", err)
	}
	var code string
	if codeStdin {
		b, err := io.ReadAll(io.LimitReader(stdin, 1024))
		if err != nil {
			return err
		}
		code = string(b)
	} else {
		if !crypto.IsTerminal() {
			return errors.New("no terminal to ask for the code; use --code-stdin")
		}
		if code, err = crypto.PromptPassphraseAllowEmpty("Enrolment code (input hidden): "); err != nil {
			return err
		}
	}
	return e.enroll(ctx, server, caPEM, code)
}

// enrollOwners checks, before anything is written, who could read the key, and
// returns who its file must belong to.
func enrollOwners(p paths, a accounts, lookup func() (owners, error)) (owners, error) {
	if !p.strict {
		return owners{}, nil
	}
	if err := checkGroup(a); err != nil {
		return owners{}, err
	}
	o, err := lookup()
	if err != nil {
		return owners{}, err
	}
	return o, checkRootOwned(p.settings(), o)
}

// cmdRun is phoenix-local run.
func cmdRun(p paths, poll time.Duration, stderr io.Writer) error {
	o := owners{root: 0, serviceUID: os.Geteuid(), serviceGID: os.Getegid()}
	k := newKeeper(options{paths: p, owners: o, poll: poll}, log.New(stderr, "", log.LstdFlags|log.LUTC))
	signals := make(chan os.Signal, 4)
	signal.Notify(signals, syscall.SIGHUP, syscall.SIGTERM, os.Interrupt)
	return k.run(signals)
}

// cmdDoctor prints every start-up check.
func cmdDoctor(p paths, a accounts, stdout io.Writer) error {
	if err := needRoot(p); err != nil {
		return err
	}
	if !p.strict {
		fmt.Fprintln(stdout, "ok: nothing to check with --strict-paths=false")
		return nil
	}
	checks := []check{{"the group " + serviceName, checkGroup(a)}}
	o, err := serviceOwners()
	checks = append(checks, check{"the login " + serviceName, err})
	if err == nil {
		self, err := os.Executable()
		if err != nil {
			return err
		}
		checks = append(checks, startChecks(p, o, self)...)
		checks = append(checks, check{"the staged machine file " + p.staged(), checkKeyFile(p.staged(), o)})
		if _, err := os.Lstat(p.endpoints()); err == nil {
			checks = append(checks, check{"the socket folders " + p.endpoints(), checkOwnDir(p.endpoints(), o.serviceUID, 0700)})
		}
	}
	return printChecks(checks, stdout)
}

// printChecks prints each check and fails if one did.
func printChecks(checks []check, stdout io.Writer) error {
	failed := 0
	for _, c := range checks {
		if c.err != nil {
			failed++
			fmt.Fprintf(stdout, "FAIL: %s: %v\n", c.what, c.err)
		} else {
			fmt.Fprintf(stdout, "ok: %s\n", c.what)
		}
	}
	if failed > 0 {
		return checkError{fmt.Errorf("%d of %d checks failed", failed, len(checks))}
	}
	return nil
}

// cmdStatus says what this machine is, asks the server once, and shows each
// socket. It never prints the key.
func cmdStatus(p paths, stdout io.Writer) error {
	if err := needRoot(p); err != nil {
		return err
	}
	if _, err := os.Lstat(p.staged()); err == nil {
		fmt.Fprintln(stdout, "staged:    an enrolment is under way; if it was confirmed, 'phoenix-local enroll --finish' puts it in place")
	}
	m, err := readMachineFile(p.machine)
	if errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(stdout, "enrolled:  no")
		return nil
	}
	if err != nil {
		return err
	}
	cred, err := newCredential(m)
	if err != nil {
		return err
	}
	trust := "the system's"
	if m.CAPEM != "system" {
		trust = "its own (" + shortHash(m.CAPEM) + ")"
	}
	fmt.Fprintf(stdout, "enrolled:  yes, as %s\nserver:    %s\nCA:        %s\n", m.MachineID, m.Server, trust)
	ctx, cancel := context.WithTimeout(context.Background(), upstreamTimeout)
	defer cancel()
	c := cred.fetchConfig(ctx)
	names, _, _ := readSocketCache(p.cache(), m.MachineID)
	switch c.state {
	case configActive:
		fmt.Fprintf(stdout, "confirmed: yes, as %s\n", c.name)
		names = c.sockets
	default:
		fmt.Fprintf(stdout, "confirmed: %s\n", c.why)
	}
	slices.Sort(names)
	for _, n := range names {
		if machine.ValidSocket(n) {
			fmt.Fprintf(stdout, "socket %s: %s\n", n, socketStatus(p, n))
		}
	}
	return nil
}

// socketStatus is "ok" when a socket's folder is right and something answers.
func socketStatus(p paths, name string) string {
	uid := os.Geteuid()
	if fi, err := os.Stat(p.state); err == nil {
		uid, _ = ownerOf(fi)
	}
	if _, err := os.Lstat(p.leaf(name)); errors.Is(err, os.ErrNotExist) {
		return "not there yet; the service makes it within 35 seconds, or at once after 'systemctl reload phoenix-local'"
	}
	if why := leafProblem(p, name, uid); why != "" {
		return why
	}
	if len(p.sock(name)) > maxSocketLen {
		return fmt.Sprintf("its path is longer than %d bytes", maxSocketLen)
	}
	c, err := net.DialTimeout("unix", filepath.Clean(p.sock(name)), time.Second)
	if err != nil {
		return "not served; is phoenix-local running? ('systemctl status phoenix-local')"
	}
	c.Close()
	return "ok"
}
