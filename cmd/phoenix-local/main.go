//go:build linux

// Command phoenix-local is Phoenix's per-machine service. It holds one key for
// this machine and passes a few requests from local sockets on to the Phoenix
// server, saying which socket each came in on, or what program asked.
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
	"slices"
	"syscall"
	"time"

	"golang.org/x/term"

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
  phoenix-local look          The part that sees which program a caller is, and
                              can do nothing else; systemd starts it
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
	// Go's HTTP client logs stray bytes from a server there. The service has its
	// own log.
	log.SetOutput(io.Discard)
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
	fs.StringVar(&p.common, "common-dir", commonFolder, "")
	fs.StringVar(&p.look, "look-socket", lookSocket, "")
	var poll time.Duration
	var service, servicePID int
	switch name {
	case "enroll":
		fs.StringVar(&server, "server", "", "")
		fs.StringVar(&ca, "ca", "", "")
		fs.BoolVar(&codeStdin, "code-stdin", false, "")
		fs.BoolVar(&finish, "finish", false, "")
		fs.BoolVar(&noReload, "no-reload", false, "")
	case "run":
		fs.DurationVar(&poll, "poll-interval", 0, "")
	case "look":
		fs.IntVar(&service, "service-uid", 0, "")
	case "check-recognizing":
		fs.IntVar(&servicePID, "service-pid", 0, "")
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
	if name == "enroll" && finish == (server != "" || ca != "" || codeStdin) {
		fmt.Fprint(stderr, usageText)
		return exitUsage
	}
	err := error(nil)
	if name != "run" && name != "look" && name != "check-recognizing" {
		err = needRoot(p)
	}
	switch {
	case err != nil:
	case name == "enroll":
		err = cmdEnroll(p, systemAccounts, serviceOwners, server, ca, codeStdin, finish, noReload, stdin, stdout)
	case name == "run":
		err = cmdRun(p, poll, stderr)
	case name == "look":
		err = cmdLook(service)
	case name == "check-recognizing":
		err = cmdCheckRecognizing(p, servicePID, stdout)
	case name == "status":
		err = cmdStatus(p, serviceOwners, stdout)
	case name == "doctor":
		err = cmdDoctor(p, systemAccounts, serviceOwners, installedBinary, stdout)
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
func cmdEnroll(p paths, a accounts, lookup func() (owners, error), server, ca string, codeStdin, finish, noReload bool, stdin io.Reader, stdout io.Writer) error {
	e := &enroller{paths: p, files: osFiles, out: stdout, now: time.Now, poll: enrolPoll, patient: stagedLife}
	if !noReload {
		e.reload = func() error { return exec.Command("systemctl", "reload", serviceName+".service").Run() }
	}
	var err error
	if e.owners, err = enrollOwners(p, a, lookup); err != nil {
		return err
	}
	unlock, err := lockSettings(p)
	if err != nil {
		return err
	}
	defer unlock()
	if finish {
		return e.finish(context.Background())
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
		if code, err = askCode(); err != nil {
			return err
		}
	}
	// From here on an interrupt ends the waiting. Before, it just ends the program.
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	return e.enroll(ctx, server, caPEM, code)
}

// askCode asks for the code on the terminal without showing it. An interrupt
// puts the terminal back first.
func askCode() (string, error) {
	fd := int(os.Stdin.Fd())
	state, err := term.GetState(fd)
	if err != nil {
		return "", errors.New("no terminal to ask for the code; use --code-stdin")
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-signals:
			term.Restore(fd, state)
			fmt.Fprintln(os.Stderr)
			os.Exit(130)
		case <-done:
		}
	}()
	return crypto.PromptPassphraseAllowEmpty("Enrolment code (input hidden): ")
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

// cmdDoctor prints every start-up check, and whether each saved socket's folder
// is right.
func cmdDoctor(p paths, a accounts, lookup func() (owners, error), binary string, stdout io.Writer) error {
	var checks []check
	uid := os.Geteuid()
	var who owners
	if p.strict {
		checks = append(checks, check{"the group " + serviceName, checkGroup(a)})
		o, err := lookup()
		checks = append(checks, check{"the login " + serviceName, err})
		if err != nil {
			return printChecks(checks, stdout)
		}
		uid, who = o.serviceUID, o
		checks = append(checks, startChecks(p, o, binary)...)
		checks = append(checks, check{"the staged machine file " + p.staged(), checkKeyFile(p.staged(), o)})
		for _, path := range []string{p.machine, p.staged()} {
			if fi, err := os.Lstat(path); err == nil && fi.Mode().Perm()&0040 == 0 {
				checks = append(checks, check{"reading " + path, errors.New("its group cannot read it, so the service cannot either; make it mode 0640")})
			}
		}
	}
	for _, path := range []string{p.machine, p.staged()} {
		m, err := readMachineFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err == nil && path == p.machine && m.MachineID == "" {
			err = errors.New("it has no machine id")
		}
		if err != nil {
			checks = append(checks, check{"what " + path + " holds", err})
		}
	}
	if _, err := os.Lstat(p.endpoints()); err == nil {
		err := checkOwnDir(p.endpoints(), uid, 0700)
		checks = append(checks, check{"the socket folders " + p.endpoints(), err})
		if err == nil { // never look below a folder that is not what it must be
			names, _, _ := readSocketCache(p.cache(), "")
			for _, n := range names {
				if machine.ValidSocket(n) {
					if why := folderProblem(p, n, uid); why != "" {
						checks = append(checks, check{"socket " + n, errors.New(why)})
					}
				}
			}
		}
	}
	if len(checks) == 0 {
		fmt.Fprintln(stdout, "ok: nothing to check yet")
	}
	err := printChecks(checks, stdout)
	if p.look != "" {
		doctorRecognizing(p, who, stdout)
	}
	return err
}

// folderProblem says why a socket cannot be served, or "". A folder that is not
// there yet is no problem.
func folderProblem(p paths, name string, uid int) string {
	if n := len(p.sock(name)); n > maxSocketLen {
		return fmt.Sprintf("its path is %d bytes long; a socket's can be at most %d", n, maxSocketLen)
	}
	if _, err := os.Lstat(p.leaf(name)); errors.Is(err, os.ErrNotExist) {
		return ""
	}
	return leafProblem(p, name, uid)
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
func cmdStatus(p paths, lookup func() (owners, error), stdout io.Writer) error {
	if p.strict {
		o, err := lookup()
		if err == nil {
			err = checkRootOwned(p.settings(), o)
		}
		if err != nil {
			return err
		}
	}
	live, liveCfg, err := statusOf(p, p.machine, lookup)
	if err != nil {
		return err
	}
	staged, stagedCfg, err := statusOf(p, p.staged(), lookup)
	if err != nil {
		fmt.Fprintf(stdout, "staged:    cannot be used: %v\n", err)
	}
	if live == nil {
		fmt.Fprintln(stdout, "enrolled:  no")
	} else {
		printEnrolment(stdout, "enrolled:  yes, as", live, liveCfg)
	}
	if staged != nil && staged.MachineID != "" {
		printEnrolment(stdout, "staged:    as", staged, stagedCfg)
		if stagedCfg.state == configActive {
			fmt.Fprintln(stdout, "the staged enrolment is confirmed and may be in use; 'phoenix-local enroll --finish' makes it permanent")
		}
	}
	if liveCfg.recognize || stagedCfg.recognize {
		fmt.Fprintf(stdout, "common socket %s: %s\n", p.sock(common), socketStatus(p, common))
	}
	// What the service last served is what it saved; add what it should serve.
	names, _, _ := readSocketCache(p.cache(), "")
	names = append(append(names, liveCfg.sockets...), stagedCfg.sockets...)
	slices.Sort(names)
	for _, n := range slices.Compact(names) {
		if machine.ValidSocket(n) {
			fmt.Fprintf(stdout, "socket %s: %s\n", n, socketStatus(p, n))
		}
	}
	return nil
}

// statusOf reads one machine file, after checking whose it is, and asks its
// server. Both are zero when there is no file, or no machine id in it yet.
func statusOf(p paths, path string, lookup func() (owners, error)) (*machineFile, config, error) {
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil, config{}, nil
	}
	if p.strict {
		o, err := lookup()
		if err != nil {
			return nil, config{}, err
		}
		if err := checkKeyFile(path, o); err != nil {
			return nil, config{}, err
		}
	}
	m, err := readMachineFile(path)
	if err != nil || m.MachineID == "" {
		return m, config{}, err
	}
	cred, err := newCredential(m)
	if err != nil {
		return nil, config{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), upstreamTimeout)
	defer cancel()
	return m, cred.fetchConfig(ctx), nil
}

// printEnrolment prints one enrolment and what its server says.
func printEnrolment(w io.Writer, label string, m *machineFile, c config) {
	trust := "the system's"
	if m.CAPEM != "system" {
		trust = "its own (" + shortHash(m.CAPEM) + ")"
	}
	confirmed := "confirmed: yes, as " + c.name
	if c.state != configActive {
		confirmed = "confirmed: " + c.why
	}
	fmt.Fprintf(w, "%s %s\nserver:    %s\nCA:        %s\n%s\n", label, m.MachineID, m.Server, trust, confirmed)
}

// socketStatus is "ok" when a socket's folder is right and something answers.
func socketStatus(p paths, name string) string {
	uid := os.Geteuid()
	if fi, err := os.Lstat(p.state); err == nil {
		uid, _ = ownerOf(fi)
	}
	if n := len(p.sock(name)); n <= maxSocketLen {
		// Never look below a folder that is not what it must be.
		if err := checkOwnDir(p.endpoints(), uid, 0700); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err.Error()
		}
	}
	if why := folderProblem(p, name, uid); why != "" {
		return why
	}
	fi, err := os.Lstat(p.sock(name))
	if errors.Is(err, os.ErrNotExist) {
		return "not there yet; the service makes it within 35 seconds, or at once after 'systemctl reload phoenix-local'"
	}
	if err == nil && fi.Mode()&os.ModeSocket != 0 {
		var c net.Conn
		if c, err = net.DialTimeout("unix", p.sock(name), time.Second); err == nil {
			c.Close()
			return "ok"
		}
	}
	return "not served; is phoenix-local running? ('systemctl status phoenix-local')"
}
