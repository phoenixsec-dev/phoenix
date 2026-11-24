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
	if name == "enroll" && finish == (server != "" || ca != "" || codeStdin) {
		fmt.Fprint(stderr, usageText)
		return exitUsage
	}
	err := error(nil)
	if name != "run" {
		err = needRoot(p)
	}
	switch {
	case err != nil:
	case name == "enroll":
		err = cmdEnroll(p, systemAccounts, serviceOwners, server, ca, codeStdin, finish, noReload, stdin, stdout)
	case name == "run":
		err = cmdRun(p, poll, stderr)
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
		if !crypto.IsTerminal() {
			return errors.New("no terminal to ask for the code; use --code-stdin")
		}
		if code, err = crypto.PromptPassphraseAllowEmpty("Enrolment code (input hidden): "); err != nil {
			return err
		}
	}
	// From here on an interrupt ends the waiting. Before, it just ends the program.
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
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

// cmdDoctor prints every start-up check, and whether each saved socket's folder
// is right.
func cmdDoctor(p paths, a accounts, lookup func() (owners, error), binary string, stdout io.Writer) error {
	var checks []check
	uid := os.Geteuid()
	if p.strict {
		checks = append(checks, check{"the group " + serviceName, checkGroup(a)})
		o, err := lookup()
		checks = append(checks, check{"the login " + serviceName, err})
		if err != nil {
			return printChecks(checks, stdout)
		}
		uid = o.serviceUID
		checks = append(checks, startChecks(p, o, binary)...)
		checks = append(checks, check{"the staged machine file " + p.staged(), checkKeyFile(p.staged(), o)})
		if fi, err := os.Lstat(p.machine); err == nil && fi.Mode().Perm()&0040 == 0 {
			checks = append(checks, check{"reading the machine file", errors.New("its group cannot read it, so the service cannot either; make it mode 0640")})
		}
	}
	id := ""
	if m, err := readMachineFile(p.machine); err == nil {
		id = m.MachineID
	} else if !errors.Is(err, os.ErrNotExist) {
		checks = append(checks, check{"what the machine file holds", err})
	}
	if _, err := os.Lstat(p.endpoints()); err == nil {
		checks = append(checks, check{"the socket folders " + p.endpoints(), checkOwnDir(p.endpoints(), uid, 0700)})
		names, _, _ := readSocketCache(p.cache(), id)
		for _, n := range names {
			if machine.ValidSocket(n) {
				if why := folderProblem(p, n, uid); why != "" {
					checks = append(checks, check{"socket " + n, errors.New(why)})
				}
			}
		}
	}
	if len(checks) == 0 {
		fmt.Fprintln(stdout, "ok: nothing to check yet")
	}
	return printChecks(checks, stdout)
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
	live, liveCfg, err := statusOf(p, p.machine, lookup)
	if err != nil {
		return err
	}
	staged, stagedCfg, err := statusOf(p, p.staged(), lookup)
	if err != nil {
		fmt.Fprintf(stdout, "staged:    cannot be used: %v\n", err)
	}
	var names []string
	id := ""
	if live == nil {
		fmt.Fprintln(stdout, "enrolled:  no")
	} else {
		id = live.MachineID
		printEnrolment(stdout, "enrolled:  yes, as", live, liveCfg)
	}
	using := liveCfg
	if staged != nil && staged.MachineID != "" {
		printEnrolment(stdout, "staged:    as", staged, stagedCfg)
		if stagedCfg.state == configActive && liveCfg.state != configActive && liveCfg.state != configRefused {
			using, id = stagedCfg, staged.MachineID
			fmt.Fprintln(stdout, "the service uses the staged enrolment; 'phoenix-local enroll --finish' makes it permanent")
		}
	}
	if using.state == configActive {
		names = using.sockets
	} else {
		names, _, _ = readSocketCache(p.cache(), id)
	}
	slices.Sort(names)
	for _, n := range names {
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
