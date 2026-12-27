//go:build linux

package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/phoenixsec/phoenix/internal/looker"
	"github.com/phoenixsec/phoenix/internal/recognize"
)

// The common socket: for callers without a socket of their own, which the server
// recognizes by login, program and folder. This side only says what it saw. See
// docs/recognizing-programs-design.md.

const (
	// common is the common socket's name among the served ones. No socket an
	// admin can allow is called that.
	common = ""

	commonFolder = "/run/phoenix"
	lookSocket   = "/run/phoenix-local/look.sock"
	lookTimeout  = 5 * time.Second
)

// commonLimits are apart from the named sockets', so that logins on the machine
// cannot keep containers waiting.
var commonLimits = limits{total: 16, perUID: 4}

// socketLabel is a socket's name in the log.
func socketLabel(name string) string {
	if name == common {
		return "(common)"
	}
	return name
}

// recognizer looks at callers of the common socket. It is off while something it
// needs does not work.
type recognizer struct {
	dial  func() (looker.Seer, func(), error)
	check func() error

	log func(string)
	// login is loginName; a test waits in it.
	login func(uint32) (string, error)

	mu       sync.Mutex
	off      error     // why; nil when it works
	retested time.Time // when a caller's trouble last caused a test
}

const retestEvery = 5 * time.Second

// newRecognizer uses the privileged part at path.
func newRecognizer(path string, sandboxed bool, log func(string)) *recognizer {
	r := &recognizer{log: log, login: loginName, off: errors.New("it was not checked yet")}
	r.dial = func() (looker.Seer, func(), error) {
		s, err := looker.Dial(path, time.Now().Add(lookTimeout))
		if err != nil {
			return nil, nil, err
		}
		return s, s.Close, nil
	}
	r.check = func() error {
		s, end, err := r.dial()
		if err != nil {
			return err
		}
		defer end()
		self := 0
		if sandboxed {
			self = os.Getpid()
		}
		return looker.Failed(looker.Check(s, self))
	}
	return r
}

// test checks again if it is off, or if always is set, and logs a change.
func (r *recognizer) test(always bool) {
	r.mu.Lock()
	was := r.off
	r.mu.Unlock()
	if was == nil && !always {
		return
	}
	now := r.check()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.off = now
	switch {
	case now == nil && was != nil:
		r.log("recognizing programs works on this machine")
	case now != nil && (was == nil || was.Error() != now.Error()):
		r.log("recognizing programs is off: " + now.Error())
	}
}

// trouble is called when one caller could not be looked at. That may be the
// caller's own doing, so it turns nothing off by itself, but has it tested.
func (r *recognizer) trouble() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if time.Since(r.retested) >= retestEvery {
		r.retested = time.Now()
		go r.test(true)
	}
}

// why is the reason that it is off, or nil.
func (r *recognizer) why() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.off
}

// facts says what a caller is, for the server. looker.ErrGone: it has ended.
func (r *recognizer) facts(who *looker.Handle, uid uint32) (string, error) {
	if err := r.why(); err != nil {
		return "", err
	}
	s, end, err := r.dial()
	if err == nil {
		defer end()
		var f recognize.Facts
		if f, err = looker.Walk(s, who, uid); err == nil {
			f.Login, err = r.login(uid)
		}
		if err == nil {
			facts := f.Encode()
			if !who.Alive() { // the last thing before the request is sent
				return "", looker.ErrGone
			}
			return facts, nil
		}
	}
	if !errors.Is(err, looker.ErrGone) {
		r.trouble()
	}
	return "", err
}

// loginName is the name of a user number in the machine's own list, "" if it has
// none that a rule could name.
func loginName(uid uint32) (string, error) {
	u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if errors.As(err, new(user.UnknownUserIdError)) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("the list of logins cannot be read: %w", err)
	}
	if !recognize.ValidLoginName(u.Username) {
		return "", nil
	}
	return u.Username, nil
}

// cmdLook is phoenix-local look, the privileged part. It answers the login with
// number service, on the socket that systemd hands over, and can do nothing else.
func cmdLook(service int) error {
	l, err := handedListener()
	if err != nil {
		return err
	}
	if service <= 0 || os.Geteuid() == 0 || os.Geteuid() == service {
		return errors.New("this must run under a login of its own, neither root nor the service's; systemd starts it")
	}
	eye, err := looker.NewEye()
	if err != nil {
		return err
	}
	if err := looker.Lock(); err != nil {
		return err
	}
	return looker.Serve(l, uint32(service), eye)
}

// handedListener is the one socket systemd opened for this process.
func handedListener() (*net.UnixListener, error) {
	if os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) || os.Getenv("LISTEN_FDS") != "1" {
		return nil, errors.New("systemd starts this, with its socket")
	}
	f := os.NewFile(3, "socket")
	defer f.Close()
	l, err := net.FileListener(f)
	if err != nil {
		return nil, err
	}
	u, ok := l.(*net.UnixListener)
	if !ok || u.Addr().Network() != "unixpacket" {
		return nil, errors.New("the socket handed over is not a sequential-packet one")
	}
	u.SetUnlinkOnClose(false)
	return u, nil
}

// cmdCheckRecognizing prints what doctor shows about recognizing programs. It
// has to run as the service's login: nobody else is answered.
func cmdCheckRecognizing(p paths, service int, stdout io.Writer) error {
	s, err := looker.Dial(p.look, time.Now().Add(2*lookTimeout))
	if err != nil {
		fmt.Fprintf(stdout, "off: recognizing programs: %v. Run the installer again\n", err)
		return nil
	}
	defer s.Close()
	for _, c := range looker.Check(s, service) {
		if c.Err == nil {
			fmt.Fprintf(stdout, "ok: recognizing programs: %s\n", c.What)
		} else {
			fmt.Fprintf(stdout, "off: recognizing programs: it does not work that %s: %v\n", c.What, c.Err)
		}
	}
	return nil
}

// doctorRecognizing runs that as the service's login and with the running
// service's own view of files and processes, so that it finds what the service
// finds. Nothing it finds is a failure of the service: sockets of their own go on
// working without it.
func doctorRecognizing(p paths, o owners, stdout io.Writer) {
	if !p.strict {
		cmdCheckRecognizing(p, 0, stdout)
		return
	}
	out, err := exec.Command("systemctl", "show", "-p", "MainPID", "--value", serviceName+".service").Output()
	pid, err2 := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil || err2 != nil || pid == 0 {
		fmt.Fprintln(stdout, "off: recognizing programs: the service does not run")
		return
	}
	// systemd makes the folder when the service starts.
	if why := leafProblem(p, common, o.serviceUID); why != "" {
		fmt.Fprintf(stdout, "off: recognizing programs: %s. Restart the service\n", why)
	}
	c := exec.Command("nsenter", "--target", strconv.Itoa(pid), "--mount", "--setuid", strconv.Itoa(o.serviceUID), "--setgid", strconv.Itoa(o.serviceGID), "--",
		installedBinary, "check-recognizing", "--look-socket", p.look, "--service-pid", strconv.Itoa(pid))
	c.Dir, c.Stdout = "/", stdout
	var stderr strings.Builder
	c.Stderr = &stderr
	if err := c.Run(); err != nil {
		fmt.Fprintf(stdout, "off: recognizing programs: it cannot be checked: %v %s\n", err, strings.TrimSpace(stderr.String()))
	}
}

// look adds what the caller is to a request on the common socket. ok is false when
// it was answered, or dropped because the caller has ended.
func (k *keeper) look(w http.ResponseWriter, conn *callerConn) (facts string, ok bool) {
	facts, err := k.rec.facts(conn.who, conn.uid)
	switch {
	case errors.Is(err, looker.ErrGone):
		k.logCaller(common, conn.uid, "the caller has ended; dropped", "")
		conn.Close()
		return "", false
	case err != nil:
		k.refuse(w, common, conn.uid, http.StatusServiceUnavailable, "RECOGNIZING_OFF",
			"This machine can't recognize programs right now ("+err.Error()+"). Nothing was read. Use a token, or ask your human to run `sudo phoenix-local doctor`.", "")
		return "", false
	}
	return facts, true
}
