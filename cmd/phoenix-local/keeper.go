//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/phoenixsec/phoenix/internal/machine"
)

const (
	pollActive   = 30 * time.Second
	pollJitter   = 5 * time.Second
	pollStopped  = 5 * time.Minute
	backoffMin   = 2 * time.Second
	backoffMax   = 60 * time.Second
	maxSocketLen = 107 // what Linux allows for a unix socket's path
)

// options of a keeper; tests change the ones that make them slow.
type options struct {
	paths  paths
	owners owners // whose files these must be (strict only)
	binary string // "": this program
	limits limits
	poll   time.Duration // 0: pollActive plus jitter
	// onDelay is told how long the config loop waits next.
	onDelay func(time.Duration)
}

// endpoint is one socket being served.
type endpoint struct {
	listener *net.UnixListener
	server   *http.Server
}

// keeper is the running service.
type keeper struct {
	opt   options
	log   *log.Logger
	gauge *gauge
	kick  chan struct{} // poll now

	mu sync.Mutex
	// live is machine.json's credential and cur the one in use: live, or the
	// staged one when live does not work. stopped: the one in use is refused by
	// the server, or there is none; no new caller is admitted until the server
	// says active for what is loaded then.
	live, cur  *credential
	stopped    bool
	retry      bool // look for a staged enrolment, then wait pollStopped
	served     map[string]*endpoint
	servedFor  string            // the machine id they were named for
	problems   map[string]string // sockets that cannot be served, and why
	stagedNote time.Time         // when the staged line was last logged
}

// newKeeper makes a keeper. It serves nothing until start.
func newKeeper(opt options, l *log.Logger) *keeper {
	if opt.limits == (limits{}) {
		opt.limits = defaultLimits
	}
	return &keeper{opt: opt, log: l, gauge: newGauge(opt.limits), kick: make(chan struct{}, 1), stopped: true,
		served: map[string]*endpoint{}, problems: map[string]string{}}
}

// checkError is a start-up check that failed: exit 78.
type checkError struct{ error }

// start makes the folders, loads the enrolment and tries every saved socket.
func (k *keeper) start() error {
	p := k.opt.paths
	if p.strict {
		self := k.opt.binary
		if self == "" {
			var err error
			if self, err = os.Executable(); err != nil {
				return checkError{err}
			}
		}
		for _, c := range startChecks(p, k.opt.owners, self) {
			if c.err != nil {
				return checkError{c.err}
			}
		}
	}
	if err := os.Mkdir(p.endpoints(), 0700); err == nil {
		if err := os.Chmod(p.endpoints(), 0700); err != nil {
			return checkError{err}
		}
	} else if !errors.Is(err, os.ErrExist) {
		return checkError{err}
	}
	if err := checkOwnDir(p.endpoints(), os.Geteuid(), 0700); err != nil {
		return checkError{err}
	}
	if err := k.load(); err != nil {
		return checkError{err}
	}
	id := ""
	if k.live != nil {
		id = k.live.file.MachineID
		k.stopped = false
	}
	names, whose, note := readSocketCache(p.cache(), id)
	if note != "" {
		k.log.Printf("%s; waiting for the server's", note)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.servedFor = whose
	for _, n := range names {
		k.serveLocked(n)
	}
	return nil
}

// load reads machine.json. A missing one means not enrolled.
func (k *keeper) load() error {
	p := k.opt.paths
	var live *credential
	m, err := readMachineFile(p.machine)
	switch {
	case errors.Is(err, os.ErrNotExist):
		k.log.Printf("not enrolled: run 'phoenix-local enroll' as root")
	case err != nil:
		return err
	case m.MachineID == "":
		return fmt.Errorf("%s has no machine id", p.machine)
	default:
		if p.strict {
			if err := checkKeyFile(p.machine, k.opt.owners); err != nil {
				return err
			}
		}
		if live, err = newCredential(m); err != nil {
			return err
		}
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.live == nil && live == nil || k.live != nil && live != nil && k.live.file.sameEnrolment(live.file) {
		return nil // nothing new; a staged one in use stays in use
	}
	k.live = live
	k.useLocked(live)
	return nil
}

// useLocked switches to another credential. Sockets that were another machine
// record's are closed until the server names this one's.
func (k *keeper) useLocked(c *credential) {
	old := k.cur
	k.cur = c
	if c == nil {
		k.stopped = true
		return
	}
	if k.servedFor != "" && k.servedFor != c.file.MachineID || old != nil && old.file.Server != c.file.Server {
		k.servedFor = ""
		for name := range k.served {
			k.closeLocked(name)
		}
		clear(k.problems)
	}
}

// admit returns the credential to use for one more caller, or nil.
func (k *keeper) admit() *credential {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.stopped {
		return nil
	}
	return k.cur
}

// stopForwarding is called when the server refused c itself. An answer for a
// credential that is no longer in use changes nothing.
func (k *keeper) stopForwarding(c *credential) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.cur == c && !k.stopped {
		k.stopped, k.retry = true, true
		k.log.Printf("the server does not accept this machine's key; no more requests are passed on")
		k.pollNow()
	}
}

// pollNow wakes the config loop.
func (k *keeper) pollNow() {
	select {
	case k.kick <- struct{}{}:
	default:
	}
}

// loop keeps this machine's configuration current until ctx ends.
func (k *keeper) loop(ctx context.Context) {
	backoff := backoffMin
	for {
		delay := k.poll(ctx, &backoff)
		if k.opt.onDelay != nil {
			k.opt.onDelay(delay)
		}
		t := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-k.kick:
			t.Stop()
		case <-t.C:
		}
	}
}

// poll asks the server once and returns how long to wait.
func (k *keeper) poll(ctx context.Context, backoff *time.Duration) time.Duration {
	k.mu.Lock()
	cur, retry := k.cur, k.retry
	k.retry = false
	k.mu.Unlock()
	if cur == nil || retry {
		// Nothing to ask with, or the server just said the key is dead.
		if k.tryStaged(ctx) {
			return k.activeDelay()
		}
		return pollStopped
	}
	c := cur.fetchConfig(ctx)
	switch c.state {
	case configActive:
		*backoff = backoffMin
		k.active(cur, c)
		return k.activeDelay()
	case configUnknown, configAwaiting:
		*backoff = backoffMin
		k.mu.Lock()
		if k.cur == cur && !k.stopped {
			k.stopped = true
			k.log.Printf("%s; no requests are passed on", c.why)
		}
		k.mu.Unlock()
		if k.tryStaged(ctx) {
			return k.activeDelay()
		}
		return pollStopped
	}
	k.log.Printf("config: %s", c.why)
	d := *backoff
	*backoff = min(*backoff*2, backoffMax)
	return d
}

// activeDelay is the wait after a good answer.
func (k *keeper) activeDelay() time.Duration {
	if k.opt.poll > 0 {
		return k.opt.poll
	}
	return pollActive + rand.N(pollJitter)
}

// active takes the server's answer for c, if c is still in use.
func (k *keeper) active(c *credential, cfg config) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.cur != c {
		return
	}
	if k.stopped {
		k.stopped = false
		k.log.Printf("confirmed as %s", cfg.name)
	}
	if k.cur != k.live && time.Since(k.stagedNote) >= time.Minute {
		k.stagedNote = time.Now()
		k.log.Printf("using the staged enrolment; run 'phoenix-local enroll --finish' as root to make it permanent")
	}
	names := []string{}
	for _, n := range cfg.sockets {
		if machine.ValidSocket(n) && !slices.Contains(names, n) {
			names = append(names, n)
		} else {
			k.log.Printf("the server sent a socket name that is not one; ignored")
		}
	}
	for n := range k.served {
		if !slices.Contains(names, n) {
			k.closeLocked(n)
		}
	}
	clear(k.problems)
	k.servedFor = c.file.MachineID
	for _, n := range names {
		k.serveLocked(n)
	}
	if err := writeSocketCache(k.opt.paths.cache(), c.file.MachineID, names); err != nil {
		k.log.Printf("saving the socket list: %v", err)
	}
}

// tryStaged uses a staged enrolment that the server already confirmed, which a
// crash between that and the switch leaves behind.
func (k *keeper) tryStaged(ctx context.Context) bool {
	p := k.opt.paths
	if p.strict {
		if err := checkKeyFile(p.staged(), k.opt.owners); err != nil {
			k.log.Printf("the staged enrolment is not used: %v", err)
			return false
		}
	}
	m, err := readMachineFile(p.staged())
	if err != nil || m.MachineID == "" {
		return false
	}
	k.mu.Lock()
	cur := k.cur
	k.mu.Unlock()
	if cur != nil && cur.file.sameEnrolment(m) {
		return false // that one was just refused
	}
	c, err := newCredential(m)
	if err != nil {
		return false
	}
	cfg := c.fetchConfig(ctx)
	if cfg.state != configActive {
		return false
	}
	k.mu.Lock()
	if k.cur != cur {
		k.mu.Unlock()
		k.pollNow() // reloaded meanwhile; look again
		return false
	}
	k.useLocked(c)
	k.mu.Unlock()
	k.active(c, cfg)
	return true
}

// leaf is a socket's folder and sock the socket in it.
func (p paths) leaf(name string) string { return filepath.Join(p.endpoints(), name) }
func (p paths) sock(name string) string { return filepath.Join(p.leaf(name), "phoenix.sock") }

// leafProblem says why a socket's folder cannot be used, or "". It only looks.
func leafProblem(p paths, name string, uid int) string {
	fi, err := os.Lstat(p.leaf(name))
	if err != nil {
		return err.Error()
	}
	if got, _ := ownerOf(fi); fi.IsDir() && got == uid && modeBits(fi) == 0755 {
		return ""
	}
	return fmt.Sprintf("its folder is %s, not a folder owned by %s with mode 0755. If a container was started before this socket existed, "+
		"stop that container, remove the folder as root, then run 'systemctl reload phoenix-local'.", describe(fi), serviceName)
}

// serveLocked makes a socket and serves it, unless that is already so. A folder
// that exists is never changed: something may have it mounted.
func (k *keeper) serveLocked(name string) {
	if k.served[name] != nil {
		return
	}
	if err := k.bindLocked(name); err != "" {
		k.problems[name] = err
		k.log.Printf("socket %s: %s", name, err)
	}
}

// bindLocked does that and returns what is wrong, or "".
func (k *keeper) bindLocked(name string) string {
	p := k.opt.paths
	if !machine.ValidSocket(name) {
		return "that is not a socket name"
	}
	if n := len(p.sock(name)); n > maxSocketLen {
		return fmt.Sprintf("its path is %d bytes long; a socket's can be at most %d", n, maxSocketLen)
	}
	if err := os.Mkdir(p.leaf(name), 0755); err == nil {
		if err := os.Chmod(p.leaf(name), 0755); err != nil { // whatever the umask
			return err.Error()
		}
	} else if !errors.Is(err, os.ErrExist) {
		return err.Error()
	}
	if why := leafProblem(p, name, os.Geteuid()); why != "" {
		return why
	}
	if err := os.Remove(p.sock(name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err.Error()
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: p.sock(name), Net: "unix"})
	if err != nil {
		return err.Error()
	}
	// The file is left behind on stop: it answers "refused", so a caller waits
	// instead of taking this for a machine without Phoenix.
	l.SetUnlinkOnClose(false)
	if err := os.Chmod(p.sock(name), 0666); err != nil {
		l.Close()
		return err.Error()
	}
	e := &endpoint{listener: l, server: k.newSocketServer(name)}
	k.served[name] = e
	go func() {
		err := e.server.Serve(&callerListener{UnixListener: l, gauge: k.gauge, busy: make(chan struct{}, 32),
			log: func(uid uint32, code, ref string) { k.logCaller(name, uid, code, ref) }})
		if err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			k.log.Printf("socket %s stopped: %v", name, err)
		}
	}()
	return ""
}

// closeLocked stops serving a socket and removes its file. Its folder stays.
func (k *keeper) closeLocked(name string) {
	e := k.served[name]
	delete(k.served, name)
	e.listener.Close()
	if err := os.Remove(k.opt.paths.sock(name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		k.log.Printf("socket %s: %v", name, err)
	}
	k.log.Printf("socket %s is no longer served", name)
	go e.server.Shutdown(context.Background()) // lets requests under way finish
}

// reload re-reads machine.json and asks the server at once.
func (k *keeper) reload() {
	if err := k.load(); err != nil {
		k.log.Printf("reload: %v; carrying on with what was loaded", err)
	}
	k.pollNow()
}

// stop closes every socket and waits up to 5 s for requests under way. Socket
// files and folders stay.
func (k *keeper) stop() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	k.mu.Lock()
	var wg sync.WaitGroup
	for _, e := range k.served {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if e.server.Shutdown(ctx) != nil {
				e.server.Close()
			}
		}()
	}
	k.mu.Unlock()
	wg.Wait()
}

// logCaller logs one refused request or server failure: never a body, a key, a
// code or a seal header.
func (k *keeper) logCaller(socket string, uid uint32, code, ref string) {
	if ref != "" {
		ref = " ref " + ref
	}
	k.log.Printf("socket %s uid %d: %s%s", socket, uid, code, ref)
}

// notifyReady tells systemd that the service is up.
func notifyReady() error {
	name := os.Getenv("NOTIFY_SOCKET")
	if name == "" {
		return nil
	}
	c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: name, Net: "unixgram"})
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = c.Write([]byte("READY=1"))
	return err
}

// run serves until SIGTERM or SIGINT.
func (k *keeper) run(signals <-chan os.Signal) error {
	if err := k.start(); err != nil {
		return err
	}
	if err := notifyReady(); err != nil {
		k.log.Printf("telling systemd: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		k.loop(ctx)
	}()
	for s := range signals {
		if s == syscall.SIGHUP {
			k.reload()
			continue
		}
		break
	}
	cancel()
	<-done
	k.stop()
	return nil
}
