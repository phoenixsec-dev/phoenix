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
	"sync/atomic"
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
	binary string // "": installedBinary
	limits limits
	rec    *recognizer   // nil: the real one
	poll   time.Duration // 0: pollActive plus jitter
	// For tests: how long the config loop waits next, and each socket tried.
	onDelay func(time.Duration)
	onBind  func(name string)
}

// endpoint is one socket being served, and which folder and file that is.
type endpoint struct {
	name       string
	listener   *net.UnixListener
	server     *http.Server
	leaf, sock fileID
}

// fileID tells one file from another that took its place.
type fileID struct{ dev, ino uint64 }

// idOf returns what is at path now; the zero value for nothing.
func idOf(path string) fileID {
	fi, err := os.Lstat(path)
	if err != nil {
		return fileID{}
	}
	st := fi.Sys().(*syscall.Stat_t)
	return fileID{uint64(st.Dev), st.Ino}
}

// keeper is the running service.
type keeper struct {
	opt   options
	log   *log.Logger
	gauge *gauge
	// The common socket has a gauge and a recognizer of its own.
	commonGauge *gauge
	refusals    *refusals
	rec         *recognizer
	retest      atomic.Bool   // test what it rests on again, also if it works
	kick        chan struct{} // poll now

	mu sync.Mutex
	// live is machine.json's credential and cur the one in use: live, or the
	// staged one when live does not work. stopped: the one in use is refused by
	// the server, or there is none; no new caller is admitted until the server
	// says active for what is loaded then.
	live, cur *credential
	stopped   bool
	// gen goes up whenever cur changes or is refused. An answer counts only if
	// it has not since the question was asked.
	gen        uint64
	refused    bool // cur was just refused: look for another before asking again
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
	if opt.rec == nil {
		opt.rec = newRecognizer(opt.paths.look, opt.paths.strict, func(s string) { l.Print(s) })
	}
	return &keeper{opt: opt, log: l, gauge: newGauge(opt.limits), commonGauge: newGauge(commonLimits), refusals: newRefusals(), rec: opt.rec, kick: make(chan struct{}, 1), stopped: true,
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
			self = installedBinary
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
	cached, note := readCache(p.cache(), id)
	names, whose := cached.Sockets, cached.MachineID
	if cached.Recognize {
		names = append(slices.Clone(names), common)
		k.rec.test(true)
	}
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
	if k.live != nil && live != nil && k.live.file.sameEnrolment(live.file) {
		live = k.live
	}
	// Also when it is the same: a staged one in use is chosen again, or not, as at
	// a start, and no answer to an earlier question counts.
	k.live = live
	k.useLocked(live)
	return nil
}

// useLocked switches to another credential. Sockets that were another machine
// record's are closed until the server names this one's.
func (k *keeper) useLocked(c *credential) {
	old := k.cur
	k.cur = c
	k.gen++
	k.refused = false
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

// admit returns the credential to use for one more caller on e, or nil, and the
// generation its answer will belong to. A
// caller whose socket was closed while it was still sending is not admitted:
// the name may be another machine record's by now.
func (k *keeper) admit(e *endpoint) (*credential, uint64) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.stopped || k.served[e.name] != e {
		return nil, 0
	}
	return k.cur, k.gen
}

// stopForwarding is called when the server refused c itself, for a caller
// admitted at gen. If anything changed since, it says nothing about now.
func (k *keeper) stopForwarding(c *credential, gen uint64) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.cur == c && k.gen == gen && !k.stopped {
		k.stopLocked("the server does not accept this machine's key")
		k.refused = true
		k.pollNow()
	}
}

// stopLocked stops admitting callers. Answers already on their way no longer count.
func (k *keeper) stopLocked(why string) {
	if !k.stopped {
		k.log.Printf("%s; no more requests are passed on", why)
	}
	k.stopped = true
	k.gen++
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
		if delay == again && ctx.Err() == nil {
			continue
		}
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

// again is poll's answer when something changed under it.
const again = time.Duration(0)

// poll asks the server once and returns how long to wait.
func (k *keeper) poll(ctx context.Context, backoff *time.Duration) time.Duration {
	k.mu.Lock()
	cur, live, gen := k.cur, k.live, k.gen
	refused := k.refused
	k.refused = false
	k.mu.Unlock()
	if cur == nil || refused {
		return k.recover(ctx, gen, backoff)
	}
	c := cur.fetchConfig(ctx)
	switch c.state {
	case configActive:
		*backoff = backoffMin
		k.testRecognizing(c)
		if !k.take(gen, cur, c) {
			return again
		}
		return k.activeDelay()
	case configUnknown, configNotConfirmed, configAwaiting:
		k.mu.Lock()
		if k.gen != gen {
			k.mu.Unlock()
			return again
		}
		k.stopLocked(c.why)
		gen = k.gen
		k.mu.Unlock()
		return k.recover(ctx, gen, backoff)
	case configFailed, configNonsense:
		// The live one's server may be gone for good.
		if cur == live {
			if s := k.tryStaged(ctx, gen); s == stagedUsed {
				*backoff = backoffMin
				return k.activeDelay()
			}
		}
	}
	k.log.Printf("config: %s", c.why)
	return later(backoff)
}

// testRecognizing tries what the common socket rests on, if there is to be one:
// at first, after a reload, and at every question to the server while it fails.
func (k *keeper) testRecognizing(c config) {
	if c.recognize {
		k.rec.test(k.retest.Swap(false))
	}
}

// later is the next wait after a question nobody answered.
func later(backoff *time.Duration) time.Duration {
	d := *backoff
	*backoff = min(*backoff*2, backoffMax)
	return d
}

// recover looks for another enrolment after the one in use was refused, or when
// there is none.
func (k *keeper) recover(ctx context.Context, gen uint64, backoff *time.Duration) time.Duration {
	k.mu.Lock()
	if k.gen != gen {
		k.mu.Unlock()
		return again
	}
	if k.cur != k.live && k.live != nil { // a staged one died: back to the live one
		k.useLocked(k.live)
		k.mu.Unlock()
		return again
	}
	k.mu.Unlock()
	switch k.tryStaged(ctx, gen) {
	case stagedUsed:
		*backoff = backoffMin
		return k.activeDelay()
	case stagedSilent: // it may be the only one; do not wait five minutes
		return later(backoff)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.gen != gen {
		return again
	}
	*backoff = backoffMin
	return pollStopped
}

// activeDelay is the wait after a good answer.
func (k *keeper) activeDelay() time.Duration {
	if k.opt.poll > 0 {
		return k.opt.poll
	}
	return pollActive + rand.N(pollJitter)
}

// take uses c, for which the server answered cfg, unless something changed since
// gen. It reports whether it did.
func (k *keeper) take(gen uint64, c *credential, cfg config) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.gen != gen {
		return false
	}
	if k.cur != c {
		k.useLocked(c)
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
	saved := names
	if cfg.recognize {
		names = append(slices.Clone(names), common)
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
	if err := writeSocketCache(k.opt.paths.cache(), c.file.MachineID, saved, cfg.recognize); err != nil {
		k.log.Printf("saving the socket list: %v", err)
	}
	return true
}

// What tryStaged found.
type stagedResult int

const (
	stagedNone   stagedResult = iota // none that can be used
	stagedUsed                       // it is in use now
	stagedSilent                     // there is one, but its server gave no usable answer
)

// tryStaged uses a staged enrolment that its server already confirmed, which a
// crash between that and the switch leaves behind.
func (k *keeper) tryStaged(ctx context.Context, gen uint64) stagedResult {
	p := k.opt.paths
	if p.strict {
		if err := checkKeyFile(p.staged(), k.opt.owners); err != nil {
			k.log.Printf("the staged enrolment is not used: %v", err)
			return stagedNone
		}
	}
	m, err := readMachineFile(p.staged())
	if err != nil || m.MachineID == "" {
		return stagedNone
	}
	k.mu.Lock()
	cur, live := k.cur, k.live
	k.mu.Unlock()
	for _, c := range []*credential{cur, live} {
		if c != nil && c.file.sameEnrolment(m) {
			return stagedNone // that one was just asked
		}
	}
	c, err := newCredential(m)
	if err != nil {
		return stagedNone
	}
	cfg := c.fetchConfig(ctx)
	switch cfg.state {
	case configActive:
		k.testRecognizing(cfg)
		if k.take(gen, c, cfg) {
			return stagedUsed
		}
	case configFailed, configNonsense:
		return stagedSilent
	}
	return stagedNone
}

// leaf is a socket's folder and sock the socket in it.
func (p paths) leaf(name string) string {
	if name == common {
		return p.common
	}
	return filepath.Join(p.endpoints(), name)
}
func (p paths) sock(name string) string { return filepath.Join(p.leaf(name), "phoenix.sock") }

// leafOwner is who owns a socket's folder; a test says something else.
var leafOwner = func(_ string, fi os.FileInfo) int {
	uid, _ := ownerOf(fi)
	return uid
}

// leafProblem says why a socket's folder cannot be used, or "". It only looks.
func leafProblem(p paths, name string, uid int) string {
	fi, err := os.Lstat(p.leaf(name))
	if err != nil {
		return err.Error()
	}
	if fi.IsDir() && leafOwner(name, fi) == uid && modeBits(fi) == 0755 {
		return ""
	}
	if name == common {
		return fmt.Sprintf("%s is %s, not a folder owned by %s with mode 0755; run the installer again", p.common, describe(fi), serviceName)
	}
	return fmt.Sprintf("its folder is %s, not a folder owned by %s with mode 0755. If a container was started before this socket existed, "+
		"stop that container, remove the folder as root, then run 'systemctl reload phoenix-local'.", describe(fi), serviceName)
}

// serveLocked makes a socket and serves it, unless that is already so. A folder
// that exists is never changed: something may have it mounted.
func (k *keeper) serveLocked(name string) {
	if e := k.served[name]; e != nil {
		p := k.opt.paths
		if idOf(p.leaf(name)) == e.leaf && idOf(p.sock(name)) == e.sock && leafProblem(p, name, os.Geteuid()) == "" {
			return
		}
		k.closeLocked(name) // its folder or socket was changed or replaced
	}
	if k.opt.onBind != nil {
		k.opt.onBind(name)
	}
	if err := k.bindLocked(name); err != "" {
		k.problems[name] = err
		k.log.Printf("socket %s: %s", socketLabel(name), err)
	}
}

// bindLocked does that and returns what is wrong, or "".
func (k *keeper) bindLocked(name string) string {
	p := k.opt.paths
	if !machine.ValidSocket(name) && name != common {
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
	if fi, err := os.Lstat(p.sock(name)); err == nil && name == common && fi.Mode()&os.ModeSocket == 0 {
		return fmt.Sprintf("%s is %s, not a socket; it is not Phoenix's", p.sock(name), describe(fi))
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
	e := &endpoint{name: name, listener: l, leaf: idOf(p.leaf(name)), sock: idOf(p.sock(name))}
	e.server = k.newSocketServer(e)
	k.served[name] = e
	go func() {
		g := k.gauge
		if name == common {
			g = k.commonGauge
		}
		err := e.server.Serve(&callerListener{UnixListener: l, gauge: g, look: name == common, busy: make(chan struct{}, 32),
			log: func(uid uint32, code, ref string) { k.logCaller(name, uid, code, ref) }})
		if err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			k.log.Printf("socket %s stopped: %v", socketLabel(name), err)
		}
	}()
	return ""
}

// closeLocked stops serving a socket and removes its file, if that is still the
// one and its folder is still right. The folder stays.
func (k *keeper) closeLocked(name string) {
	e := k.served[name]
	delete(k.served, name)
	e.listener.Close()
	if p := k.opt.paths; idOf(p.leaf(name)) == e.leaf && idOf(p.sock(name)) == e.sock && leafProblem(p, name, os.Geteuid()) == "" {
		if err := os.Remove(p.sock(name)); err != nil {
			k.log.Printf("socket %s: %v", socketLabel(name), err)
		}
	}
	k.log.Printf("socket %s is no longer served", socketLabel(name))
	go e.server.Shutdown(context.Background()) // lets requests under way finish
}

// reload re-reads machine.json and asks the server at once.
func (k *keeper) reload() {
	k.retest.Store(true)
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
	k.log.Printf("socket %s uid %d: %s%s", socketLabel(socket), uid, code, ref)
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
