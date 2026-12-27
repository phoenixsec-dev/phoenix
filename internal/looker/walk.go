//go:build linux

package looker

import (
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/phoenixsec/phoenix/internal/recognize"
)

// errChanged: the process kept changing while it was looked at.
var errChanged = errors.New("the process kept changing")

// Walk describes a caller and its parents, up to the first process that does not
// run as the caller through and through. The error is ErrGone when the caller
// has ended; any other means that nothing can be looked at. The login's name is
// left for the caller of this to fill in.
func Walk(s Seer, caller *Handle, uid uint32) (recognize.Facts, error) {
	var f recognize.Facts
	for range 3 {
		f = recognize.Facts{V: recognize.FactsVersion, UID: uid}
		whole, err := walk(s, caller, &f)
		if !caller.Alive() {
			return recognize.Facts{}, ErrGone
		}
		if err != nil {
			return recognize.Facts{}, err
		}
		if whole {
			return f, nil
		}
	}
	f.Broken = true // a parent ended or changed every time
	return f, nil
}

// walk does it once. whole is false when a process went away or changed
// underneath, so that another try can do better.
func walk(s Seer, caller *Handle, f *recognize.Facts) (whole bool, err error) {
	h := caller
	defer func() {
		if h != caller {
			h.Close()
		}
	}()
	for {
		p, parent, err := look(s, h, f)
		if errors.Is(err, ErrGone) || errors.Is(err, errChanged) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if p == nil { // another login's; a caller that is somebody else by now is nobody
			f.Broken = len(f.Chain) == 0
			return true, nil
		}
		f.Chain = append(f.Chain, *p)
		if h != caller {
			h.Close()
		}
		if h = parent; h == nil {
			return true, nil
		}
		if len(f.Chain) == recognize.MaxChain {
			f.Broken = true
			return true, nil
		}
	}
}

// look describes one process and returns a handle for its parent, nil if it has
// none. Everything is looked at twice and must be the same, so that a program and
// a folder that never were together are not put together. p is nil if the process
// is not the caller's login's.
func look(s Seer, h *Handle, f *recognize.Facts) (p *recognize.Process, parent *Handle, err error) {
	for range 5 {
		p, parent, err = lookOnce(s, h, f)
		if err == nil {
			return p, parent, nil
		}
		if !h.Alive() {
			return nil, nil, ErrGone
		}
		if !errors.Is(err, errChanged) && !errors.Is(err, ErrGone) {
			return nil, nil, err
		}
	}
	return nil, nil, errChanged
}

func lookOnce(s Seer, h *Handle, f *recognize.Facts) (p *recognize.Process, parent *Handle, err error) {
	pid, err := h.number()
	if err != nil {
		return nil, nil, err
	}
	// This folder stays this process's, or stops working: the process still ran
	// after it was opened, so the number was its own.
	dir, err := syscall.Open("/proc/"+strconv.Itoa(pid), openFlags|syscall.O_DIRECTORY, 0)
	if err != nil {
		if h.Alive() {
			err = errors.New("the service cannot see other logins' processes; is /proc mounted with hidepid?")
		}
		return nil, nil, err
	}
	defer syscall.Close(dir)
	if !h.Alive() {
		return nil, nil, ErrGone
	}
	at := "/proc/self/fd/" + strconv.Itoa(dir) + "/"
	uids, ppid, err := status(at)
	if err != nil {
		return nil, nil, err
	}
	if uids != [4]uint32{f.UID, f.UID, f.UID, f.UID} {
		return nil, nil, nil
	}
	v, err := s.See(pid)
	if err != nil {
		return nil, nil, err
	}
	p = &recognize.Process{Program: v.Program, Folder: v.Folder, Normal: v.Normal}
	if recognize.Interpreter(v.Program.Path) {
		p.Script = scripts.of(at, f.UID, v.Folder)
	}
	if len(f.Chain) == 0 {
		f.Unit, f.UnitRead = unit(at)
	}
	if ppid > 0 {
		if parent, err = Open(ppid); err != nil {
			if errors.Is(err, ErrGone) {
				err = errChanged
			}
			return nil, nil, err
		}
	}
	// Still its parent, so the handle just opened is the parent's.
	uids2, ppid2, err := status(at)
	v2, err2 := s.See(pid)
	if err != nil || err2 != nil || uids2 != uids || ppid2 != ppid || v2 != v || !h.Alive() {
		parent.Close()
		return nil, nil, errChanged
	}
	return p, parent, nil
}

// status reads a process's four user numbers and its parent's number.
func status(at string) (uids [4]uint32, ppid int, err error) {
	b, err := os.ReadFile(at + "status")
	if err != nil {
		return uids, 0, err
	}
	u, ok1 := fieldOf(b, "Uid:")
	p, ok2 := fieldOf(b, "PPid:")
	parts := strings.Fields(u)
	if !ok1 || !ok2 || len(parts) != len(uids) {
		return uids, 0, errors.New("/proc is not as expected")
	}
	for i := range uids {
		n, err := strconv.ParseUint(parts[i], 10, 32)
		if err != nil {
			return uids, 0, err
		}
		uids[i] = uint32(n)
	}
	ppid, err = strconv.Atoi(p)
	return uids, ppid, err
}

// unit is the systemd service a process belongs to: the first part of its
// control group's path that is not a slice, if that is a service. What a login
// starts under its own systemd is below user@<number>.service, and what runs in
// a container below the container's, whatever they call it. read is false where
// that cannot be told, also on a system with the old control groups.
func unit(at string) (name string, read bool) {
	b, err := os.ReadFile(at + "cgroup")
	if err != nil {
		return "", false
	}
	return unitIn(string(b))
}

func unitIn(text string) (name string, read bool) {
	path, ok := strings.CutPrefix(strings.TrimSuffix(text, "\n"), "0::/")
	if !ok || strings.Contains(path, "\n") || strings.HasPrefix(path, "..") || strings.HasSuffix(path, " (deleted)") {
		return "", false
	}
	for part := range strings.SplitSeq(path, "/") {
		if strings.HasSuffix(part, ".slice") {
			continue
		}
		if strings.HasSuffix(part, ".service") {
			return part, true
		}
		break
	}
	return "", true
}

// scriptReader reads command lines. That is reading the other process's memory,
// which it can make slow or endless on purpose, so each read has a time limit,
// and each login a number of reads it can keep hanging.
type scriptReader struct {
	mu      sync.Mutex
	hanging map[uint32]int
}

var scripts = scriptReader{hanging: map[uint32]int{}}

const (
	maxHanging  = 4
	scriptWait  = time.Second
	maxArgBytes = 64 << 10
)

// of returns the script an interpreter was told to run (recognize.ScriptOf).
func (s *scriptReader) of(at string, uid uint32, folder recognize.Path) *recognize.Path {
	unreadable := &recognize.Path{State: recognize.Unreadable}
	f, err := os.Open(at + "cmdline")
	if err != nil {
		return unreadable
	}
	s.mu.Lock()
	if s.hanging[uid] >= maxHanging {
		s.mu.Unlock()
		f.Close()
		return unreadable
	}
	s.hanging[uid]++
	s.mu.Unlock()
	done := make(chan []byte, 1)
	go func() {
		b, err := io.ReadAll(io.LimitReader(f, maxArgBytes))
		f.Close()
		if err != nil {
			b = nil
		}
		s.mu.Lock()
		if s.hanging[uid]--; s.hanging[uid] == 0 {
			delete(s.hanging, uid)
		}
		s.mu.Unlock()
		done <- b
	}()
	select {
	case b := <-done:
		return recognize.ScriptOf(splitArgs(string(b)), folder)
	case <-time.After(scriptWait):
		return unreadable
	}
}

// splitArgs splits a command line as the kernel gives it. The last argument is
// left out if it may have been cut.
func splitArgs(s string) []string {
	args := strings.Split(s, "\x00")
	return args[:len(args)-1]
}
