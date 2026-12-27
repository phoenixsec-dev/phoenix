//go:build linux

// Package looker sees which program a caller is: it follows the caller and its
// parents, and describes each one. For the program and folder of another login's
// process Linux asks for a permission the local service must not have, so that
// bit is a process of its own (Eye, Serve) that can do nothing else. See
// docs/recognizing-programs-design.md.
package looker

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"syscall"
	"unsafe"
)

// Handle is a process, not its number: it never comes to mean another one.
type Handle struct{ f *os.File }

// Close lets go of the handle.
func (h *Handle) Close() {
	if h != nil {
		h.f.Close()
	}
}

const (
	soPeerPidfd  = 77  // SO_PEERPIDFD, Linux 6.5
	sysPidfdOpen = 434 // the same on every architecture
	pollIn       = 1
)

var (
	// ErrGone: the process has ended.
	ErrGone = errors.New("the process has ended")
	// ErrNoHandle: this kernel cannot say which process connected.
	ErrNoHandle = errors.New("this Linux kernel cannot give a handle for a caller (it needs 6.5 or later)")
)

// Open returns a handle for the process that has this number now.
func Open(pid int) (*Handle, error) {
	fd, _, e := syscall.Syscall(sysPidfdOpen, uintptr(pid), 0, 0)
	switch e {
	case 0:
		syscall.CloseOnExec(int(fd))
		return &Handle{os.NewFile(fd, "pidfd")}, nil
	case syscall.ESRCH:
		return nil, ErrGone
	}
	return nil, fmt.Errorf("pidfd_open: %w", e)
}

// Caller asks the kernel who made a connection: the user number it had then, and
// a handle for the process. Newer kernels give one for a process that has ended
// too, so ask Alive.
func Caller(c *net.UnixConn) (uid uint32, h *Handle, err error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, nil, err
	}
	var cred *syscall.Ucred
	fd := -1
	ctlErr := raw.Control(func(s uintptr) {
		if cred, err = syscall.GetsockoptUcred(int(s), syscall.SOL_SOCKET, syscall.SO_PEERCRED); err == nil {
			fd, err = syscall.GetsockoptInt(int(s), syscall.SOL_SOCKET, soPeerPidfd)
		}
	})
	switch {
	case ctlErr != nil:
		return 0, nil, ctlErr
	case errors.Is(err, syscall.ENOPROTOOPT):
		return cred.Uid, nil, ErrNoHandle
	case errors.Is(err, syscall.ESRCH), errors.Is(err, syscall.EINVAL):
		return cred.Uid, nil, ErrGone
	case err != nil:
		return 0, nil, err
	}
	syscall.CloseOnExec(fd)
	return cred.Uid, &Handle{os.NewFile(uintptr(fd), "pidfd")}, nil
}

// with runs fn on the handle's descriptor, which stays open meanwhile. It is an
// error if it was closed, or there never was one.
func (h *Handle) with(fn func(fd int)) error {
	if h == nil {
		return os.ErrClosed
	}
	c, err := h.f.SyscallConn()
	if err != nil {
		return err
	}
	return c.Control(func(fd uintptr) { fn(int(fd)) })
}

// Alive reports whether the process still runs. One that has ended but was not
// collected by its parent does not, and neither does one whose handle is closed.
func (h *Handle) Alive() (alive bool) {
	err := h.with(func(fd int) {
		p := struct {
			fd      int32
			events  int16
			revents int16
		}{fd: int32(fd), events: pollIn}
		for {
			var now syscall.Timespec
			n, _, e := syscall.Syscall6(syscall.SYS_PPOLL, uintptr(unsafe.Pointer(&p)), 1, uintptr(unsafe.Pointer(&now)), 0, 0, 0)
			if e != syscall.EINTR {
				alive = e == 0 && n == 0
				return
			}
		}
	})
	return alive && err == nil
}

// number is the process's number. It means this process only as long as Alive
// says so afterwards.
func (h *Handle) number() (int, error) {
	var b []byte
	var err error
	if err2 := h.with(func(fd int) { b, err = os.ReadFile("/proc/self/fdinfo/" + strconv.Itoa(fd)) }); err2 != nil {
		return 0, ErrGone
	}
	if err != nil {
		return 0, err
	}
	s, _ := fieldOf(b, "Pid:")
	n, err := strconv.Atoi(s)
	switch {
	case err != nil:
		return 0, errors.New("the kernel does not say which process a handle is")
	case n < 0:
		return 0, ErrGone
	case n == 0:
		return 0, errors.New("the process is not in this machine's process list")
	}
	return n, nil
}

// fieldOf returns the rest of the line that begins with name.
func fieldOf(text []byte, name string) (string, bool) {
	for line := range bytes.Lines(text) {
		if rest, ok := bytes.CutPrefix(line, []byte(name)); ok {
			return string(bytes.TrimSpace(rest)), true
		}
	}
	return "", false
}
