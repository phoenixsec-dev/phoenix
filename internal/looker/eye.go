//go:build linux

package looker

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"github.com/phoenixsec/phoenix/internal/recognize"
)

// View is what only the privileged part can tell of a process.
type View struct {
	Program recognize.Path `json:"program"`
	Folder  recognize.Path `json:"folder"`
	// Normal: it has the machine's own view of its files, that of process 1.
	Normal bool `json:"normal"`
}

// Seer tells the view of the process that has a number now. That it is the
// process the asker means is for the asker to make sure of. The error is ErrGone
// for no such process, and any other when nothing can be told at all.
type Seer interface {
	See(pid int) (View, error)
}

// Eye is the whole of what the privileged part does. It refers to files and reads
// links, and never opens a file to read it: after it is made, the only thing
// it reads is the list of process 1's mounts, which it holds open.
type Eye struct {
	mu     sync.Mutex
	mounts *os.File
}

// first is process 1, whose view of the files is the machine's. Only a test,
// which may not look at that one, changes it.
var first = "/proc/1"

// NewEye opens that list.
func NewEye() (*Eye, error) {
	f, err := os.Open(first + "/mountinfo")
	if err != nil {
		return nil, err
	}
	return &Eye{mounts: f}, nil
}

const (
	oPath     = 0x200000 // O_PATH: refer to a file without opening it
	openFlags = oPath | syscall.O_CLOEXEC
)

// See implements Seer.
func (e *Eye) See(pid int) (View, error) {
	// This folder stays that process's, or stops working.
	dir, err := syscall.Open("/proc/"+strconv.Itoa(pid), openFlags|syscall.O_DIRECTORY, 0)
	if err != nil {
		return View{}, ErrGone
	}
	defer syscall.Close(dir)
	at := "/proc/self/fd/" + strconv.Itoa(dir) + "/"
	program, folder, root := refer(at+"exe"), refer(at+"cwd"), refer(at+"root")
	defer program.close()
	defer folder.close()
	defer root.close()
	// Read while the handles are held: a mount's number is not given to another
	// one as long as something refers to it.
	m, err := e.machine()
	if err != nil {
		return View{}, err
	}
	ns, err := os.Readlink(at + "ns/mnt")
	return View{
		Program: program.trust(m),
		Folder:  folder.trust(m),
		Normal:  err == nil && ns == m.namespace && root.err == nil && root.path == m.root.path && root.mount == m.root.mount,
	}, nil
}

// machine is the machine's normal view: that of process 1.
type machine struct {
	namespace string
	root      file
	mounts    map[uint64]bool
}

func (e *Eye) machine() (machine, error) {
	m := machine{mounts: map[uint64]bool{}}
	var err error
	if m.namespace, err = os.Readlink(first + "/ns/mnt"); err != nil {
		return m, fmt.Errorf("process 1 cannot be looked at: %w", err)
	}
	m.root = refer(first + "/root")
	m.root.close()
	if m.root.err != nil {
		return m, fmt.Errorf("process 1 cannot be looked at: %w", m.root.err)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, err := e.mounts.Seek(0, io.SeekStart); err != nil {
		return m, err
	}
	b, err := io.ReadAll(e.mounts)
	if err != nil {
		return m, err
	}
	for line := range bytes.Lines(b) {
		first, _, _ := bytes.Cut(line, []byte(" "))
		id, err := strconv.ParseUint(string(first), 10, 64)
		if err != nil {
			return m, errors.New("the list of mounts is not as expected")
		}
		m.mounts[id] = true
	}
	if !m.mounts[m.root.mount] {
		return m, errors.New("process 1's root is not among its mounts")
	}
	return m, nil
}

// file is a file or folder referred to by a handle: nothing of it is read, and
// its file system, which may be somebody's own program, is not asked.
type file struct {
	fd    int
	path  string
	mount uint64
	err   error
}

// refer follows a link under /proc. The path and the mount are the handle's, so
// they belong together.
func refer(link string) (f file) {
	if f.fd, f.err = syscall.Open(link, openFlags, 0); f.err != nil {
		f.fd = -1
		return f
	}
	if f.path, f.err = os.Readlink("/proc/self/fd/" + strconv.Itoa(f.fd)); f.err == nil {
		f.mount, f.err = mountOf(f.fd)
	}
	return f
}

func (f file) close() {
	if f.fd >= 0 {
		syscall.Close(f.fd)
	}
}

// mountOf returns the number of the mount a handle is on.
func mountOf(fd int) (uint64, error) {
	const (
		emptyPath = 0x1000 // AT_EMPTY_PATH: the handle itself
		dontSync  = 0x4000 // AT_STATX_DONT_SYNC: do not ask its file system
		wantMount = 0x1000 // STATX_MNT_ID
	)
	var buf [32]uint64 // struct statx; the mask is its first half word, stx_mnt_id at byte 144
	empty := [1]byte{}
	if sysStatx == 0 {
		return 0, syscall.ENOSYS
	}
	if _, _, e := syscall.Syscall6(sysStatx, uintptr(fd), uintptr(unsafe.Pointer(&empty)), emptyPath|dontSync, wantMount, uintptr(unsafe.Pointer(&buf)), 0); e != 0 {
		return 0, e
	}
	if *(*uint32)(unsafe.Pointer(&buf))&wantMount == 0 {
		return 0, errors.New("the kernel does not say which mount a file is on")
	}
	return buf[144/8], nil
}

// trust says how far a path can be believed. It has to be on one of the
// machine's own mounts: the kernel gives the path a file has where it is
// mounted, and a process can run one out of somebody's private mounts without
// being in there itself.
func (f file) trust(m machine) recognize.Path {
	path, state := f.path, recognize.OK
	switch {
	case f.err != nil:
		return recognize.Path{State: recognize.Unreadable}
	case !m.mounts[f.mount]:
		state = recognize.Foreign
	}
	if p, gone := strings.CutSuffix(path, " (deleted)"); gone {
		path = p
		if state == recognize.OK {
			state = recognize.Deleted
		}
	}
	if !recognize.CleanPath(path) {
		return recognize.Path{State: recognize.Unreadable}
	}
	return recognize.Path{Path: path, State: state}
}
