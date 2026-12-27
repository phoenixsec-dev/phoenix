//go:build linux && (amd64 || arm64)

package looker

import (
	"fmt"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

// allowedCalls are the only system calls the privileged part can make once it
// is locked. Three have a condition of their own in filter. It has no way to
// open a file for reading, open a connection, start a program, trace a process or
// read its memory, or take anything from it.
var allowedCalls = append([]uintptr{
	// Its listener and connections, and the mount list it already has open.
	syscall.SYS_ACCEPT4, syscall.SYS_READ, syscall.SYS_WRITE, syscall.SYS_CLOSE, syscall.SYS_LSEEK, syscall.SYS_FSTAT,
	syscall.SYS_GETSOCKOPT, syscall.SYS_SETSOCKOPT, syscall.SYS_GETSOCKNAME, syscall.SYS_GETPEERNAME, syscall.SYS_SHUTDOWN, syscall.SYS_FCNTL,
	syscall.SYS_EPOLL_CREATE1, syscall.SYS_EPOLL_CTL, syscall.SYS_EPOLL_PWAIT, syscall.SYS_EVENTFD2, syscall.SYS_PIPE2,
	// Looking.
	syscall.SYS_READLINKAT, sysStatx,
	// What a Go program needs to run at all.
	syscall.SYS_FUTEX, syscall.SYS_MMAP, syscall.SYS_MUNMAP, syscall.SYS_MPROTECT, syscall.SYS_MADVISE, syscall.SYS_BRK, syscall.SYS_MINCORE,
	syscall.SYS_RT_SIGACTION, syscall.SYS_RT_SIGPROCMASK, syscall.SYS_RT_SIGRETURN, syscall.SYS_SIGALTSTACK, syscall.SYS_RESTART_SYSCALL,
	syscall.SYS_NANOSLEEP, syscall.SYS_CLOCK_GETTIME, syscall.SYS_CLOCK_NANOSLEEP, syscall.SYS_SCHED_YIELD, syscall.SYS_SCHED_GETAFFINITY,
	syscall.SYS_GETPID, syscall.SYS_GETTID, syscall.SYS_SET_ROBUST_LIST, syscall.SYS_EXIT, syscall.SYS_EXIT_GROUP,
}, extraCalls...)

// instruction is one step of a classic BPF program.
type instruction struct {
	code   uint16
	jt, jf uint8
	k      uint32
}

const (
	bpfLoad   = 0x20 // load a word of the call
	bpfEqual  = 0x15
	bpfAnyBit = 0x45
	bpfReturn = 0x06

	offCall = 0
	offArch = 4
	offArg0 = 16
	offArg2 = 32

	retAllow = 0x7fff0000
	retError = 0x00050000 // the call fails with the error in the low bits

	cloneThread = 0x00010000 // CLONE_THREAD
	sysClone3   = 435        // on amd64 and arm64
)

// filter is the program the kernel runs for every system call: a list of the
// ones allowed, and everything else fails with "not permitted". clone3
// alone fails with "no such call": in a build with cgo the C library starts threads
// with it, and turns to clone only for that answer. clone3 must never be allowed.
// Whether it starts a thread or a process is in memory, where a filter cannot look.
func filter(pid int) []instruction {
	deny := instruction{bpfReturn, 0, 0, retError | uint32(syscall.EPERM)}
	allow := instruction{bpfReturn, 0, 0, retAllow}
	p := []instruction{
		{bpfLoad, 0, 0, offArch}, {bpfEqual, 1, 0, auditArch}, deny,
		{bpfLoad, 0, 0, offCall},
		{bpfEqual, 0, 1, sysClone3}, {bpfReturn, 0, 0, retError | uint32(syscall.ENOSYS)},
	}
	for _, nr := range allowedCalls {
		p = append(p, instruction{bpfEqual, 0, 1, uint32(nr)}, allow)
	}
	// when allows one call only if a test of an argument's low half holds.
	when := func(nr uintptr, arg uint32, test instruction) {
		test.jt, test.jf = 0, 1
		p = append(p, instruction{bpfEqual, 0, 4, uint32(nr)}, instruction{bpfLoad, 0, 0, arg}, test, allow, deny)
	}
	when(syscall.SYS_OPENAT, offArg2, instruction{code: bpfAnyBit, k: oPath})      // refer to a file, never read or write it
	when(syscall.SYS_CLONE, offArg0, instruction{code: bpfAnyBit, k: cloneThread}) // a thread, not a process
	when(syscall.SYS_TGKILL, offArg0, instruction{code: bpfEqual, k: uint32(pid)}) // Go interrupts its own threads
	return append(p, deny)
}

// Lock gives up everything but looking, for good, in all threads. It must be
// called before the first question is read.
func Lock() error {
	prog := filter(os.Getpid())
	fprog := struct {
		len uint16
		p   *instruction
	}{uint16(len(prog)), &prog[0]}
	const (
		noNewPrivileges = 38 // PR_SET_NO_NEW_PRIVS
		setFilter       = 1  // SECCOMP_SET_MODE_FILTER
		allThreads      = 1  // SECCOMP_FILTER_FLAG_TSYNC
	)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if _, _, e := syscall.RawSyscall6(syscall.SYS_PRCTL, noNewPrivileges, 1, 0, 0, 0, 0); e != 0 {
		return fmt.Errorf("giving up new privileges: %w", e)
	}
	r, _, e := syscall.RawSyscall(sysSeccomp, setFilter, allThreads, uintptr(unsafe.Pointer(&fprog)))
	runtime.KeepAlive(prog)
	if e != 0 {
		return fmt.Errorf("limiting its own system calls: %w", e)
	}
	if r != 0 {
		return fmt.Errorf("limiting its own system calls: thread %d could not be", r)
	}
	return nil
}
