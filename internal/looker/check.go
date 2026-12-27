//go:build linux

package looker

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"syscall"
	"time"

	"github.com/phoenixsec/phoenix/internal/recognize"
)

// Checked is one thing that recognizing a program rests on, tried for real.
type Checked struct {
	What string
	Err  error
}

// Check tries all of them on this machine, asking the privileged part as any
// caller's request does. sandboxed is the number of the service's process, which
// systemd gives a private view of the files and which must be told apart by it;
// 0 leaves that out.
func Check(s Seer, sandboxed int) []Checked {
	return []Checked{
		{"Linux says which process a caller is", checkCaller()},
		{"a caller that has ended is noticed", checkEnded()},
		{"other logins' processes can be followed", checkOthers()},
		{"the part that looks at processes can look", checkEye(s, sandboxed)},
	}
}

// Failed returns the first failure in one sentence, nil if there is none.
func Failed(checks []Checked) error {
	for _, c := range checks {
		if c.Err != nil {
			return fmt.Errorf("it does not work that %s: %w", c.What, c.Err)
		}
	}
	return nil
}

// checkCaller connects to itself.
func checkCaller() error {
	pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(pair[1])
	f := os.NewFile(uintptr(pair[0]), "pair")
	defer f.Close()
	c, err := net.FileConn(f)
	if err != nil {
		return err
	}
	defer c.Close()
	uid, h, err := Caller(c.(*net.UnixConn))
	if err != nil {
		return err
	}
	defer h.Close()
	if pid, err := h.number(); err != nil || pid != os.Getpid() || int(uid) != os.Geteuid() || !h.Alive() {
		return errors.Join(errors.New("the answer is wrong"), err)
	}
	return nil
}

// checkEnded starts this program, which ends at once.
func checkEnded() error {
	c := exec.Command("/proc/self/exe", "version")
	if err := c.Start(); err != nil {
		return err
	}
	defer c.Wait()
	h, err := Open(c.Process.Pid)
	if err != nil {
		return err
	}
	defer h.Close()
	for range 500 {
		if !h.Alive() {
			return nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	c.Process.Kill()
	return errors.New("it still counts as running")
}

// checkOthers reads what every login may read of process 1.
func checkOthers() error {
	if _, _, err := status(first + "/"); err != nil {
		return fmt.Errorf("process 1 cannot be seen; is /proc mounted with hidepid? (%w)", err)
	}
	h, err := Open(1)
	if err == nil {
		h.Close()
	}
	return err
}

// checkEye asks about process 1, which is another login's and has the normal
// view, and about the service.
func checkEye(s Seer, sandboxed int) error {
	v, err := s.See(1)
	if err != nil {
		return err
	}
	if v.Program.State != recognize.OK && v.Program.State != recognize.Deleted || !v.Normal {
		return errors.New("it cannot tell what process 1 is")
	}
	if sandboxed == 0 {
		return nil
	}
	if v, err = s.See(sandboxed); err != nil {
		return fmt.Errorf("the service's own process: %w", err)
	}
	if v.Normal || v.Program.State != recognize.Foreign {
		return errors.New("it does not notice that a process has files of its own")
	}
	return nil
}
