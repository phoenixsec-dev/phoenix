//go:build linux

package looker

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"syscall"
	"time"
)

// The exchange between the service and the privileged part. A question is four
// bytes, a process's number; an answer is one JSON message.

const (
	questionLen  = 4
	maxAnswer    = 128 << 10
	maxQuestions = 4000 // on one connection
	maxClients   = 32
	idle         = 5 * time.Second
)

type reply struct {
	View  *View  `json:"view,omitempty"`
	Error string `json:"error,omitempty"` // codeGone or codeFailed
}

const (
	codeGone   = "gone"
	codeFailed = "failed"
)

// Serve answers one login's questions, and closes on everybody else. The
// listener is a sequential-packet socket that systemd opened.
func Serve(l *net.UnixListener, only uint32, eye Seer) error {
	slots := make(chan struct{}, maxClients)
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			return err
		}
		if uid, err := peerUID(c); err != nil || uid != only {
			c.Close()
			continue
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				defer c.Close()
				answer(c, eye)
			}()
		default:
			c.Close()
		}
	}
}

// answer serves one connection until it ends or says something else.
func answer(c *net.UnixConn, eye Seer) {
	buf := make([]byte, questionLen+1)
	for range maxQuestions {
		c.SetDeadline(time.Now().Add(idle))
		n, err := c.Read(buf)
		if err != nil || n != questionLen {
			return
		}
		pid := binary.BigEndian.Uint32(buf)
		if pid == 0 || pid > 1<<30 {
			return
		}
		v, err := eye.See(int(pid))
		r := reply{View: &v}
		switch {
		case errors.Is(err, ErrGone):
			r = reply{Error: codeGone}
		case err != nil:
			r = reply{Error: codeFailed}
		}
		b, err := json.Marshal(r)
		if err != nil {
			return
		}
		if _, err := c.Write(b); err != nil {
			return
		}
	}
}

// peerUID is who connected, as the kernel says.
func peerUID(c *net.UnixConn) (uid uint32, err error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *syscall.Ucred
	ctlErr := raw.Control(func(fd uintptr) {
		cred, err = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	})
	if err = errors.Join(ctlErr, err); err != nil {
		return 0, err
	}
	return cred.Uid, nil
}

// Session is one connection to the privileged part, for one caller.
type Session struct{ c *net.UnixConn }

// ErrNoEye: the privileged part cannot be asked, or cannot look.
var ErrNoEye = errors.New("the part that looks at processes (phoenix-local-look) does not answer")

// Dial opens a connection that must be done with by the deadline.
func Dial(path string, deadline time.Time) (*Session, error) {
	conn, err := (&net.Dialer{Deadline: deadline}).Dial("unixpacket", path)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNoEye, err)
	}
	conn.SetDeadline(deadline)
	return &Session{conn.(*net.UnixConn)}, nil
}

// Close ends the connection.
func (s *Session) Close() { s.c.Close() }

// See implements Seer.
func (s *Session) See(pid int) (View, error) {
	if _, err := s.c.Write(binary.BigEndian.AppendUint32(nil, uint32(pid))); err != nil {
		return View{}, fmt.Errorf("%w: %w", ErrNoEye, err)
	}
	buf := make([]byte, maxAnswer)
	n, err := s.c.Read(buf)
	if err != nil {
		return View{}, fmt.Errorf("%w: %w", ErrNoEye, err)
	}
	var r reply
	err = json.Unmarshal(buf[:n], &r)
	switch {
	case err == nil && r.Error == codeGone:
		return View{}, ErrGone
	case err == nil && r.Error == codeFailed:
		return View{}, errors.New("the part that looks at processes is not allowed to look")
	case err != nil || r.View == nil:
		return View{}, fmt.Errorf("%w sensibly", ErrNoEye)
	}
	return *r.View, nil
}
