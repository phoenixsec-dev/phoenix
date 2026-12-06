//go:build linux || darwin

package passkey

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A pipe at the code path is refused at once, never waited on: the server
// reads this file at start (R2-06).
func TestCodeReaderNeverWaitsOnAPipe(t *testing.T) {
	path := filepath.Join(privateDir(t), "code.json")
	if err := syscall.Mkfifo(path, 0600); err != nil {
		t.Skip("no pipes here:", err)
	}
	done := make(chan error, 1)
	go func() { _, err := ReadCode(path); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a pipe was read as a code")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the reader waits on a pipe")
	}
	done2 := make(chan error, 1)
	go func() { _, err := OpenStore(path); done2 <- err }()
	select {
	case err := <-done2:
		if err == nil {
			t.Fatal("a pipe was read as the passkey file")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the passkey file reader waits on a pipe")
	}
}
