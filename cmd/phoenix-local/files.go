//go:build linux

package main

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"syscall"
	"time"

	"github.com/phoenixsec/phoenix/internal/fsutil"
	"github.com/phoenixsec/phoenix/internal/machine"
)

// machineFile is machine.json: everything that belongs to one enrolment, in one
// file, so it is always switched together. A staged one (machine.json.new) also
// says which attempt it was made for.
type machineFile struct {
	Server    string `json:"server"`
	CAPEM     string `json:"ca_pem"` // the certificate itself, or "system"
	MachineID string `json:"machine_id"`
	Key       string `json:"key"`

	CodeHash    string    `json:"code_hash,omitempty"`
	EnrolmentID string    `json:"enrolment_id,omitempty"`
	StagedAt    time.Time `json:"staged_at,omitzero"`
}

// sameEnrolment reports whether two files are the same credential.
func (m *machineFile) sameEnrolment(o *machineFile) bool {
	return m != nil && o != nil && m.Server == o.Server && m.CAPEM == o.CAPEM && m.MachineID == o.MachineID && m.Key == o.Key
}

const maxFile = 1 << 20

// readSmall reads a regular file of at most maxFile. It follows no link, waits
// for no pipe and reads no endless file: the path may be somebody else's.
func readSmall(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err == nil && len(data) > maxFile {
		err = fmt.Errorf("%s is too long", path)
	}
	return data, err
}

// readMachineFile reads and checks one machine file. A missing one is
// os.ErrNotExist. Errors never hold its content.
func readMachineFile(path string) (*machineFile, error) {
	data, err := readSmall(path)
	if err != nil {
		return nil, err
	}
	var m machineFile
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("%s is not a machine file", path)
	}
	server, err := checkServerURL(m.Server)
	if err != nil || !machine.ValidKey(m.Key) || (m.MachineID != "" && !machine.ValidID(m.MachineID)) {
		return nil, fmt.Errorf("%s is not a machine file", path)
	}
	m.Server = server
	if _, err := certPool(m.CAPEM); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &m, nil
}

// checkServerURL returns a server address in the one form that is stored:
// https://host[:port], nothing else.
func checkServerURL(s string) (string, error) {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return "", errors.New("the server address must be https://host or https://host:port")
	}
	return "https://" + u.Host, nil
}

// certPool is what a server certificate is checked against; nil means the
// system's own list.
func certPool(pem string) (*x509.CertPool, error) {
	if pem == "system" {
		return nil, nil
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(pem)) {
		return nil, errors.New("the CA holds no certificate")
	}
	return pool, nil
}

// files is how enrolment changes files; tests record or break a step.
type files struct {
	staged  fsutil.AtomicOps // writing the staged file
	rename  func(from, to string) error
	syncDir func(dir string) error
}

var osFiles = files{rename: os.Rename, syncDir: fsutil.SyncDir}

// writeDurable replaces path with data, mode 0640, so that it is complete and
// on disk when this returns. It belongs to uid and gid (-1 leaves that one)
// before any of it is written.
func writeDurable(path string, data []byte, uid, gid int, ops fsutil.AtomicOps) error {
	write := ops.Write
	if write == nil {
		write = func(f *os.File, b []byte) error { _, err := f.Write(b); return err }
	}
	ops.Write = func(f *os.File, b []byte) error {
		if uid >= 0 || gid >= 0 {
			if err := f.Chown(uid, gid); err != nil {
				return err
			}
			if err := f.Chmod(0640); err != nil { // chown can clear mode bits
				return err
			}
		}
		return write(f, b)
	}
	return fsutil.WriteFileAtomicStrictOps(path, data, 0640, ops)
}

// socketCache is sockets.json: the last list of socket names, and the machine
// it was for.
type socketCache struct {
	MachineID string   `json:"machine_id"`
	Sockets   []string `json:"sockets"`
	Recognize bool     `json:"recognize,omitempty"` // the common socket was served too
}

// readSocketCache returns the cached names for this machine ("" takes any
// machine's) and whose they are. A cache that is missing, damaged or another
// machine's is empty; note says which.
func readSocketCache(path, machineID string) (names []string, id, note string) {
	c, note := readCache(path, machineID)
	return c.Sockets, c.MachineID, note
}

// readCache is the whole of it.
func readCache(path, machineID string) (c socketCache, note string) {
	data, err := readSmall(path)
	if errors.Is(err, os.ErrNotExist) {
		return c, "no saved socket list"
	}
	if err != nil || json.Unmarshal(data, &c) != nil {
		return socketCache{}, "the saved socket list cannot be read"
	}
	if machineID != "" && c.MachineID != machineID {
		return socketCache{}, "the saved socket list is another machine's"
	}
	return c, ""
}

// writeSocketCache saves the names for this machine.
func writeSocketCache(path, machineID string, names []string, recognize bool) error {
	if names == nil {
		names = []string{}
	}
	data, err := json.Marshal(socketCache{MachineID: machineID, Sockets: names, Recognize: recognize})
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(path, data, 0600)
}
