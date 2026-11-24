//go:build linux

package main

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"time"

	"github.com/phoenixsec/phoenix/internal/crypto"
	"github.com/phoenixsec/phoenix/internal/machine"
)

const (
	stagedLife = 20 * time.Minute // longest a code and its confirm can take together
	enrolPoll  = 3 * time.Second
)

// enroller is one run of phoenix-local enroll.
type enroller struct {
	paths   paths
	owners  owners // strict only
	files   files
	out     io.Writer
	now     func() time.Time
	poll    time.Duration // between questions while waiting for the confirm
	patient time.Duration // how long to wait for it
	reload  func() error  // nil: do not
}

// stop is an error that says why the run ends without a working enrolment.
func stop(format string, args ...any) error { return fmt.Errorf(format, args...) }

// lockSettings takes the lock that keeps two enrolments from interleaving. It
// goes with the process.
func lockSettings(p paths) (func(), error) {
	f, err := os.OpenFile(p.lock(), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New("another enrolment is running")
	}
	return func() { f.Close() }, nil
}

// readStaged returns the staged enrolment, or nil if there is none.
func (e *enroller) readStaged() (*machineFile, error) {
	if e.paths.strict {
		if err := checkKeyFile(e.paths.staged(), e.owners); err != nil {
			return nil, err
		}
	}
	m, err := readMachineFile(e.paths.staged())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return m, err
}

// writeStaged puts the staged enrolment on disk before anything relies on it.
func (e *enroller) writeStaged(m *machineFile) error {
	data, err := json.Marshal(m)
	if err != nil {
		return err
	}
	uid, gid := -1, -1
	if e.paths.strict {
		uid, gid = e.owners.root, e.owners.serviceGID
	}
	if err := writeDurable(e.paths.staged(), append(data, '\n'), uid, gid, e.files.staged); err != nil {
		return stop("the staged enrolment could not be saved: %w", err)
	}
	return nil
}

const giveUp = "run 'phoenix-local enroll --finish', or remove %s by hand to give that enrolment up"

// enroll redeems a code and waits until an admin confirmed this machine.
func (e *enroller) enroll(ctx context.Context, server, caPEM, code string) error {
	code, ok := machine.NormalizeCode(code)
	if !ok {
		return stop("that is not an enrolment code: those are 16 letters and digits, in groups of four")
	}
	codeHash := crypto.HashToken(code)
	staged, err := e.readStaged()
	if err != nil {
		return stop("%w; remove it by hand if it is not needed", err)
	}
	same := staged != nil && staged.CodeHash == codeHash && staged.Server == server && staged.CAPEM == caPEM
	resume := same && e.now().Sub(staged.StagedAt) < stagedLife
	if staged != nil && staged.MachineID != "" {
		cred, err := newCredential(staged)
		if err != nil {
			return err
		}
		c := cred.fetchConfig(ctx)
		switch c.state {
		case configActive: // its key may be this machine's only working one
			if err := e.switchTo(staged); err != nil || same {
				return err
			}
		case configUnknown: // it can never be confirmed any more
		case configAwaiting:
			if same {
				return e.waitConfirm(ctx, cred, staged, c.name)
			}
			return stop("an earlier enrolment is still waiting to be confirmed. Confirm it, or "+giveUp, e.paths.staged())
		default:
			if same {
				return stop("%s; the staged enrolment was left as it is. Run this again, or "+giveUp, c.why, e.paths.staged())
			}
			return stop("%s; an earlier enrolment may already be confirmed: "+giveUp, c.why, e.paths.staged())
		}
	}
	if !resume {
		staged = &machineFile{Server: server, CAPEM: caPEM, Key: machine.NewKey(), CodeHash: codeHash, StagedAt: e.now().UTC()}
		if err := e.writeStaged(staged); err != nil {
			return err
		}
	}
	cred, err := newCredential(staged)
	if err != nil {
		return err
	}
	en, err := cred.enroll(ctx, code, crypto.HashToken(staged.Key), hostname())
	var refused *refusedError
	if errors.As(err, &refused) {
		return stop("the server refused this enrolment. %w", err)
	}
	if err != nil {
		return stop("%w. Nothing is lost: run this again with the same code", err)
	}
	if en.Warning != "" {
		fmt.Fprintln(e.out, "warning: the server saved this, but its disk reported a sync error")
	}
	next := *staged
	next.MachineID, next.EnrolmentID = en.ID, en.EnrolmentID
	if err := e.writeStaged(&next); err != nil {
		return err
	}
	if cred, err = newCredential(&next); err != nil {
		return err
	}
	return e.waitConfirm(ctx, cred, &next, en.Name)
}

// waitConfirm shows the confirmation string and waits for an admin to type it.
func (e *enroller) waitConfirm(ctx context.Context, cred *credential, m *machineFile, name string) error {
	str := machine.ConfirmationString(m.EnrolmentID, machine.Fingerprint(crypto.HashToken(m.Key)))
	fmt.Fprintf(e.out, "Confirmation string: %s\nMachine:             %s\n", str, name)
	fmt.Fprintf(e.out, "Read this on this screen. On an admin machine run: phoenix machine confirm %s %s\n", name, str)
	ctx, cancel := context.WithTimeout(ctx, e.patient)
	defer cancel()
	for last := ""; ; {
		c := cred.fetchConfig(ctx)
		switch c.state {
		case configActive:
			return e.switchTo(m)
		case configUnknown:
			return stop("%s: the enrolment expired or was replaced. Get a new code with 'phoenix machine add'", c.why)
		case configAwaiting, configNotConfirmed:
			last = ""
		default:
			if ctx.Err() == nil && c.why != last {
				last = c.why
				fmt.Fprintln(e.out, c.why+"; still trying")
			}
		}
		select {
		case <-ctx.Done():
			return stop("not confirmed yet. Run this again with the same code to carry on waiting")
		case <-time.After(e.poll):
		}
	}
}

// switchTo makes the staged enrolment the one in use: one rename.
func (e *enroller) switchTo(m *machineFile) error {
	old, oldErr := readMachineFile(e.paths.machine)
	if err := e.files.rename(e.paths.staged(), e.paths.machine); err != nil {
		return stop("the new enrolment could not be put in place: %w; run 'phoenix-local enroll --finish'", err)
	}
	syncErr := e.files.syncDir(e.paths.settings())
	if syncErr == nil {
		fmt.Fprintln(e.out, "Enrolled and confirmed.")
	} else {
		fmt.Fprintln(e.out, "the new enrolment is in place but the disk reported a sync error; if this machine loses power now, run 'phoenix-local enroll --finish' after it comes back")
	}
	// Also after a sync error: the old key is already dead.
	var reloadErr error
	if e.reload != nil {
		if err := e.reload(); err != nil {
			reloadErr = stop("the service could not be reloaded (%v), so it is not using this enrolment yet; run 'systemctl reload phoenix-local'", err)
		} else {
			reloadErr = e.verify(m)
		}
	}
	changed := oldErr != nil || old.Server != m.Server || old.MachineID != m.MachineID
	if changed && hasEntries(e.paths.endpoints()) {
		fmt.Fprintf(e.out, `This machine now belongs to a different Phoenix machine record. Socket folders from the old
one are still on disk; a socket with the same name will re-open them. Remove folders you no
longer want under %s/ before allowing sockets.
`, e.paths.endpoints())
	}
	if syncErr != nil {
		return errors.Join(stop("the disk reported a sync error: %w", syncErr), reloadErr)
	}
	return reloadErr
}

// verify checks, with what is on disk now, that the server takes this machine.
// The reload only sends a signal, so it proves nothing.
func (e *enroller) verify(want *machineFile) error {
	m, err := readMachineFile(e.paths.machine)
	if err != nil {
		return err
	}
	if !m.sameEnrolment(want) {
		return stop("%s is not the new enrolment", e.paths.machine)
	}
	cred, err := newCredential(m)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), upstreamTimeout)
	defer cancel()
	if c := cred.fetchConfig(ctx); c.state != configActive {
		return stop("enrolled, but asking the server again failed: %s", c.why)
	}
	return nil
}

// hasEntries reports whether a real folder has anything in it.
func hasEntries(path string) bool {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	names, _ := f.Readdirnames(1)
	return len(names) > 0
}

// finish switches to a staged enrolment that the server already confirmed.
func (e *enroller) finish(ctx context.Context) error {
	staged, err := e.readStaged()
	if err != nil {
		return err
	}
	if staged == nil || staged.MachineID == "" {
		return stop("there is no staged enrolment to finish")
	}
	cred, err := newCredential(staged)
	if err != nil {
		return err
	}
	if c := cred.fetchConfig(ctx); c.state != configActive {
		return stop("nothing was changed: %s", c.why)
	}
	return e.switchTo(staged)
}

var hostChars = regexp.MustCompile(`[^A-Za-z0-9.-]`)

// hostname is this machine's name in the form the server takes.
func hostname() string {
	h, _ := os.Hostname()
	if h = hostChars.ReplaceAllString(h, "-"); len(h) > 253 {
		h = h[:253]
	}
	if h == "" {
		return "unknown"
	}
	return h
}

// readCA returns what ca_pem holds for --ca: the file's certificates, or "system".
func readCA(arg string) (string, error) {
	if arg == "system" {
		return arg, nil
	}
	f, err := os.Open(arg)
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxCA+1))
	if err != nil {
		return "", err
	}
	pem, err := onlyCertificates(data)
	if err != nil {
		return "", fmt.Errorf("%s: %w", filepath.Clean(arg), err)
	}
	return pem, nil
}

// maxCA keeps a machine file well below what is read back.
const maxCA = 256 << 10

// onlyCertificates returns the certificates in a CA file and nothing else of it.
// The machine file is readable by the service, so a key must not end up there.
func onlyCertificates(data []byte) (string, error) {
	if len(data) > maxCA {
		return "", fmt.Errorf("more than %d KiB", maxCA>>10)
	}
	var out []byte
	for {
		var b *pem.Block
		if b, data = pem.Decode(data); b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			return "", errors.New("it holds more than certificates; give a file with the CA certificate alone")
		}
		if _, err := x509.ParseCertificate(b.Bytes); err != nil {
			return "", errors.New("it holds a certificate that cannot be read")
		}
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b.Bytes})...)
	}
	if out == nil {
		return "", errors.New("it holds no certificate")
	}
	return string(out), nil
}

// shortHash names a CA for status without printing it.
func shortHash(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s)))[:12] }
