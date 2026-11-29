package ca

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/phoenixsec/phoenix/internal/fsutil"
)

// pairEnv is a CA and an old server pair in a new directory.
type pairEnv struct {
	t             *testing.T
	authority     *CA
	cert, key, ca string
}

func newPairEnv(t *testing.T) *pairEnv {
	t.Helper()
	authority, err := GenerateCA("Test")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	e := &pairEnv{t, authority, filepath.Join(dir, "s.crt"), filepath.Join(dir, "s.key"), filepath.Join(dir, "ca.crt")}
	e.save(e.issue())
	return e
}

func (e *pairEnv) issue() *CertBundle {
	e.t.Helper()
	b, err := e.authority.IssueServerCert([]string{"localhost"})
	if err != nil {
		e.t.Fatal(err)
	}
	return b
}

func (e *pairEnv) save(b *CertBundle) {
	e.t.Helper()
	if err := b.Save(e.cert, e.key, e.ca); err != nil {
		e.t.Fatal(err)
	}
}

// put and get are the two files' contents.
func (e *pairEnv) put(cert, key []byte) {
	e.t.Helper()
	if err := errors.Join(os.WriteFile(e.cert, cert, 0600), os.WriteFile(e.key, key, 0600)); err != nil {
		e.t.Fatal(err)
	}
}

func (e *pairEnv) get() (cert, key []byte) {
	e.t.Helper()
	cert, err1 := os.ReadFile(e.cert)
	key, err2 := os.ReadFile(e.key)
	if err := errors.Join(err1, err2); err != nil {
		e.t.Fatal(err)
	}
	return cert, key
}

// cutOff saves b but stops, as a crash would, after budget steps: each byte
// written and each truncation is one. It reports whether the save got done.
func (e *pairEnv) cutOff(b *CertBundle, budget int) (done bool) {
	e.t.Helper()
	open := func(p string) *os.File {
		f, err := os.OpenFile(p, os.O_WRONLY, 0)
		if err != nil {
			e.t.Fatal(err)
		}
		return f
	}
	cert, key := open(e.cert), open(e.key)
	defer cert.Close()
	defer key.Close()
	fi, err := key.Stat()
	if err != nil {
		e.t.Fatal(err)
	}
	return b.writePair(cutFile{cert, &budget}, cutFile{key, &budget}, fi.Size()) == nil
}

type cutFile struct {
	f      *os.File
	budget *int
}

var errCut = errors.New("cut off")

func (c cutFile) WriteAt(p []byte, off int64) (int, error) {
	n := min(len(p), *c.budget)
	*c.budget -= n
	if _, err := c.f.WriteAt(p[:n], off); err != nil {
		return 0, err
	}
	if n < len(p) {
		return n, errCut
	}
	return n, nil
}

func (c cutFile) Truncate(size int64) error {
	if *c.budget == 0 {
		return errCut
	}
	*c.budget--
	return c.f.Truncate(size)
}

func (c cutFile) Sync() error { return nil }

// rsaPair is an owner's own pair, whose key is longer than ours.
func rsaPair(t *testing.T) (cert, key []byte) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "own"}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
}

// Cut off after any byte, the server still finds a pair that works, and a save
// cut off after another one does too. Saved again, the files hold that pair only.
func TestSaveCutOffKeepsAPair(t *testing.T) {
	ownCert, ownKey := rsaPair(t)
	for name, old := range map[string]func(e *pairEnv) (cert, key []byte){
		"our own pair":     func(e *pairEnv) (cert, key []byte) { return e.get() },
		"a longer RSA key": func(*pairEnv) (cert, key []byte) { return ownCert, ownKey },
		"no line break at the end": func(e *pairEnv) (cert, key []byte) {
			cert, key = e.get()
			return cert, bytes.TrimSpace(key)
		},
		"key and certificate in the key file": func(*pairEnv) (cert, key []byte) {
			return ownCert, append(bytes.Clone(ownKey), ownCert...)
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newPairEnv(t)
			oldCert, oldKey := old(e)
			first, second := e.issue(), e.issue()
			// What is recovered is a pair being saved, never an older one that
			// is in the key file too.
			check := func(where string, i, j int, saving ...*CertBundle) {
				t.Helper()
				pair, recovered, err := LoadServerPair(e.cert, e.key)
				if err != nil {
					t.Fatalf("%s, cut off after %d and %d: %v", where, i, j, err)
				}
				if recovered && !slices.ContainsFunc(saving, func(b *CertBundle) bool { return sameCert(pair, b.CertPEM) }) {
					t.Fatalf("%s, cut off after %d and %d: recovered an older certificate", where, i, j)
				}
			}
			// Every byte once; a prime step for the other files keeps this quick.
			step := 17
			if name == "our own pair" {
				step = 1
			}
			for i, done := 0, false; !done; i += step {
				e.put(oldCert, oldKey)
				done = e.cutOff(first, i)
				check("one save", i, 0, first)
				if i%119 != 0 && !done {
					continue
				}
				cert, key := e.get()
				for j, done := 0, false; !done; j += 43 {
					e.put(cert, key)
					done = e.cutOff(second, j)
					check("two saves", i, j, first, second)
				}
				e.put(cert, key)
				e.save(second)
				cert, key = e.get()
				if !bytes.Equal(cert, second.CertPEM) || !bytes.Equal(key, second.KeyPEM) {
					t.Fatalf("saved again after a cut-off at %d: the files do not hold exactly the new pair", i)
				}
				if _, recovered, err := LoadServerPair(e.cert, e.key); err != nil || recovered {
					t.Fatalf("saved again after a cut-off at %d: recovered=%v %v", i, recovered, err)
				}
			}
		})
	}
}

// With several matching pairs in the key file, the one added last counts.
func TestNewestLeftPairCounts(t *testing.T) {
	e := newPairEnv(t)
	first, second := e.issue(), e.issue()
	_, key := e.get()
	e.put(nil, slices.Concat(key, first.KeyPEM, first.CertPEM, second.KeyPEM, second.CertPEM))
	if pair, recovered, err := LoadServerPair(e.cert, e.key); err != nil || !recovered || !sameCert(pair, second.CertPEM) {
		t.Errorf("recovered=%v err=%v, want the pair added last", recovered, err)
	}
}

// A pair that is wrong for another reason is an error, whatever a save left: it
// is not what the owner put there.
func TestLeftPairIsNotUsedForOtherCertificates(t *testing.T) {
	e := newPairEnv(t)
	b := e.issue()
	cert, key := e.get()
	left := append(bytes.Clone(key), append(bytes.Clone(b.KeyPEM), b.CertPEM...)...)
	e.put(cert, left)
	if pair, recovered, err := LoadServerPair(e.cert, e.key); err != nil || recovered || !sameCert(pair, cert) {
		t.Errorf("the pair still in use: recovered=%v %v", recovered, err)
	}
	e.put(e.issue().CertPEM, left)
	if _, recovered, err := LoadServerPair(e.cert, e.key); err == nil || recovered {
		t.Errorf("another certificate: recovered=%v err=%v, want an error", recovered, err)
	}
	if err := os.Remove(e.cert); err != nil {
		t.Fatal(err)
	}
	if _, recovered, err := LoadServerPair(e.cert, e.key); err == nil || recovered {
		t.Errorf("no certificate: recovered=%v err=%v, want an error", recovered, err)
	}
}

func sameCert(pair tls.Certificate, certPEM []byte) bool {
	block, _ := pem.Decode(certPEM)
	return bytes.Equal(pair.Certificate[0], block.Bytes)
}

// A save that cannot write both files, or that another one is in the middle of,
// changes neither, and no save leaves a file of its own.
func TestRefusedSaveChangesNothing(t *testing.T) {
	e := newPairEnv(t)
	cert, key := e.get()
	unchanged := func(what string, err error) {
		t.Helper()
		if err == nil {
			t.Errorf("%s: no error", what)
		}
		if c, k := e.get(); !bytes.Equal(c, cert) || !bytes.Equal(k, key) {
			t.Errorf("%s: a file was changed", what)
		}
	}
	f, err := os.Open(e.key)
	if err != nil {
		t.Fatal(err)
	}
	if err := fsutil.LockOpen(f); err != nil {
		t.Skip(err)
	}
	unchanged("locked", e.issue().Save(e.cert, e.key, e.ca))
	f.Close()
	unchanged("a directory", e.issue().Save(filepath.Dir(e.cert), e.key, e.ca))
	for _, p := range []string{e.cert, e.key} {
		if os.Geteuid() == 0 {
			break
		}
		if err := os.Chmod(p, 0400); err != nil {
			t.Fatal(err)
		}
		unchanged("read-only "+filepath.Base(p), e.issue().Save(e.cert, e.key, e.ca))
		if err := os.Chmod(p, 0600); err != nil {
			t.Fatal(err)
		}
	}
	// A directory that takes no new file is no obstacle.
	dir := filepath.Dir(e.key)
	if err := os.Chmod(dir, 0500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0700)
	e.save(e.issue())
	if files, err := os.ReadDir(dir); err != nil || len(files) != 3 {
		t.Errorf("%d files, want the certificate, the key and the CA certificate (%v)", len(files), err)
	}
}
