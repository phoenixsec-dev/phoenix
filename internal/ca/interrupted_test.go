package ca

import (
	"bytes"
	"crypto/tls"
	"os"
	"path/filepath"
	"testing"
)

// savedPair makes a CA and an old server pair in a new directory. It returns
// their paths and a function that issues another bundle.
func savedPair(t *testing.T) (cert, key, caPath string, issue func() *CertBundle) {
	t.Helper()
	authority, err := GenerateCA("Test")
	if err != nil {
		t.Fatal(err)
	}
	issue = func() *CertBundle {
		b, err := authority.IssueServerCert([]string{"localhost"})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	dir := t.TempDir()
	cert, key, caPath = filepath.Join(dir, "s.crt"), filepath.Join(dir, "s.key"), filepath.Join(dir, "ca.crt")
	if err := issue().Save(cert, key, caPath); err != nil {
		t.Fatal(err)
	}
	return cert, key, caPath, issue
}

// loads fails the test unless the pair loads and recovered is as wanted. It
// returns the certificate.
func loads(t *testing.T, cert, key string, recovered bool) tls.Certificate {
	t.Helper()
	pair, got, err := LoadServerPair(cert, key)
	if err != nil || got != recovered {
		t.Fatalf("LoadServerPair: recovered=%v err=%v, want recovered=%v", got, err, recovered)
	}
	return pair
}

// Wherever a save is cut off, the server still has a pair that works, and the
// next save, also when that one is cut off, leaves one again.
func TestSaveCutOffKeepsAPair(t *testing.T) {
	half := func(b []byte) []byte { return b[:len(b)/2] }
	for name, tc := range map[string]struct {
		cert, key func(b *CertBundle) []byte // what was written; nil = not reached
		recovered bool
	}{
		"before the certificate":      {nil, nil, false},
		"certificate emptied":         {func(*CertBundle) []byte { return nil }, nil, true},
		"half the certificate":        {func(b *CertBundle) []byte { return half(b.CertPEM) }, nil, true},
		"between certificate and key": {func(b *CertBundle) []byte { return b.CertPEM }, nil, true},
		"half the key":                {func(b *CertBundle) []byte { return b.CertPEM }, func(b *CertBundle) []byte { return half(b.KeyPEM) }, true},
		"before it was cleaned up":    {func(b *CertBundle) []byte { return b.CertPEM }, func(b *CertBundle) []byte { return b.KeyPEM }, false},
	} {
		t.Run(name, func(t *testing.T) {
			cert, key, caPath, issue := savedPair(t)
			cutOff := func(b *CertBundle) {
				t.Helper()
				if err := b.stage(key); err != nil {
					t.Fatal(err)
				}
				for path, f := range map[string]func(*CertBundle) []byte{cert: tc.cert, key: tc.key} {
					if f == nil {
						continue
					}
					if err := os.WriteFile(path, f(b), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			cutOff(issue())
			loads(t, cert, key, tc.recovered)

			// Started again and cut off again, right after staging: the first
			// staged pair must not be lost with files still half written.
			again := issue()
			if err := finishSave(cert, key); err != nil {
				t.Fatal(err)
			}
			loads(t, cert, key, false)
			cutOff(again)
			loads(t, cert, key, tc.recovered)

			last := issue()
			if err := last.Save(cert, key, caPath); err != nil {
				t.Fatal(err)
			}
			loads(t, cert, key, false)
			if now, _ := os.ReadFile(cert); !bytes.Equal(now, last.CertPEM) {
				t.Error("the last certificate was not saved")
			}
			if _, err := os.Stat(key + ".new"); !os.IsNotExist(err) {
				t.Errorf("the staged pair was left behind: %v", err)
			}
		})
	}
}

// A pair that is wrong for another reason is an error, whatever is staged: the
// staged one is not what the owner put there.
func TestStagedPairIsNotUsedForOtherCertificates(t *testing.T) {
	cert, key, _, issue := savedPair(t)
	if err := issue().stage(key); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cert, issue().CertPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if _, recovered, err := LoadServerPair(cert, key); err == nil || recovered {
		t.Errorf("recovered=%v err=%v, want an error", recovered, err)
	}
	if err := os.Remove(cert); err != nil {
		t.Fatal(err)
	}
	if _, recovered, err := LoadServerPair(cert, key); err == nil || recovered {
		t.Errorf("missing certificate: recovered=%v err=%v, want an error", recovered, err)
	}
}

// The staged pair holds the private key: the owner's eyes only.
func TestStagedPairIsPrivate(t *testing.T) {
	_, key, _, issue := savedPair(t)
	if err := os.Chmod(key, 0644); err != nil {
		t.Fatal(err)
	}
	if err := issue().stage(key); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(key + ".new"); err != nil || fi.Mode().Perm() != 0600 {
		t.Errorf("mode: %v %v, want 0600", fi.Mode(), err)
	}
}
