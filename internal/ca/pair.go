package ca

import (
	"bytes"
	"crypto/tls"
	"encoding/pem"
	"fmt"
	"log"
	"os"

	"github.com/phoenixsec/phoenix/internal/fsutil"
)

// Saving a server certificate and its key writes two files in place. A save
// that is cut off in between leaves files that do not match, and HTTPS would
// not start. So both are first staged together in one file next to the key,
// which is removed once the two files are written.

// StagedSuffix is added to the key's path for the staged pair.
const StagedSuffix = ".new"

// LoadServerPair loads the server certificate and key. If they do not load
// because a save was cut off, it returns the pair that save staged, and
// recovered is true. Any other problem with the files is an error.
func LoadServerPair(certPath, keyPath string) (pair tls.Certificate, recovered bool, err error) {
	pair, err = tls.LoadX509KeyPair(certPath, keyPath)
	if err == nil {
		return pair, false, nil
	}
	staged, stagedErr := readStaged(certPath, keyPath)
	if stagedErr != nil {
		return tls.Certificate{}, false, err
	}
	pair, stagedErr = tls.X509KeyPair(staged.CertPEM, staged.KeyPEM)
	if stagedErr != nil {
		return tls.Certificate{}, false, err
	}
	return pair, true, nil
}

// readStaged returns the staged pair, if the certificate file holds its
// certificate or the beginning of it, as a cut-off save leaves it. With any
// other certificate there, what is staged has nothing to do with the files.
func readStaged(certPath, keyPath string) (*CertBundle, error) {
	data, err := os.ReadFile(keyPath + StagedSuffix)
	if err != nil {
		return nil, err
	}
	b := &CertBundle{}
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		if block.Type == "CERTIFICATE" {
			b.CertPEM = append(b.CertPEM, pem.EncodeToMemory(block)...)
		} else {
			b.KeyPEM = append(b.KeyPEM, pem.EncodeToMemory(block)...)
		}
	}
	now, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	if !bytes.HasPrefix(b.CertPEM, now) {
		return nil, fmt.Errorf("%s is not the staged certificate", certPath)
	}
	return b, nil
}

// stage writes the pair next to the key, readable by the key's owner only.
func (b *CertBundle) stage(keyPath string) error {
	staged := keyPath + StagedSuffix
	if err := fsutil.WriteFileAtomicStrict(staged, append(bytes.Clone(b.CertPEM), b.KeyPEM...), 0600); err != nil {
		return fmt.Errorf("writing %s: %w", staged, err)
	}
	fsutil.CopyOwner(keyPath, staged)
	return nil
}

// unstage removes the staged pair. A failure is only logged: the files are
// written, and what is left behind is not used while they load.
func unstage(keyPath string) {
	if err := os.Remove(keyPath + StagedSuffix); err != nil {
		log.Printf("WARNING: %v: it holds a copy of the server's private key; remove it", err)
	}
}

// finishSave writes the files a cut-off save left half done.
func finishSave(certPath, keyPath string) error {
	_, recovered, err := LoadServerPair(certPath, keyPath)
	if err != nil || !recovered {
		return nil // not there yet, or nothing to finish
	}
	b, err := readStaged(certPath, keyPath)
	if err != nil {
		return err
	}
	return b.writePair(certPath, keyPath)
}

// writePair writes the certificate and then the key in place.
func (b *CertBundle) writePair(certPath, keyPath string) error {
	if err := writeInPlace(certPath, b.CertPEM, 0644); err != nil {
		return fmt.Errorf("writing cert: %w", err)
	}
	if err := writeInPlace(keyPath, b.KeyPEM, 0600); err != nil {
		return fmt.Errorf("writing key: %w", err)
	}
	return nil
}

// writeInPlace is os.WriteFile that also waits until the content is on disk.
func writeInPlace(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
