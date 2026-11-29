package ca

import (
	"bytes"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"slices"
	"strings"

	"github.com/phoenixsec/phoenix/internal/fsutil"
)

// The server certificate and its key are two files written in place, one after
// the other. So that a cut-off between them does not stop HTTPS, the new key and
// certificate are first added at the end of the key file, where the first key
// is the one that counts and whoever may read the key may read them. Then the
// certificate is written, then the key over the old one, and last the end of the
// key file is cut off again. At every point either the first key matches the
// certificate file, or the new pair is whole at the end of the key file.

// LoadServerPair loads the server certificate and key. If they do not load
// because a save was cut off, it returns the pair that save left in the key
// file, and recovered is true. Any other problem with the files is an error.
func LoadServerPair(certPath, keyPath string) (pair tls.Certificate, recovered bool, err error) {
	pair, err = tls.LoadX509KeyPair(certPath, keyPath)
	if err == nil {
		return pair, false, nil
	}
	certNow, certErr := os.ReadFile(certPath)
	keyNow, keyErr := os.ReadFile(keyPath)
	if certErr == nil && keyErr == nil {
		if pair, ok := pairInKeyFile(certNow, keyNow); ok {
			return pair, true, nil
		}
	}
	return tls.Certificate{}, false, err
}

// pairInKeyFile finds a matching certificate and key in the key file, if the
// certificate file holds that certificate or the beginning of it, as a cut-off
// save leaves it. With any other certificate there, what is in the key file is
// not what the owner asked for.
func pairInKeyFile(certNow, keyNow []byte) (tls.Certificate, bool) {
	var certs, keys [][]byte
	for block, rest := pem.Decode(keyNow); block != nil; block, rest = pem.Decode(rest) {
		p := pem.EncodeToMemory(block)
		switch {
		case block.Type == "CERTIFICATE" && bytes.HasPrefix(p, certNow):
			certs = append(certs, p)
		case strings.HasSuffix(block.Type, "PRIVATE KEY"):
			keys = append(keys, p)
		}
	}
	for _, c := range slices.Backward(certs) { // the pair added last counts
		for _, k := range keys {
			if pair, err := tls.X509KeyPair(c, k); err == nil {
				return pair, true
			}
		}
	}
	return tls.Certificate{}, false
}

// savePair writes the certificate and key. Both files are opened before either
// is changed, and the key file is locked, where locking works, so that two saves
// cannot mix.
func (b *CertBundle) savePair(certPath, keyPath string) error {
	key, err := openInPlace(keyPath, 0600)
	if err != nil {
		return fmt.Errorf("writing key: %w", err)
	}
	defer key.Close()
	if err := fsutil.LockOpen(key); errors.Is(err, fsutil.ErrLocked) {
		return fmt.Errorf("%s is being written by another --reissue-cert", keyPath)
	} else if err != nil {
		log.Printf("WARNING: cannot lock %s (%v): make sure no other --reissue-cert is running", keyPath, err)
	}
	cert, err := openInPlace(certPath, 0644)
	if err != nil {
		return fmt.Errorf("writing cert: %w", err)
	}
	defer cert.Close()
	size, err := key.Seek(0, io.SeekEnd)
	if err != nil {
		return fmt.Errorf("writing key: %w", err)
	}
	return b.writePair(cert, key, size)
}

// openInPlace opens a regular file for writing without changing it.
func openInPlace(path string, perm os.FileMode) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE, perm)
	if err != nil {
		return nil, err
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, errors.Join(err, fmt.Errorf("%s is not a regular file", path))
	}
	return f, nil
}

// pairFile is what writePair needs of a file. Tests cut it off.
type pairFile interface {
	io.WriterAt
	Truncate(size int64) error
	Sync() error
}

// writePair does the steps described at the top, each on disk before the next.
// size is the key file's.
func (b *CertBundle) writePair(cert, key pairFile, size int64) error {
	// The new key will be written over the beginning of the file, so it must not
	// reach what is added now. The line break ends whatever is there.
	pad := max(int64(len(b.KeyPEM))-size, 0) + 1
	added := slices.Concat(bytes.Repeat([]byte{'\n'}, int(pad)), b.KeyPEM, b.CertPEM)
	if _, err := key.WriteAt(added, size); err != nil {
		// Nothing is changed yet; take back the part that was added.
		return errors.Join(fmt.Errorf("writing key: %w", err), key.Truncate(size))
	}
	if err := key.Sync(); err != nil {
		return errors.Join(fmt.Errorf("writing key: %w", err), key.Truncate(size))
	}
	if err := replaceIn(cert, b.CertPEM); err != nil {
		return fmt.Errorf("writing cert: %w", err)
	}
	if _, err := key.WriteAt(b.KeyPEM, 0); err != nil {
		return fmt.Errorf("writing key: %w", err)
	}
	if err := key.Sync(); err != nil {
		return fmt.Errorf("writing key: %w", err)
	}
	if err := key.Truncate(int64(len(b.KeyPEM))); err != nil {
		return fmt.Errorf("writing key: %w", err)
	}
	return key.Sync()
}

// replaceIn gives f new content, in place, and waits until it is on disk.
func replaceIn(f pairFile, data []byte) error {
	if err := f.Truncate(0); err != nil {
		return err
	}
	if _, err := f.WriteAt(data, 0); err != nil {
		return err
	}
	return f.Sync()
}
