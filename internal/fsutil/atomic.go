// Package fsutil holds small filesystem helpers shared by packages that
// persist critical state (the secret store and master key files).
package fsutil

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
)

// WriteFileAtomic replaces path with data so that, after a crash or power
// loss, the file holds either the complete old content or the complete new
// content — never a zero-length or half-written file. This assumes the
// filesystem honors fsync (normal local ext4/xfs/zfs do).
//
// It covers ONE file. Two files written one after the other (the store and
// master.key during rotation) are not a transaction: a crash between them
// can leave a new store next to an old key. Rotation handles that with the
// .pre-rotate backup.
//
// Steps: write a temp file in the same directory, fsync it, rename it over
// path, then fsync the directory so the rename itself is on disk. Without
// the two fsyncs, rename can reach disk before the data does, which is how
// a single-file store gets truncated to zero bytes on power loss.
//
// If path is a symlink the link itself is replaced, which is right for files
// Phoenix names itself (backups, temp files). For a path the owner configured,
// pass RealPath(path), so that their link stays.
//
// An error means path was NOT replaced and still holds its old content.
// Callers (key rotation in particular) roll back on error, so a failure
// after the rename must not be reported as one — see the SyncDir note below.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	renamed, err := writeAtomic(path, data, perm, AtomicOps{})
	if err == nil || !renamed {
		return err
	}
	// The new content is now what every reader sees. If the directory fsync
	// fails we log loudly but return nil: returning an error here would make
	// callers roll back as if the old file were still in place, and during
	// master key rotation that pairs a new key file with old DEK wrappers —
	// unrecoverable. The filesystem still flushes the rename on its own, but
	// until it does a power cut can bring back the old content (still a whole
	// file, never a torn one).
	log.Printf("WARNING: %s was replaced but syncing directory %s failed: %v — "+
		"the change may not survive a power loss", path, filepath.Dir(path), errors.Unwrap(err))
	return nil
}

// ErrDirSyncFailed is returned (wrapped) by WriteFileAtomicStrict when the
// new file WAS renamed into place but the directory fsync failed. Readers
// already see the new content, yet a power cut could bring back the old one.
// Callers that must only report success once a change is durable (the grant
// store) treat this as a failed save; use errors.Is to detect it.
var ErrDirSyncFailed = errors.New("file replaced but directory sync failed")

// AtomicOps lets tests outside this package inject a failure at one step of
// WriteFileAtomicStrictOps. A nil field means "use the real operation".
type AtomicOps struct {
	Write    func(f *os.File, data []byte) error // write data into the temp file
	SyncFile func(f *os.File) error              // fsync the temp file
	Rename   func(oldpath, newpath string) error // rename temp over the target
	SyncDir  func(dir string) error              // fsync the directory
}

// WriteFileAtomicStrict is WriteFileAtomic for callers that need to know the
// change is durable. It differs in one case only: when the rename happened
// but the directory fsync failed, it returns an error wrapping
// ErrDirSyncFailed instead of logging and returning nil. Any other error
// means path still holds its old content.
func WriteFileAtomicStrict(path string, data []byte, perm os.FileMode) error {
	return WriteFileAtomicStrictOps(path, data, perm, AtomicOps{})
}

// WriteFileAtomicStrictOps is WriteFileAtomicStrict with injectable steps,
// used by the grant store's fault-injection tests.
func WriteFileAtomicStrictOps(path string, data []byte, perm os.FileMode, ops AtomicOps) error {
	renamed, err := writeAtomic(path, data, perm, ops)
	if err != nil && renamed {
		return fmt.Errorf("%w: %s: %v", ErrDirSyncFailed, path, err)
	}
	return err
}

// writeAtomic does the temp-write, fsync, rename, dir-fsync sequence.
// renamed reports whether the rename succeeded; when it is true a non-nil
// err can only be the directory fsync failure.
func writeAtomic(path string, data []byte, perm os.FileMode, ops AtomicOps) (renamed bool, err error) {
	write := ops.Write
	if write == nil {
		write = func(f *os.File, b []byte) error { _, err := f.Write(b); return err }
	}
	sf := ops.SyncFile
	if sf == nil {
		sf = syncFile
	}
	rename := ops.Rename
	if rename == nil {
		rename = os.Rename
	}
	sd := ops.SyncDir
	if sd == nil {
		sd = syncDir
	}

	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return false, fmt.Errorf("creating temp file: %w", err)
	}
	tmp := f.Name()

	// Any failure before the rename: drop the temp file, leave path alone.
	fail := func(step string, err error) (bool, error) {
		f.Close()
		os.Remove(tmp)
		return false, fmt.Errorf("%s: %w", step, err)
	}

	// Keep the owner of the file being replaced, so that a command run as root
	// does not leave one the server cannot read. Best effort: only root may
	// give files away. The owner goes before the mode, because chown can clear
	// mode bits.
	if uid, gid, ok := owner(path); ok {
		_ = f.Chown(uid, gid)
	}
	if err := f.Chmod(perm); err != nil {
		return fail("setting temp file mode", err)
	}
	if err := write(f, data); err != nil {
		return fail("writing temp file", err)
	}
	if err := sf(f); err != nil {
		return fail("syncing temp file", err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return false, fmt.Errorf("closing temp file: %w", err)
	}
	if err := rename(tmp, path); err != nil {
		os.Remove(tmp)
		return false, fmt.Errorf("renaming temp file: %w", err)
	}
	if err := sd(dir); err != nil {
		return true, fmt.Errorf("syncing directory %s: %w", dir, err)
	}
	return true, nil
}

// Test seams: tests swap these to inject fsync failures and check ordering.
var (
	syncFile = (*os.File).Sync
	syncDir  = SyncDir
)

// SyncDir fsyncs a directory so that renames and new entries in it are
// durable. Call it after os.Rename when the rename must survive a crash.
func SyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// CopyOwner gives path the owner of the file like, so that a command run as root
// does not leave a file the server cannot read. Best effort: only root may give
// files away. Permissions are not changed.
func CopyOwner(like, path string) {
	if uid, gid, ok := owner(RealPath(like)); ok {
		_ = os.Lchown(path, uid, gid)
	}
}
