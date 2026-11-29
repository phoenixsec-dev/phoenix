package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/phoenixsec/phoenix/internal/config"
	"github.com/phoenixsec/phoenix/internal/fsutil"
)

// dataLocks are the locks a running server holds.
type dataLocks struct {
	held []*fsutil.FileLock
	key  *fsutil.FileLock // on the master key; nil without one or without locking
}

func (d *dataLocks) release() {
	for _, l := range d.held {
		l.Release()
	}
}

// lockDataFiles makes sure no other phoenix-server uses this one's files. Each
// server keeps them in memory and rewrites them whole, so two on the same file
// silently undo each other's writes: secrets, tokens, revokes. It must run
// before anything is opened, because opening already writes. Where locking is
// not possible the server still starts, with a warning.
func lockDataFiles(cfg *config.Config, logf func(string, ...any)) (*dataLocks, error) {
	d := &dataLocks{}
	take := func(path string, lock func(string) (*fsutil.FileLock, error)) (*fsutil.FileLock, error) {
		l, err := lock(path)
		if errors.Is(err, fsutil.ErrLocked) {
			d.release()
			return nil, fmt.Errorf("%s is in use by another running phoenix-server (it holds a lock file next to it). "+
				"Two servers on one file undo each other's writes: stop the other one, or give this one its own files", path)
		}
		if err != nil {
			logf("WARNING: cannot lock %s (%v): make sure no second phoenix-server uses it", path, err)
			return nil, nil
		}
		d.held = append(d.held, l)
		return l, nil
	}
	paths := []string{cfg.ACL.Path, cfg.GrantStorePath(), cfg.MachineStorePath(), cfg.SettingsStorePath()}
	if cfg.Backend() == "file" {
		paths = append(paths, cfg.Store.Path)
	}
	if cfg.Session.Enabled {
		paths = append(paths, cfg.SessionStorePath())
	}
	var sweep []string // files whose lock this server now holds
	for _, p := range paths {
		if fsutil.RealPath(p) == p { // behind a link, a missing directory is a missing volume
			if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
				logf("WARNING: creating %s: %v", filepath.Dir(p), err)
			}
		}
		l, err := take(p, fsutil.Lock)
		if err != nil {
			return nil, err
		}
		if l != nil {
			sweep = append(sweep, p)
		}
	}
	// Appending to one log together is fine, unless someone rotates it: that
	// renames and compresses it under the others.
	if fi, err := os.Stat(cfg.Audit.Path); err != nil || fi.Mode().IsRegular() {
		lock := fsutil.LockShared
		if cfg.AuditRotateBytes() > 0 {
			lock = fsutil.Lock
		}
		if _, err := take(cfg.Audit.Path, lock); err != nil {
			return nil, err
		}
	}
	// Two servers with their own stores may share a key, but then neither may
	// rotate it: the other's store would no longer open.
	if cfg.Backend() == "file" {
		l, err := take(cfg.Store.MasterKey, fsutil.LockUsers)
		if err != nil {
			return nil, err
		}
		d.key = l
	}
	// Only now, with every lock held: a server refused above removes nothing,
	// and no write of another server can be in flight on these files.
	for _, p := range sweep {
		fsutil.RemoveTemps(p, logf)
	}
	if cfg.Backend() == "file" {
		removeKeyTemps(cfg.Store.MasterKey, logf)
	}
	return d, nil
}

// removeKeyTemps removes the temp files a rotation or --protect-key left next
// to the master key when killed mid-write. Those hold key material. The key
// is shared between servers, so this takes the lock a rotation and
// --protect-key hold while they write, and skips the sweep if it is taken.
func removeKeyTemps(keyPath string, logf func(string, ...any)) {
	l, err := fsutil.Lock(keyPath)
	if err != nil {
		return // busy now, or no locking here: left for the next start
	}
	defer l.Release()
	fsutil.RemoveTemps(keyPath, logf)
	fsutil.RemoveTemps(keyPath+".prev.new", logf) // a rotation's staged old key
}
