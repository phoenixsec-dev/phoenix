package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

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
			if p == cfg.Store.Path {
				// A rotation's snapshot of the store, written under the store lock.
				sweep = append(sweep, fsutil.RealPath(p)+".pre-rotate")
			}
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
	keep := configuredFiles(cfg)
	for _, p := range sweep {
		sweepTemps(p, keep, logf)
	}
	if cfg.Backend() == "file" {
		warnKeyTemps(cfg, logf)
	}
	return d, nil
}

// sweepTemps removes p's leftover temp files while also holding the --init
// lock of each folder they are in: --init writes the key, ACL, store and
// machines file under that lock alone, not under the data locks. If a folder's
// --init lock is busy or cannot be taken, p is left for the next start.
func sweepTemps(p string, keep []os.FileInfo, logf func(string, ...any)) {
	var locked []os.FileInfo
	for _, path := range []string{p, fsutil.RealPath(p)} {
		dir, _ := filepath.Split(path)
		if fi, err := os.Stat(dir + "."); err == nil {
			if slices.ContainsFunc(locked, func(l os.FileInfo) bool { return os.SameFile(l, fi) }) {
				continue // a second lock on the same file would refuse the first
			}
			locked = append(locked, fi)
		}
		l, err := fsutil.Lock(dir + "init")
		if err != nil {
			logf("not looking for leftover temp files of %s now: cannot lock %sinit (%v)", p, dir, err)
			return
		}
		defer l.Release()
	}
	fsutil.RemoveTemps(p, keep, logf)
}

// warnKeyTemps names, without removing them, the temp files a killed rotation,
// --protect-key or emergency save left next to the master key. One may hold
// the only copy of a new key, so only the owner may delete them.
func warnKeyTemps(cfg *config.Config, logf func(string, ...any)) {
	key := cfg.Store.MasterKey
	paths := []string{key, key + ".prev.new", fsutil.RealPath(cfg.Store.Path) + ".emergency-key"}
	for _, p := range paths {
		for _, name := range fsutil.FindTemps(p, logf) {
			logf("WARNING: %s was left by a key write that never finished and may hold a master key. "+
				"Once the server opens the store, keep it safe or delete it", name)
		}
	}
}

// configuredFiles is every file the config names, as itself and as what it
// leads to. A sweep never removes one, even if its name looks like a temp file.
func configuredFiles(cfg *config.Config) []os.FileInfo {
	h := cfg.HTTPSListener
	var keep []os.FileInfo
	for _, p := range []string{cfg.Store.Path, cfg.Store.MasterKey, cfg.ACL.Path, cfg.Audit.Path, cfg.GrantStorePath(),
		cfg.MachineStorePath(), cfg.SettingsStorePath(), cfg.SessionStorePath(), cfg.Policy.Path, h.Cert, h.Key, h.CACert, h.CAKey} {
		if p == "" {
			continue
		}
		if fi, err := os.Lstat(p); err == nil {
			keep = append(keep, fi)
		}
		if fi, err := os.Stat(p); err == nil {
			keep = append(keep, fi)
		}
	}
	return keep
}
