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
		sweepTemps(p, true, logf)
		if cfg.Backend() == "file" && p == cfg.Store.Path {
			// A rotation's snapshot, written under the store lock next to the
			// real store, by that name only.
			sweepTemps(fsutil.RealPath(p)+".pre-rotate", false, logf)
		}
	}
	if cfg.Backend() == "file" {
		warnKeyTemps(cfg, logf)
	}
	return d, nil
}

// sweepTemps removes p's leftover temp files next to p and, with follow, next
// to the file it leads to (writers of configured files use either). It also
// holds the --init lock of each such folder where one exists: --init makes that lock before it
// writes anything, and then writes the key, ACL, store and machines file under
// it alone, not under the data locks. If that lock is busy, p is left for the
// next start.
func sweepTemps(p string, follow bool, logf func(string, ...any)) {
	paths := []string{p}
	if follow {
		paths = append(paths, fsutil.RealPath(p))
	}
	type name struct {
		dir  os.FileInfo
		base string
	}
	var swept []name
	var locked []os.FileInfo // folders whose --init lock is held
	for _, path := range paths {
		dir, base := filepath.Split(path)
		fi, err := os.Stat(dir + ".")
		if err != nil {
			continue // no folder, so nothing in it
		}
		if slices.ContainsFunc(swept, func(n name) bool { return n.base == base && os.SameFile(n.dir, fi) }) {
			continue
		}
		swept = append(swept, name{fi, base})
		held := slices.ContainsFunc(locked, func(l os.FileInfo) bool { return os.SameFile(l, fi) })
		if _, err := os.Lstat(dir + "init.lock"); err == nil && !held {
			l, err := fsutil.Lock(dir + "init")
			if err != nil {
				logf("not looking for leftover temp files of %s now: cannot lock %sinit (%v)", p, dir, err)
				continue
			}
			defer l.Release()
			locked = append(locked, fi)
		}
		fsutil.RemoveTemps(dir+base, logf)
	}
}

// warnKeyTemps names, without removing them, temp files next to the master
// key, its rotation backup and the store's emergency key. One may hold the
// only copy of a new key from a rotation that was cut off, or belong to a
// --protect-key running now, so only the owner may decide.
func warnKeyTemps(cfg *config.Config, logf func(string, ...any)) {
	key := fsutil.RealPath(cfg.Store.MasterKey)
	for _, p := range []string{key, cfg.Store.MasterKey + ".prev.new", fsutil.RealPath(cfg.Store.Path) + ".emergency-key"} {
		for _, name := range fsutil.FindTemps(p, logf) {
			logf("WARNING: %s looks like a temp file of a key write that never finished, and may hold a master key. "+
				"Phoenix leaves it alone: check it before you delete it", name)
		}
	}
}
