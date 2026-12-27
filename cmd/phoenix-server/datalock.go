package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"syscall"

	"github.com/phoenixsec/phoenix/internal/config"
	"github.com/phoenixsec/phoenix/internal/fsutil"
)

// dataLocks are the locks a running server holds.
type dataLocks struct {
	pushLocked bool
	held       []*fsutil.FileLock
	key        *fsutil.FileLock // on the master key; nil without one or without locking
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
	paths := []string{cfg.ACL.Path, cfg.GrantStorePath(), cfg.MachineStorePath(), cfg.CallerRulesPath(), cfg.SettingsStorePath(), cfg.ChangesStorePath()}
	if cfg.Policy.Path != "" { // rules change live, so it is written too
		paths = append(paths, cfg.Policy.Path)
	}
	if cfg.Backend() == "file" {
		paths = append(paths, cfg.Store.Path)
	}
	if cfg.Session.Enabled {
		paths = append(paths, cfg.SessionStorePath())
	}
	if p := cfg.PasskeyStorePath(); p != "" {
		paths = append(paths, p)
	}
	if cfg.WebPushAllowed() {
		paths = append(paths, cfg.PushStorePath())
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
			if p == cfg.PushStorePath() {
				d.pushLocked = true
			}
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
	named := func(fi os.FileInfo) bool { // known to be a file the config names
		files, _ := namedFiles(cfg)
		return slices.ContainsFunc(files, sameAs(fi))
	}
	inUse := keepCheck(func() ([]os.FileInfo, string) { return namedFiles(cfg) }, logf)
	for _, p := range sweep {
		sweepTemps(p, true, inUse, logf)
		if cfg.Backend() == "file" && p == cfg.Store.Path {
			// A rotation's snapshot, written under the store lock next to the
			// real store, by that name only.
			sweepTemps(fsutil.RealPath(p)+".pre-rotate", false, inUse, logf)
		}
	}
	if cfg.Backend() == "file" {
		warnKeyTemps(cfg, named, logf) // a file it can't rule out still gets its warning
	}
	return d, nil
}

// sweepTemps removes p's leftover temp files next to p and, with follow, next
// to the file it leads to (writers of configured files use either).
//
// --init writes the key, ACL, store and machines file under its own lock, not
// the data locks, so a folder where it has ever run (its lock file is there)
// is swept only while holding that lock, and skipped if it is busy. The
// leftovers are listed first: an --init that starts after that makes temp
// files with new names, which are not on the list.
func sweepTemps(p string, follow bool, inUse func(os.FileInfo) bool, logf func(string, ...any)) {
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
		temps := fsutil.FindTemps(path, logf)
		if len(temps) == 0 {
			continue
		}
		// The lock file --init's fsutil.Lock(dir/init) uses.
		initLock := fsutil.RealPath(dir+"init") + ".lock"
		held := slices.ContainsFunc(locked, func(l os.FileInfo) bool { return os.SameFile(l, fi) })
		if _, err := os.Lstat(initLock); err == nil && !held {
			l, err := fsutil.Lock(dir + "init")
			if err != nil {
				logf("not removing leftover temp files of %s now: cannot lock %s (%v)", p, initLock, err)
				continue
			}
			defer l.Release()
			locked = append(locked, fi)
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			logf("not removing leftover temp files of %s now: cannot check %s (%v)", p, initLock, err)
			continue
		}
		fsutil.RemoveTemps(temps, inUse, logf)
	}
}

// namedFiles is every file the config names, used now or not, as it is right
// now. A sweep never removes one of these, whatever name it is reached by.
// unsure is a named path that could not be checked for a reason other than
// not being there (a folder on the way it may not read): that file could be
// any of the temp names, so the caller removes nothing.
func namedFiles(cfg *config.Config) (files []os.FileInfo, unsure string) {
	h := cfg.HTTPSListener
	paths := []string{cfg.File(), cfg.Store.Path, cfg.Store.MasterKey, cfg.ACL.Path, cfg.Audit.Path,
		cfg.GrantStorePath(), cfg.MachineStorePath(), cfg.CallerRulesPath(), cfg.SettingsStorePath(), cfg.PushStorePath(), cfg.SessionStorePath(), cfg.ChangesStorePath(), cfg.PasskeyStorePath(), cfg.PasskeyCodePath(),
		cfg.SSHCAKeyPath(), cfg.Policy.Path, h.Cert, h.Key, h.CACert, h.CAKey,
		// Also as written: where a folder can't be resolved those helpers
		// clean the path, and the cleaned one may hide the folder's error.
		cfg.Machines.Path, cfg.Dashboard.SettingsPath}
	if cfg.AccessRequests != nil {
		paths = append(paths, cfg.AccessRequests.StorePath)
	}
	if cfg.SSHCA != nil {
		paths = append(paths, cfg.SSHCA.KeyPath)
	}
	// Files kept next to the ACL by default, as written (not cleaned, as the
	// kernel reads them). Only those left at their default: one set elsewhere
	// is checked above and names nothing here.
	aclDir, _ := filepath.Split(cfg.ACL.Path)
	defaults := []string{cfg.SessionStorePath(), cfg.ChangesStorePath()}
	if cfg.AccessRequests == nil || cfg.AccessRequests.StorePath == "" {
		defaults = append(defaults, cfg.GrantStorePath())
	}
	if cfg.Machines.Path == "" {
		defaults = append(defaults, cfg.MachineStorePath(), cfg.CallerRulesPath())
	}
	if cfg.Dashboard.SettingsPath == "" {
		defaults = append(defaults, cfg.SettingsStorePath())
	}
	if cfg.SSHCA == nil || cfg.SSHCA.KeyPath == "" {
		defaults = append(defaults, cfg.SSHCAKeyPath())
	}
	defaults = append(defaults, cfg.PushStorePath(), cfg.PasskeyStorePath(), cfg.PasskeyCodePath())
	for _, p := range defaults {
		paths = append(paths, aclDir+filepath.Base(p))
	}
	for _, p := range paths {
		if p == "" {
			continue
		}
		if fi, err := os.Stat(p); err == nil {
			files = append(files, fi)
		} else if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) && !errors.Is(err, syscall.ELOOP) {
			unsure = p
		}
		if fi, err := os.Lstat(p); err == nil {
			files = append(files, fi)
		} else if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) {
			unsure = p
		}
	}
	return files, unsure
}

// keepCheck is the sweep's in-use test: a file is kept when it is one the
// config names, or when some named path could not be checked. Both come from
// one look (named), so a folder whose rights change between two looks can't
// hide the reason to keep it.
func keepCheck(named func() ([]os.FileInfo, string), logf func(string, ...any)) func(os.FileInfo) bool {
	return func(fi os.FileInfo) bool {
		files, unsure := named()
		if slices.ContainsFunc(files, sameAs(fi)) {
			return true
		}
		if unsure != "" {
			logf("WARNING: cannot check %s, so leftover temp files are left alone: one may be it", unsure)
			return true
		}
		return false
	}
}

// sameAs returns a test for "is the file fi".
func sameAs(fi os.FileInfo) func(os.FileInfo) bool {
	return func(o os.FileInfo) bool { return os.SameFile(fi, o) }
}

// warnKeyTemps names, without removing them, temp files next to the master
// key, its rotation backup and the store's emergency key. One may hold the
// only copy of a new key from a rotation that was cut off, or belong to a
// --protect-key running now, so only the owner may decide.
// named says which are files the config names; those get no warning.
func warnKeyTemps(cfg *config.Config, named func(os.FileInfo) bool, logf func(string, ...any)) {
	key := fsutil.RealPath(cfg.Store.MasterKey)
	for _, p := range []string{key, cfg.Store.MasterKey + ".prev.new", fsutil.RealPath(cfg.Store.Path) + ".emergency-key"} {
		for _, name := range fsutil.FindTemps(p, logf) {
			if fi, err := os.Lstat(name); err == nil && named(fi) {
				continue // a file the config names
			}
			logf("WARNING: %s looks like a temp file of a key write that never finished, and may hold a master key. "+
				"Phoenix leaves it alone: check it before you delete it", name)
		}
	}
}
