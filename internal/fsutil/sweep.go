package fsutil

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
)

// RemoveTemps deletes the temp files WriteFileAtomic and WriteFileNew left
// next to path when a process died mid-write: "<name>.tmp-<n>", the
// os.CreateTemp name they use. They hold a copy of the data and are clutter,
// but they end up in backups and snapshots.
//
// Call it only while holding path's Lock: a temp file of a write in flight
// looks the same as a leftover. Only regular files and symlinks go; a symlink
// is removed itself, never followed. A name that is one of the files in keep
// (compared by identity, so another name for it counts) is never removed, whatever it
// is called. Each removal is logged by name. A name that cannot be removed is
// logged and left: this never fails.
func RemoveTemps(path string, keep []os.FileInfo, logf func(string, ...any)) {
	for _, name := range FindTemps(path, logf) {
		fi, err := os.Lstat(name)
		if errors.Is(err, os.ErrNotExist) {
			continue // gone already
		}
		if err != nil {
			logf("WARNING: could not check leftover temp file %s: %v", name, err)
			continue
		}
		if !fi.Mode().IsRegular() && fi.Mode()&os.ModeSymlink == 0 {
			logf("WARNING: %s is named like a leftover temp file but is not a file; left alone", name)
			continue
		}
		if isKept(fi, keep) {
			logf("WARNING: %s is named like a leftover temp file but is a file Phoenix uses; left alone", name)
			continue
		}
		if err := unlinkFile(name); err != nil {
			logf("WARNING: could not remove leftover temp file %s: %v", name, err)
			continue
		}
		logf("removed leftover temp file %s (from a write that never finished)", name)
	}
}

// FindTemps lists the names next to path that look like a temp file of a
// write to it (see RemoveTemps), without touching them. Both the name given
// and, if it is a symlink, the file it leads to are checked, since writers use
// either.
func FindTemps(path string, logf func(string, ...any)) []string {
	var found []string
	seen := map[string]bool{}
	for _, p := range []string{path, RealPath(path)} {
		// Split, not Dir: Dir would clean "link/.." away, and the kernel
		// follows the link first.
		dir, base := filepath.Split(p)
		if seen[dir+base] {
			continue
		}
		seen[dir+base] = true
		readDir := dir
		if readDir == "" {
			readDir = "."
		}
		entries, err := os.ReadDir(readDir)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				logf("WARNING: looking for leftover temp files in %s: %v", readDir, err)
			}
			continue
		}
		for _, e := range entries {
			if isCreateTempName(e.Name(), base+".tmp-") && !seen[dir+e.Name()] {
				seen[dir+e.Name()] = true
				found = append(found, dir+e.Name())
			}
		}
	}
	return found
}

// isKept reports whether the entry at name (its Lstat fi) is one of keep.
// A symlink is compared as itself: removing a link never harms its target.
func isKept(fi os.FileInfo, keep []os.FileInfo) bool {
	for _, k := range keep {
		if os.SameFile(fi, k) {
			return true
		}
	}
	return false
}

// isCreateTempName reports whether name is prefix followed by exactly what
// os.CreateTemp puts in place of "*": a random uint32 in plain decimal (no
// sign, no leading zero).
func isCreateTempName(name, prefix string) bool {
	if len(name) <= len(prefix) || name[:len(prefix)] != prefix {
		return false
	}
	rest := name[len(prefix):]
	n, err := strconv.ParseUint(rest, 10, 32)
	return err == nil && strconv.FormatUint(n, 10) == rest
}
