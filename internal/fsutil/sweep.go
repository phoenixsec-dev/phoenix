package fsutil

import (
	"os"
	"path/filepath"
)

// RemoveTemps deletes the temp files WriteFileAtomic and WriteFileNew left
// next to path when a process died mid-write: "<name>.tmp-<digits>", the
// os.CreateTemp name they use. They hold a copy of the data and are clutter,
// but they end up in backups and snapshots.
//
// Call it only while holding path's Lock: a temp file of a write in flight
// looks the same as a leftover. Both the name given and, if it is a symlink,
// the file it leads to are checked, since writers use either. Only regular
// files and symlinks go; a symlink is removed itself, never followed. Each
// removal is logged by name. A name that cannot be removed is logged and
// left: this never fails.
func RemoveTemps(path string, logf func(string, ...any)) {
	swept := map[string]bool{}
	for _, p := range []string{path, RealPath(path)} {
		if swept[p] {
			continue
		}
		swept[p] = true
		removeTemps(filepath.Dir(p), filepath.Base(p)+".tmp-", logf)
	}
}

// removeTemps removes dir/<prefix><digits> for every such name in dir.
func removeTemps(dir, prefix string, logf func(string, ...any)) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if !os.IsNotExist(err) {
			logf("WARNING: looking for leftover temp files in %s: %v", dir, err)
		}
		return
	}
	for _, e := range entries {
		if !isCreateTempName(e.Name(), prefix) {
			continue
		}
		name := filepath.Join(dir, e.Name())
		fi, err := os.Lstat(name)
		if err != nil {
			continue // gone already
		}
		if !fi.Mode().IsRegular() && fi.Mode()&os.ModeSymlink == 0 {
			logf("WARNING: %s is named like a leftover temp file but is not a file; left alone", name)
			continue
		}
		if err := unlinkFile(name); err != nil {
			logf("WARNING: could not remove leftover temp file %s: %v", name, err)
			continue
		}
		logf("removed leftover temp file %s (from a write that never finished)", name)
	}
}

// isCreateTempName reports whether name is prefix followed by what
// os.CreateTemp puts in place of "*": a random uint32 in decimal.
func isCreateTempName(name, prefix string) bool {
	if len(name) <= len(prefix) || name[:len(prefix)] != prefix {
		return false
	}
	rest := name[len(prefix):]
	if len(rest) > 10 {
		return false
	}
	for _, c := range rest {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
