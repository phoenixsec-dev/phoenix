package fsutil

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// RemoveTemps deletes the temp files WriteFileAtomic and WriteFileNew left
// next to path when a process died mid-write: "<path>.tmp-<n>", the
// os.CreateTemp name they use. They hold a copy of the data and are clutter,
// but they end up in backups and snapshots.
//
// Call it only while holding path's Lock: a temp file of a write in flight
// looks the same as a leftover. It looks only next to path as written, never
// where a link leads. Only regular files go: CreateTemp never makes anything
// else, so a symlink or folder with such a name is someone else's and is left
// alone. Each removal is logged by name. A name that cannot be removed is
// logged and left: this never fails.
//
// The config check (internal/config) refuses a config that names a file
// "<data file>.tmp-<n>", so none of these is a file Phoenix uses.
func RemoveTemps(path string, logf func(string, ...any)) {
	for _, name := range FindTemps(path, logf) {
		fi, err := os.Lstat(name)
		if errors.Is(err, os.ErrNotExist) {
			continue // gone already
		}
		if err != nil {
			logf("WARNING: could not check leftover temp file %s: %v", name, err)
			continue
		}
		if !fi.Mode().IsRegular() {
			logf("WARNING: %s is named like a leftover temp file but is not a plain file; left alone", name)
			continue
		}
		if err := unlinkFile(name); err != nil {
			logf("WARNING: could not remove leftover temp file %s: %v", name, err)
			continue
		}
		logf("removed leftover temp file %s (from a write that never finished)", name)
	}
}

// FindTemps lists the names next to path, as written, that look like a temp
// file of a write to it (see RemoveTemps), without touching them.
func FindTemps(path string, logf func(string, ...any)) []string {
	// Split, not Dir: Dir would clean "link/.." away, and the kernel follows
	// the link first.
	dir, base := filepath.Split(path)
	readDir := dir
	if readDir == "" {
		readDir = "."
	}
	entries, err := os.ReadDir(readDir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			logf("WARNING: looking for leftover temp files in %s: %v", readDir, err)
		}
		return nil
	}
	var found []string
	for _, e := range entries {
		if IsTempName(e.Name(), base) {
			found = append(found, dir+e.Name())
		}
	}
	return found
}

// IsTempName reports whether name is what WriteFileAtomic and WriteFileNew
// call their temp file for a file named base: base, ".tmp-", then exactly
// what os.CreateTemp puts in place of "*", a random uint32 in plain decimal
// (no sign, no leading zero).
func IsTempName(name, base string) bool {
	rest, ok := strings.CutPrefix(name, base+".tmp-")
	if !ok {
		return false
	}
	n, err := strconv.ParseUint(rest, 10, 32)
	return err == nil && strconv.FormatUint(n, 10) == rest
}
