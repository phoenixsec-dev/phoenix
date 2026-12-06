package fsutil

import (
	"errors"
	"os"
	"path/filepath"
)

// RealPath follows path while its last element is a symlink and returns the
// file it leads to, which need not exist yet. Replacing that file keeps the
// link; renaming over path itself would replace the link and strand the
// content on the wrong disk. A path that is not a symlink, or that leads to
// something other than a regular file (/dev/stdout), comes back unchanged.
func RealPath(path string) string {
	if fi, err := os.Stat(path); err == nil && !fi.Mode().IsRegular() {
		return path
	}
	p := path
	for i := 0; ; i++ {
		target, err := os.Readlink(p)
		if err != nil {
			break // not a symlink, or nothing there
		}
		if i == 40 {
			return path // a loop; using it will fail with a clear error
		}
		if !filepath.IsAbs(target) {
			// Split, not Dir: Dir would clean a ".." away before any
			// symlink in front of it is followed.
			dir, _ := filepath.Split(p)
			target = dir + target
		}
		p = target
	}
	if p == path {
		return path
	}
	dir, base := filepath.Split(p)
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		return filepath.Join(real, base)
	}
	return p // its directory is missing, so writing there fails
}

// realParent returns the folder path's last element is in, found as the
// kernel finds it (each symlink followed before a ".." after it), and path
// inside that folder. Writers put their temp file there and rename into
// file, so temp, rename and directory sync all use one folder. Cleaning
// path first would not do: "link/../x" is not always "x". If the folder
// can't be resolved, or the kernel can't reach it as written (EvalSymlinks
// drops "locked/.." without the search right on locked that the kernel
// needs), path comes back unchanged with its raw folder, so the kernel
// refuses it and says why.
func realParent(path string) (dir, file string) {
	d, base := filepath.Split(path)
	if d == "" {
		d = "."
	}
	if _, err := os.Stat(d); err != nil {
		return d, path
	}
	real, err := filepath.EvalSymlinks(d)
	if err != nil {
		return d, path
	}
	return real, filepath.Join(real, base)
}

// errNotRegular: OpenRegular found something other than a regular file.
var errNotRegular = errors.New("not a regular file")
