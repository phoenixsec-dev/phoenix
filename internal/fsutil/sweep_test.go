package fsutil

import (
	"os"
	"path/filepath"
	"testing"
)

// A leftover is removed; files that only look alike, and a folder with a
// leftover's name, stay.
func TestRemoveTempsOnlyLeftovers(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "store.json")
	write := func(name string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte("fake"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("store.json")
	leftovers := []string{"store.json.tmp-1234567", "store.json.tmp-4294967295", "store.json.tmp-0"}
	for _, f := range leftovers {
		write(f)
	}
	foreign := []string{
		"store.json.tmp-",           // no random part
		"store.json.tmp-12ab",       // not CreateTemp's digits
		"store.json.tmp-00",         // CreateTemp never pads
		"store.json.tmp-01",         //
		"store.json.tmp-+1",         // nor signs
		"store.json.tmp-4294967296", // more than a uint32
		"store.json.tmp-9999999999", //
		"store.json.tmp-1.bak",
		"mystore.json.tmp-1",
		"acl.json.tmp-1", // another file's: swept with that file's lock
		"store.json.bak",
	}
	for _, f := range foreign {
		write(f)
	}
	if err := os.Mkdir(filepath.Join(dir, "store.json.tmp-99"), 0700); err != nil {
		t.Fatal(err)
	}

	RemoveTemps(path, nil, t.Logf)

	for _, gone := range leftovers {
		if _, err := os.Lstat(filepath.Join(dir, gone)); !os.IsNotExist(err) {
			t.Errorf("%s still there: %v", gone, err)
		}
	}
	for _, kept := range append(foreign, "store.json", "store.json.tmp-99") {
		if _, err := os.Lstat(filepath.Join(dir, kept)); err != nil {
			t.Errorf("%s removed: %v", kept, err)
		}
	}
}

// A symlink named like a leftover goes as a link; what it points to stays.
func TestRemoveTempsSymlinkNotFollowed(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "precious")
	if err := os.WriteFile(target, []byte("fake"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "store.json.tmp-42")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("no symlinks here: %v", err)
	}

	RemoveTemps(filepath.Join(dir, "store.json"), nil, t.Logf)

	if _, err := os.Lstat(link); !os.IsNotExist(err) {
		t.Errorf("link still there: %v", err)
	}
	if _, err := os.Stat(target); err != nil {
		t.Errorf("link target removed: %v", err)
	}
}

// When the data file is a symlink, leftovers next to the real file go too.
func TestRemoveTempsBehindLink(t *testing.T) {
	real, links := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(real, "store.json"), []byte("fake"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(real, "store.json"), filepath.Join(links, "store.json")); err != nil {
		t.Skipf("no symlinks here: %v", err)
	}
	leftover := filepath.Join(real, "store.json.tmp-7")
	if err := os.WriteFile(leftover, []byte("fake"), 0600); err != nil {
		t.Fatal(err)
	}

	RemoveTemps(filepath.Join(links, "store.json"), nil, t.Logf)

	if _, err := os.Lstat(leftover); !os.IsNotExist(err) {
		t.Errorf("leftover next to the real file still there: %v", err)
	}
}

// A file Phoenix uses is never removed, even when its name looks like a temp
// file: the ACL configured at store.json.tmp-7, or the file a store link leads to.
func TestRemoveTempsKeepsUsedFiles(t *testing.T) {
	dir := t.TempDir()
	acl := filepath.Join(dir, "store.json.tmp-7")
	target := filepath.Join(dir, "other.json.tmp-8")
	if err := os.WriteFile(acl, []byte("fake"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("fake"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "other.json")); err != nil {
		t.Skipf("no symlinks here: %v", err)
	}
	var keep []os.FileInfo
	for _, p := range []string{acl, target} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		keep = append(keep, fi)
	}

	RemoveTemps(filepath.Join(dir, "store.json"), keep, t.Logf)
	RemoveTemps(filepath.Join(dir, "other.json"), keep, t.Logf)

	for _, p := range []string{acl, target} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s removed: %v", p, err)
		}
	}
}

// "link/../store.json" is next to what link leads to, as the kernel sees it,
// not in the folder that holds link.
func TestRemoveTempsDotDotAfterLink(t *testing.T) {
	top, other := t.TempDir(), t.TempDir()
	if err := os.Mkdir(filepath.Join(other, "sub"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(other, "sub"), filepath.Join(top, "link")); err != nil {
		t.Skipf("no symlinks here: %v", err)
	}
	near, far := filepath.Join(other, "store.json.tmp-5"), filepath.Join(top, "store.json.tmp-5")
	for _, p := range []string{near, far} {
		if err := os.WriteFile(p, []byte("fake"), 0600); err != nil {
			t.Fatal(err)
		}
	}

	RemoveTemps(top+"/link/../store.json", nil, t.Logf)

	if _, err := os.Lstat(near); !os.IsNotExist(err) {
		t.Errorf("leftover next to the real file still there: %v", err)
	}
	if _, err := os.Stat(far); err != nil {
		t.Errorf("file in the folder holding the link removed: %v", err)
	}
}
