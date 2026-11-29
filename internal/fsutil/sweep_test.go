package fsutil

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// needUnlink skips a test where unlinkFile removes nothing (no unlink(2)).
func needUnlink(t *testing.T) {
	t.Helper()
	if errors.Is(unlinkFile(filepath.Join(t.TempDir(), "x")), errors.ErrUnsupported) {
		t.Skip("leftovers are never removed on this platform")
	}
}

// Only the exact name os.CreateTemp makes counts.
func TestIsTempName(t *testing.T) {
	for name, want := range map[string]bool{
		"store.json.tmp-0":          true,
		"store.json.tmp-1234567":    true,
		"store.json.tmp-4294967295": true,
		"store.json.tmp-":           false, // no random part
		"store.json.tmp-12ab":       false,
		"store.json.tmp-00":         false, // CreateTemp never pads
		"store.json.tmp-01":         false,
		"store.json.tmp-+1":         false, // nor signs
		"store.json.tmp-4294967296": false, // more than a uint32
		"store.json.tmp-9999999999": false,
		"store.json.tmp-1.bak":      false,
		"mystore.json.tmp-1":        false,
		"store.json.bak":            false,
	} {
		if got := IsTempName(name, "store.json"); got != want {
			t.Errorf("IsTempName(%q) = %v, want %v", name, got, want)
		}
	}
}

// A leftover is removed; another file's, and a folder or symlink with a
// leftover's name, stay. A symlink is never followed.
func TestRemoveTempsOnlyLeftovers(t *testing.T) {
	needUnlink(t)
	dir := t.TempDir()
	write := func(name string) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("fake"), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	write("store.json")
	leftover := write("store.json.tmp-1234567")
	kept := []string{write("store.json.tmp-01"), write("acl.json.tmp-1"), write("precious")}
	folder := filepath.Join(dir, "store.json.tmp-99")
	if err := os.Mkdir(folder, 0700); err != nil {
		t.Fatal(err)
	}
	kept = append(kept, folder)
	if err := os.Symlink(filepath.Join(dir, "precious"), filepath.Join(dir, "store.json.tmp-42")); err == nil {
		kept = append(kept, filepath.Join(dir, "store.json.tmp-42"))
	}

	RemoveTemps(FindTemps(filepath.Join(dir, "store.json"), t.Logf), nil, t.Logf)

	if _, err := os.Lstat(leftover); !os.IsNotExist(err) {
		t.Errorf("%s still there: %v", leftover, err)
	}
	for _, p := range kept {
		if _, err := os.Lstat(p); err != nil {
			t.Errorf("%s removed: %v", p, err)
		}
	}
}

// "link/../store.json" is next to what link leads to, as the kernel sees it,
// not in the folder that holds link.
func TestRemoveTempsDotDotAfterLink(t *testing.T) {
	needUnlink(t)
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

	RemoveTemps(FindTemps(top+"/link/../store.json", t.Logf), nil, t.Logf)

	if _, err := os.Lstat(near); !os.IsNotExist(err) {
		t.Errorf("leftover next to the real file still there: %v", err)
	}
	if _, err := os.Stat(far); err != nil {
		t.Errorf("file in the folder holding the link removed: %v", err)
	}
}

// A file inUse claims stays, however it is named.
func TestRemoveTempsKeepsFilesInUse(t *testing.T) {
	needUnlink(t)
	dir := t.TempDir()
	used := filepath.Join(dir, "store.json.tmp-7")
	if err := os.WriteFile(used, []byte("fake"), 0600); err != nil {
		t.Fatal(err)
	}
	usedInfo, err := os.Stat(used)
	if err != nil {
		t.Fatal(err)
	}
	inUse := func(fi os.FileInfo) bool { return os.SameFile(fi, usedInfo) }

	RemoveTemps(FindTemps(filepath.Join(dir, "store.json"), t.Logf), inUse, t.Logf)

	if _, err := os.Stat(used); err != nil {
		t.Errorf("file in use removed: %v", err)
	}
}
