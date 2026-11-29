package fsutil

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// Replacing an existing file: new content, requested mode (even though the
// old file was 0644), and no temp files left in the directory.
func TestWriteFileAtomicReplaces(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "store.json")
	if err := os.WriteFile(path, []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}

	if err := WriteFileAtomic(path, []byte("new"), 0600); err != nil {
		t.Fatalf("WriteFileAtomic: %v", err)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "new" {
		t.Fatalf("content = %q, want %q", got, "new")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("mode = %o, want 600", info.Mode().Perm())
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected only the target file, found %d entries", len(entries))
	}
}

// A failed write must leave the target untouched and remove its temp file.
func TestWriteFileAtomicFailureKeepsOriginal(t *testing.T) {
	dir := t.TempDir()
	// A non-empty directory at the target path makes the final rename fail
	// after the temp file has been written and synced.
	target := filepath.Join(dir, "store.json")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "child"), []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}

	if err := WriteFileAtomic(target, []byte("new"), 0600); err == nil {
		t.Fatal("expected error replacing a non-empty directory")
	}

	got, err := os.ReadFile(filepath.Join(target, "child"))
	if err != nil || string(got) != "old" {
		t.Fatalf("target changed: %q %v", got, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("temp file left behind: %d entries", len(entries))
	}
}

// swapSeam replaces a package seam for one test and restores it afterwards.
func swapSeam[T any](t *testing.T, seam *T, fake T) {
	t.Helper()
	orig := *seam
	*seam = fake
	t.Cleanup(func() { *seam = orig })
}

// The temp file must be fsynced BEFORE the rename (target still old when
// the sync runs), and a failed sync must leave the target untouched.
func TestWriteFileAtomicFileSyncFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "store.json")
	if err := os.WriteFile(path, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	var atSync string
	swapSeam(t, &syncFile, func(f *os.File) error {
		got, _ := os.ReadFile(path)
		atSync = string(got)
		return errors.New("injected sync failure")
	})

	if err := WriteFileAtomic(path, []byte("new"), 0600); err == nil {
		t.Fatal("expected error when the temp file sync fails")
	}
	if atSync != "old" {
		t.Fatalf("target held %q during file sync; sync must run before rename", atSync)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != "old" {
		t.Fatalf("target changed after failed sync: %q %v", got, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("temp file left behind: %d entries", len(entries))
	}
}

// The directory is fsynced AFTER the rename. If that sync fails the file
// has already been replaced, so the call must report success (an error
// would tell callers the old content is still in place).
func TestWriteFileAtomicDirSyncFailureStillSucceeds(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "store.json")
	if err := os.WriteFile(path, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	var atSync string
	swapSeam(t, &syncDir, func(string) error {
		got, _ := os.ReadFile(path)
		atSync = string(got)
		return errors.New("injected dir sync failure")
	})

	if err := WriteFileAtomic(path, []byte("new"), 0600); err != nil {
		t.Fatalf("dir sync failure after rename must not be an error: %v", err)
	}
	if atSync != "new" {
		t.Fatalf("target held %q during dir sync; dir sync must run after rename", atSync)
	}
}

// Strict mode: a dir fsync failure after the rename is reported as
// ErrDirSyncFailed (content already replaced), so durability-critical callers
// can treat it as a failed save. Pre-rename failures are NOT ErrDirSyncFailed
// and leave the old content.
func TestWriteFileAtomicStrict(t *testing.T) {
	injected := errors.New("injected")
	cases := []struct {
		name        string
		ops         AtomicOps
		wantContent string
		wantDirSync bool
	}{
		{"ok", AtomicOps{}, "new", false},
		{"write", AtomicOps{Write: func(*os.File, []byte) error { return injected }}, "old", false},
		{"fsync", AtomicOps{SyncFile: func(*os.File) error { return injected }}, "old", false},
		{"rename", AtomicOps{Rename: func(string, string) error { return injected }}, "old", false},
		{"dirsync", AtomicOps{SyncDir: func(string) error { return injected }}, "new", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "grants.json")
			if err := os.WriteFile(path, []byte("old"), 0600); err != nil {
				t.Fatal(err)
			}
			err := WriteFileAtomicStrictOps(path, []byte("new"), 0600, tc.ops)
			if tc.name == "ok" && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tc.name != "ok" && err == nil {
				t.Fatal("expected error")
			}
			if got := errors.Is(err, ErrDirSyncFailed); got != tc.wantDirSync {
				t.Fatalf("errors.Is(ErrDirSyncFailed) = %v, want %v (err %v)", got, tc.wantDirSync, err)
			}
			got, rerr := os.ReadFile(path)
			if rerr != nil || string(got) != tc.wantContent {
				t.Fatalf("content = %q (%v), want %q", got, rerr, tc.wantContent)
			}
			entries, _ := os.ReadDir(dir)
			if len(entries) != 1 {
				t.Fatalf("temp file left behind: %d entries", len(entries))
			}
		})
	}
}

// A file reached through a symlink is replaced where it really is and the link
// stays. Replacing the link would leave the new content off the volume the
// owner pointed it at, and the old content on it.
func TestWriteGoesThroughSymlinks(t *testing.T) {
	for name, target := range map[string]string{
		"absolute":     "ABS",
		"relative":     "../vol/real.json",
		"link to link": "LINK",
	} {
		for _, exists := range []bool{true, false} {
			t.Run(name+fmt.Sprintf(" exists=%v", exists), func(t *testing.T) {
				dir := t.TempDir()
				real := filepath.Join(dir, "vol", "real.json")
				link := filepath.Join(dir, "data", "file.json")
				for _, d := range []string{filepath.Dir(real), filepath.Dir(link)} {
					if err := os.Mkdir(d, 0700); err != nil {
						t.Fatal(err)
					}
				}
				target := target
				switch target {
				case "ABS":
					target = real
				case "LINK":
					target = filepath.Join(dir, "vol", "second")
					if err := os.Symlink("real.json", target); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.Symlink(target, link); err != nil {
					t.Fatal(err)
				}
				if exists {
					if err := os.WriteFile(real, []byte("old"), 0600); err != nil {
						t.Fatal(err)
					}
				}
				if err := WriteFileAtomic(RealPath(link), []byte("new"), 0600); err != nil {
					t.Fatal(err)
				}
				if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
					t.Errorf("the link is gone: %v %v", fi, err)
				}
				if b, err := os.ReadFile(real); string(b) != "new" {
					t.Errorf("target = %q %v", b, err)
				}
			})
		}
	}
}

// A link whose target directory is gone (a volume that is not mounted) is a
// failed write, not a reason to write somewhere else.
func TestWriteThroughDanglingSymlinkFails(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(dir, "file.json")
	if err := os.Symlink(filepath.Join(dir, "unmounted", "file.json"), link); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(RealPath(link), []byte("new"), 0600); err == nil {
		t.Error("want an error")
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the link is gone: %v %v", fi, err)
	}
}

// A replaced file keeps its owner and group where the system allows it, so a
// command run as root (--protect-key, --reissue-cert) does not leave a file
// the server's own user cannot read.
func TestReplaceKeepsGroup(t *testing.T) {
	groups, err := os.Getgroups()
	if err != nil {
		t.Skip(err)
	}
	for _, gid := range groups {
		if gid == os.Getegid() {
			continue
		}
		path := filepath.Join(t.TempDir(), "server.key")
		if err := os.WriteFile(path, []byte("old"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(path, -1, gid); err != nil {
			continue
		}
		if err := WriteFileAtomic(path, []byte("new"), 0600); err != nil {
			t.Fatal(err)
		}
		_, got, ok := owner(path)
		if !ok || got != gid {
			t.Errorf("group = %d %v, want %d", got, ok, gid)
		}
		return
	}
	t.Skip("this user is in only one group")
}

// Without RealPath a link is replaced, not followed: that is what a file
// Phoenix names itself needs, whatever someone left at that name.
func TestWriteDoesNotFollowSymlinkByItself(t *testing.T) {
	dir := t.TempDir()
	victim, link := filepath.Join(dir, "store.json"), filepath.Join(dir, "master.key.prev")
	if err := errors.Join(os.WriteFile(victim, []byte("secrets"), 0600), os.Symlink(victim, link)); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(link, []byte("key"), 0600); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "secrets" {
		t.Errorf("the link's target was overwritten: %q", b)
	}
}

// WriteFileNew never replaces a file, with or without hard links.
func TestWriteFileNew(t *testing.T) {
	t.Run("links", testWriteFileNew)
	defer func() { linkFile = os.Link }()
	linkFile = func(string, string) error { return errors.ErrUnsupported }
	t.Run("no links", testWriteFileNew)
}

func testWriteFileNew(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ssh_ca.key")
	if err := WriteFileNew(path, []byte("first"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileNew(path, []byte("second"), 0600); !errors.Is(err, os.ErrExist) {
		t.Errorf("second write: %v, want ErrExist", err)
	}
	if b, _ := os.ReadFile(path); string(b) != "first" {
		t.Errorf("content = %q", b)
	}
	if ents, _ := os.ReadDir(filepath.Dir(path)); len(ents) != 1 {
		t.Errorf("%d files left, want 1", len(ents))
	}
}

// "link/../x" is the x in the folder above where link leads, not the x next
// to link. The temp file, the rename and the directory sync all use that real
// folder, the one the kernel and the lock file resolve to.
func TestWriteUsesRealParent(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "a", "b"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("a", "b"), filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "link") + "/../store.json" // not cleaned
	realDir, _ := filepath.EvalSymlinks(filepath.Join(root, "a"))
	var renamedFrom, synced string
	ops := AtomicOps{
		Rename:  func(from, to string) error { renamedFrom = from; return os.Rename(from, to) },
		SyncDir: func(d string) error { synced = d; return SyncDir(d) },
	}
	if err := WriteFileAtomicStrictOps(path, []byte("new"), 0600, ops); err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(renamedFrom) != realDir || synced != realDir {
		t.Errorf("temp in %s, synced %s; want both %s", filepath.Dir(renamedFrom), synced, realDir)
	}
	if got, err := os.ReadFile(filepath.Join(realDir, "store.json")); err != nil || string(got) != "new" {
		t.Errorf("real file: %q %v", got, err)
	}

	defer func(l func(string, string) error) { linkFile = l }(linkFile)
	var linkedFrom string
	linkFile = func(from, to string) error { linkedFrom = from; return os.Link(from, to) }
	if err := WriteFileNew(filepath.Join(root, "link")+"/../new.json", []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(linkedFrom) != realDir {
		t.Errorf("WriteFileNew temp in %s, want %s", filepath.Dir(linkedFrom), realDir)
	}
	if _, err := os.Stat(filepath.Join(realDir, "new.json")); err != nil {
		t.Error(err)
	}
	if entries, _ := os.ReadDir(root); len(entries) != 2 {
		t.Errorf("something was left next to link: %v", entries)
	}
}

// A folder the kernel cannot search as written ("locked/../x" with locked
// mode 000) is not written through by either writer, though the resolved
// name would be reachable.
func TestWriteRefusesUnsearchableParent(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root searches every folder")
	}
	root := t.TempDir()
	locked := filepath.Join(root, "locked")
	if err := os.Mkdir(locked, 0700); err != nil {
		t.Fatal(err)
	}
	existing := filepath.Join(root, "store.json")
	if err := os.WriteFile(existing, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(locked, 0700)
	if err := WriteFileAtomic(locked+"/../store.json", []byte("new"), 0600); err == nil {
		t.Error("WriteFileAtomic wrote through a folder it cannot search")
	}
	if got, _ := os.ReadFile(existing); string(got) != "old" {
		t.Errorf("the file became %q", got)
	}
	if err := WriteFileNew(locked+"/../fresh.json", []byte("x"), 0600); err == nil {
		t.Error("WriteFileNew wrote through a folder it cannot search")
	}
	if _, err := os.Lstat(filepath.Join(root, "fresh.json")); err == nil {
		t.Error("fresh.json was made")
	}
}
