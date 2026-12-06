package passkey

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/phoenixsec/phoenix/internal/fsutil"
)

func TestStoreRoundTripAndCounter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dashboard-passkeys.json")
	s, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	c := register(t, newFakeKey(t, AlgES256))
	c.BackupEligible = true // a synced passkey, backed up after it was added
	if err := s.Add(c, "Pixel", time.Now(), false); err != nil {
		t.Fatal(err)
	}
	if err := s.Add(c, "again", time.Now(), false); err == nil {
		t.Fatal("same passkey added twice")
	}
	if err := s.Used(c.ID, c.PublicKey, Use{SignCount: 2, BackupEligible: true}, time.Now()); err != nil {
		t.Fatal(err)
	}
	// Two taps checked against the same old count: the higher one, later,
	// is still good; the same count again is not.
	if err := s.Used(c.ID, c.PublicKey, Use{SignCount: 3, BackupEligible: true, BackedUp: true}, time.Now()); err != nil {
		t.Fatalf("later, higher count: %v", err)
	}
	if err := s.Used(c.ID, c.PublicKey, Use{SignCount: 3, BackupEligible: true}, time.Now()); !errors.Is(err, ErrCounter) {
		t.Fatalf("same count twice: %v", err)
	}
	// Checked against the same key, since removed and added back as a
	// different kind: refused, so the file stays one the next start reads.
	if err := s.Used(c.ID, c.PublicKey, Use{SignCount: 9, BackedUp: false}, time.Now()); err == nil {
		t.Fatal("use checked against an older record recorded")
	}
	// Checked against a key that has since been replaced.
	if err := s.Used(c.ID, []byte("another key"), Use{SignCount: 9, BackupEligible: true}, time.Now()); err == nil {
		t.Fatal("use with a replaced key recorded")
	}
	again, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := again.Find(c.ID)
	if !ok || got.Name != "Pixel" || got.SignCount != 3 || !got.BackedUp {
		t.Fatalf("after reopen: %+v %v", got, ok)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	if err := again.Remove(c.ID); !errors.Is(err, ErrLastPasskey) || len(again.List()) != 1 {
		t.Fatalf("removing the last one: %v", err)
	}
}

func TestStoreRefusesWhatItCannotRead(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"damaged":       `{"version":1,"passkeys":[`,
		"newer layout":  `{"version":2,"passkeys":[]}`,
		"unknown field": `{"version":1,"passkeys":[],"owner":"x"}`,
		"bad key":       `{"version":1,"passkeys":[{"id":"AQ==","public_key":"AQ==","alg":-7}]}`,
		"trailing data": `{"version":1,"passkeys":[]} x`,
		"no list":       `{"version":1}`,
		"null list":     `{"version":1,"passkeys":null}`,
	} {
		path := filepath.Join(dir, name)
		os.WriteFile(path, []byte(body), 0600)
		if _, err := OpenStore(path); err == nil {
			t.Errorf("%s: opened", name)
		}
	}
}

func TestStoreFailedWriteKeepsOldFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "dashboard-passkeys.json")
	s, _ := OpenStore(path)
	c := register(t, newFakeKey(t, AlgES256))
	if err := s.Add(c, "Pixel", time.Now(), false); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	if err := os.Chmod(dir, 0500); err != nil { // no new temp file can be made
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0700)
	if os.Getuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	if err := s.Used(c.ID, c.PublicKey, Use{SignCount: 9}, time.Now()); err == nil {
		t.Fatal("write into a read-only folder succeeded")
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) || s.List()[0].SignCount != 0 {
		t.Fatal("failed write changed the file or the list in force")
	}
}

func TestStoreRefusesDuplicates(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "p.json")
	s, _ := OpenStore(path)
	c := register(t, newFakeKey(t, AlgES256))
	if err := s.Add(c, "a", time.Now(), false); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	var f map[string]any
	json.Unmarshal(data, &f)
	list := f["passkeys"].([]any)
	f["passkeys"] = append(list, list[0])
	data, _ = json.Marshal(f)
	os.WriteFile(path, data, 0600)
	if _, err := OpenStore(path); err == nil {
		t.Fatal("file listing a passkey twice opened")
	}
}

// After the rename the disk may not confirm the folder: the change is in
// force (the file has it) and the caller hears about it.
func TestStoreDirSyncFailureIsReported(t *testing.T) {
	path := filepath.Join(t.TempDir(), "p.json")
	s, _ := OpenStore(path)
	c := register(t, newFakeKey(t, AlgES256))
	if err := s.Add(c, "a", time.Now(), false); err != nil {
		t.Fatal(err)
	}
	old := writeFile
	t.Cleanup(func() { writeFile = old })
	writeFile = func(p string, data []byte, perm os.FileMode) error {
		if err := old(p, data, perm); err != nil {
			return err
		}
		return fmt.Errorf("%w: test", fsutil.ErrDirSyncFailed)
	}
	if err := s.Used(c.ID, c.PublicKey, Use{SignCount: 9}, time.Now()); !errors.Is(err, fsutil.ErrDirSyncFailed) {
		t.Fatalf("used: %v", err)
	}
	if s.List()[0].SignCount != 9 {
		t.Fatal("list in force does not match the file")
	}
}

// A link at the passkey file's path is followed, as for the other data
// files: saves go to the file it points to (made if missing) and the link
// stays.
func TestStoreFollowsALink(t *testing.T) {
	for _, exists := range []bool{true, false} {
		dir := t.TempDir()
		target := filepath.Join(dir, "real.json")
		want := 1
		if exists { // one passkey already there, which must survive
			seed, err := OpenStore(target)
			if err != nil {
				t.Fatal(err)
			}
			if err := seed.Add(register(t, newFakeKey(t, AlgES256)), "first", time.Now(), false); err != nil {
				t.Fatal(err)
			}
			want = 2
		}
		link := filepath.Join(dir, "dashboard-passkeys.json")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		s, err := OpenStore(link)
		if err != nil {
			t.Fatalf("exists=%v: %v", exists, err)
		}
		second := register(t, newFakeKey(t, AlgES256))
		second.ID = []byte("second-credential")
		if err := s.Add(second, "a", time.Now(), false); err != nil {
			t.Fatalf("exists=%v: save: %v", exists, err)
		}
		if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("exists=%v: link replaced", exists)
		}
		again, err := OpenStore(target)
		if err != nil || len(again.List()) != want {
			t.Fatalf("exists=%v: target not written: %v", exists, err)
		}
	}
}

// Two removals at once never take the last two; only the code takes the last
// place; a file other accounts could write is refused.
func TestStoreKeepsOneAndAPlace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "p.json")
	s, _ := OpenStore(path)
	for i := 0; i < maxPasskeys-1; i++ {
		c := register(t, newFakeKey(t, AlgES256))
		c.ID = []byte(fmt.Sprintf("key-%d", i))
		if err := s.Add(c, "k", time.Now(), false); err != nil {
			t.Fatal(err)
		}
	}
	c := register(t, newFakeKey(t, AlgES256))
	if err := s.Add(c, "full", time.Now(), false); err == nil {
		t.Fatal("a tap took the place kept for the code")
	}
	if err := s.Add(c, "code", time.Now(), true); err != nil {
		t.Fatalf("the code at the last place: %v", err)
	}
	for len(s.List()) > 2 {
		if err := s.Remove(s.List()[0].ID); err != nil {
			t.Fatal(err)
		}
	}
	ids := [][]byte{s.List()[0].ID, s.List()[1].ID}
	var wg sync.WaitGroup
	for _, id := range ids {
		wg.Add(1)
		go func(id []byte) { defer wg.Done(); s.Remove(id) }(id)
	}
	wg.Wait()
	again, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(again.List()); n != 1 {
		t.Fatalf("after two removals at once: %d passkeys", n)
	}
	if err := os.Chmod(path, 0660); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenStore(path); err == nil {
		t.Fatal("a group-writable passkey file was trusted")
	}
}
