package passkey

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A code works in any case and spacing, until it expires; the file holds only
// its hash; a newer code survives removing an older one.
func TestOneTimeCode(t *testing.T) {
	path := filepath.Join(privateDir(t), "code.json")
	now := time.Now()
	if _, err := CheckCode(path, "x", now); !errors.Is(err, ErrNoCode) {
		t.Fatalf("no file: %v", err)
	}
	code, err := MakeCode(path, "root", now)
	if err != nil {
		t.Fatal(err)
	}
	if len(code) != 14 || strings.Count(code, "-") != 2 {
		t.Fatalf("a code of %d characters and %d dashes", len(code), strings.Count(code, "-"))
	}
	data, _ := os.ReadFile(path)
	if strings.Contains(string(data), strings.ReplaceAll(code, "-", "")) {
		t.Fatal("the file holds the code")
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	typed := strings.ToLower(strings.ReplaceAll(code, "-", " "))
	info, err := CheckCode(path, typed, now.Add(time.Minute))
	if err != nil || info.By != "root" {
		t.Fatalf("good code: %v %+v", err, info)
	}
	if _, err := CheckCode(path, "AAAA-AAAA-AAAA", now); !errors.Is(err, ErrCodeWrong) {
		t.Fatalf("wrong code: %v", err)
	}
	if _, err := CheckCode(path, code, now.Add(CodeTTL)); !errors.Is(err, ErrCodeExpired) {
		t.Fatalf("expired: %v", err)
	}
	// Using up an older code leaves a newer one made meanwhile.
	if err := ConsumeCode(path, strings.Repeat("0", 64)); err == nil {
		t.Fatal("consumed a code that is not the waiting one")
	}
	if _, err := CheckCode(path, code, now); err != nil {
		t.Fatalf("the newer code went: %v", err)
	}
	if err := ConsumeCode(path, info.Hash); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckCode(path, code, now); !errors.Is(err, ErrNoCode) {
		t.Fatalf("used code: %v", err)
	}
	if err := ConsumeCode(path, info.Hash); !errors.Is(err, ErrNoCode) {
		t.Fatalf("a code used twice: %v", err)
	}
	if left, _ := filepath.Glob(path + "*"); len(left) != 0 {
		t.Fatalf("left behind: %v", left)
	}
}

// A code file others could have written, or one that isn't ours, is refused.
func TestOneTimeCodeFileMustBeTrusted(t *testing.T) {
	path := filepath.Join(privateDir(t), "code.json")
	code, err := MakeCode(path, "root", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0666); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckCode(path, code, time.Now()); err == nil || errors.Is(err, ErrCodeWrong) {
		t.Fatalf("group-writable file: %v", err)
	}
	os.Remove(path)
	if err := os.WriteFile(path, []byte(`{"version":2}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckCode(path, code, time.Now()); err == nil || !strings.Contains(err.Error(), "damaged") {
		t.Fatalf("other layout: %v", err)
	}
	os.Remove(path)
	other := filepath.Join(filepath.Dir(path), "elsewhere.json")
	if _, err := MakeCode(other, "root", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, path); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadCode(path); err == nil || errors.Is(err, ErrNoCode) {
		t.Fatalf("a link: %v", err)
	}
	os.Remove(path)
	os.Chmod(filepath.Dir(path), 0777)
	defer os.Chmod(filepath.Dir(path), 0700)
	if _, err := ReadCode(other); err == nil {
		t.Fatal("a code in a folder others can write")
	}
}

// privateDir is a folder only this account can write, as the data folder is.
func privateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

// A used code the disk did not confirm allows nothing (R3-03).
func TestUnconfirmedCodeAllowsNothing(t *testing.T) {
	path := filepath.Join(privateDir(t), "code.json")
	if _, err := MakeCode(path, "root", time.Now()); err != nil {
		t.Fatal(err)
	}
	info, _ := ReadCode(path)
	old := syncDir
	t.Cleanup(func() { syncDir = old })
	syncDir = func(string) error { return errors.New("injected") }
	if err := ConsumeCode(path, info.Hash); !errors.Is(err, ErrCodeUnconfirmed) {
		t.Fatalf("unconfirmed: %v", err)
	}
	if _, err := ReadCode(path); !errors.Is(err, ErrNoCode) {
		t.Fatal("the code is still there")
	}
}
