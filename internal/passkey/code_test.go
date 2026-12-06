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
	path := filepath.Join(t.TempDir(), "code.json")
	now := time.Now()
	if _, err := CheckCode(path, "x", now); !errors.Is(err, ErrNoCode) {
		t.Fatalf("no file: %v", err)
	}
	code, err := MakeCode(path, "root", now)
	if err != nil {
		t.Fatal(err)
	}
	if len(code) != 14 || strings.Count(code, "-") != 2 {
		t.Fatalf("code %q", code)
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
	if err := RemoveCode(path, "another-hash"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("removing another code removed this one")
	}
	if err := RemoveCode(path, info.Hash); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckCode(path, code, now); !errors.Is(err, ErrNoCode) {
		t.Fatalf("used code: %v", err)
	}
}

// A code file others could have written, or one that isn't ours, is refused.
func TestOneTimeCodeFileMustBeTrusted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "code.json")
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
}
