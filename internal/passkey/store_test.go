package passkey

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStoreRoundTripAndCounter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dashboard-passkeys.json")
	s, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	c := register(t, newFakeKey(t, AlgES256))
	if err := s.Add(c, "Pixel", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := s.Add(c, "again", time.Now()); err == nil {
		t.Fatal("same passkey added twice")
	}
	if err := s.Used(c.ID, 0, 3, time.Now()); err != nil {
		t.Fatal(err)
	}
	// A second tap that verified against the old count loses the race.
	if err := s.Used(c.ID, 0, 3, time.Now()); !errors.Is(err, ErrCounter) {
		t.Fatalf("stale counter: %v", err)
	}
	again, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := again.Find(c.ID)
	if !ok || got.Name != "Pixel" || got.SignCount != 3 {
		t.Fatalf("after reopen: %+v %v", got, ok)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	if err := again.Remove(c.ID); err != nil || len(again.List()) != 0 {
		t.Fatalf("remove: %v", err)
	}
}

func TestStoreRefusesWhatItCannotRead(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"damaged":       `{"version":1,"passkeys":[`,
		"newer layout":  `{"version":2,"passkeys":[]}`,
		"unknown field": `{"version":1,"passkeys":[],"owner":"x"}`,
		"bad key":       `{"version":1,"passkeys":[{"id":"AQ==","public_key":"AQ==","alg":-7}]}`,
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
	if err := s.Add(c, "Pixel", time.Now()); err != nil {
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
	if err := s.Remove(c.ID); err == nil {
		t.Fatal("write into a read-only folder succeeded")
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) || len(s.List()) != 1 {
		t.Fatal("failed write changed the file or the list in force")
	}
}
