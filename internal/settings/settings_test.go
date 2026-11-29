package settings

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/phoenixsec/phoenix/internal/fsutil"
)

// Without a file nothing is switched off and none is made. A switch is saved,
// survives a restart, and turning it on again leaves nothing behind.
func TestSwitchesAreSaved(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dashboard-settings.json")
	s := Open(path)
	for sw := range known {
		if s.Off(sw) {
			t.Errorf("%s is off without a file", sw)
		}
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("opening made a file")
	}
	if err := errors.Join(s.Set(Reveal, false), s.Set(RequestAlerts, false), s.Set(RequestAlerts, true)); err != nil {
		t.Fatal(err)
	}
	s = Open(path)
	if !reflect.DeepEqual(s.SwitchedOff(), []Switch{Reveal}) || s.Problem() != "" {
		t.Errorf("after a restart: %v, problem %q", s.SwitchedOff(), s.Problem())
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0600 {
		t.Errorf("mode %v", fi.Mode())
	}
	if s.Set("no-such-switch", false) == nil {
		t.Error("an unknown switch was saved")
	}
	var none *Store
	if none.Off(Reveal) || none.Problem() != "" || none.Set(Reveal, false) == nil {
		t.Error("a nil store must have nothing off and save nothing")
	}
	none.Hold()()
}

// A file that cannot be used puts every switch on its safe side; the next
// change writes a good one.
func TestUnusableFileIsSafeSide(t *testing.T) {
	for name, content := range map[string]string{
		"empty": "", "cut off": `{"version":1,"switched_off":["al`, "null": "null", "no list": `{"version":1}`,
		"newer layout": `{"version":2,"switched_off":[],"switched_on":[]}`, "no second list": `{"version":1,"switched_off":[]}`,
		"in the wrong list": `{"version":1,"switched_off":["sealed_only"],"switched_on":[]}`,
		"twice in a list":   `{"version":1,"switched_off":["always","always"],"switched_on":[]}`,
		"out of order":      `{"version":1,"switched_off":["show_secrets","always"],"switched_on":[]}`,
		"in both lists":     `{"version":1,"switched_off":["later"],"switched_on":["later"]}`, "wrong type": `{"version":1,"switched_off":"show_secrets"}`,
		"null name": `{"version":1,"switched_off":[null]}`, "empty name": `{"version":1,"switched_off":[""]}`,
		"odd name":            `{"version":1,"switched_off":["a\nb"]}`,
		"list twice":          `{"version":1,"switched_off":[null],"switched_off":[]}`,
		"list twice, reverse": `{"version":1,"switched_off":["always"],"switched_off":[null]}`,
		"list twice, case":    `{"version":1,"switched_off":["show_secrets"],"Switched_Off":[]}`,
		"unknown field":       `{"version":1,"switched_off":[],"switched_on":[],"more":1}`,
		"too big":             `{"version":1,"switched_off":[],"switched_on":[]}` + string(make([]byte, maxFileSize)),
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "s.json")
			if err := os.WriteFile(path, []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
			s := Open(path)
			if s.Problem() == "" {
				t.Fatal("no problem")
			}
			for sw, k := range known {
				if want := k.damaged; s.Moved(sw) != want || (want && (s.On(sw) != k.safeOn)) {
					t.Errorf("%s: moved %v", sw, s.Moved(sw))
				}
			}
			if s.Off(RevealAlerts) || s.Off(RequestAlerts) || s.Off(ChangeAlerts) || !s.On(SealedOnly) {
				t.Error("alerts must stay on and protections go on")
			}
			if b, _ := os.ReadFile(path); string(b) != content {
				t.Error("opening changed the file")
			}
			if err := s.Set(Requests, true); err != nil {
				t.Fatal(err)
			}
			if s = Open(path); s.Problem() != "" || slices.Contains(s.SwitchedOff(), Requests) || !s.Off(Reveal) || !s.On(SameMachine) {
				t.Errorf("after a change: problem %q, off %v", s.Problem(), s.SwitchedOff())
			}
		})
	}
	if s := Open(t.TempDir()); s.Problem() == "" || !s.Off(Reveal) || s.Set(Reveal, true) == nil {
		t.Error("a directory in its place is not a settings file")
	}
}

// A newer server's switch survives a change made by this one.
func TestUnknownSwitchIsKept(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.json")
	os.WriteFile(path, []byte(`{ "version": 1, "switched_off": [ "later" ], "switched_on": [ "sooner" ] }`), 0600)
	s := Open(path)
	if err := errors.Join(s.Set(Always, false), s.Set(SealedOnly, true)); err != nil {
		t.Fatal(err)
	}
	if s := Open(path); !reflect.DeepEqual(s.SwitchedOff(), []Switch{Always, "later"}) || !reflect.DeepEqual(s.SwitchedOn(), []Switch{SealedOnly, "sooner"}) {
		t.Errorf("got %v %v", s.SwitchedOff(), s.SwitchedOn())
	}
	// A protection goes on and off again; the file then holds nothing of it.
	if err := s.Set(SealedOnly, false); err != nil || Open(path).On(SealedOnly) || s.On(SealedOnly) {
		t.Errorf("protection off again: %v", err)
	}
}

// A save the next start would refuse to read is refused now.
func TestTooMuchToSave(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.json")
	var names []Switch
	for i := range 4000 {
		names = append(names, Switch(fmt.Sprintf("later_%04d", i)))
	}
	none := []Switch{}
	b, _ := json.Marshal(file{Version: fileVersion, SwitchedOff: &names, SwitchedOn: &none})
	if len(b) > maxFileSize {
		t.Fatal("too big to load")
	}
	os.WriteFile(path, b, 0600)
	s := Open(path)
	if s.Problem() != "" || s.Set(Always, false) == nil || s.Off(Always) {
		t.Error("saved, or changed")
	}
	if after, _ := os.ReadFile(path); string(after) != string(b) {
		t.Error("the file changed")
	}
}

// A failed write changes neither the file nor what is in force. When only the
// last sync failed the file is already new, so the new state is in force.
func TestFailedSave(t *testing.T) {
	boom := errors.New("injected")
	for name, ops := range map[string]fsutil.AtomicOps{
		"write":  {Write: func(f *os.File, b []byte) error { f.Write(b[:1]); return boom }},
		"fsync":  {SyncFile: func(*os.File) error { return boom }},
		"rename": {Rename: func(string, string) error { return boom }},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "s.json")
			s := Open(path)
			if err := s.Set(Always, false); err != nil {
				t.Fatal(err)
			}
			before, _ := os.ReadFile(path)
			s.ops = ops
			if err := s.Set(Always, true); err == nil || errors.Is(err, fsutil.ErrDirSyncFailed) {
				t.Fatalf("err = %v", err)
			}
			if err := s.Set(Reveal, false); err == nil {
				t.Fatal("saved")
			}
			if after, _ := os.ReadFile(path); string(after) != string(before) || !s.Off(Always) || s.Off(Reveal) {
				t.Errorf("off %v, file changed: %v", s.SwitchedOff(), string(after) != string(before))
			}
			if left, _ := os.ReadDir(dir); len(left) != 1 {
				t.Errorf("%d files left behind", len(left)-1)
			}
		})
	}
	path := filepath.Join(t.TempDir(), "s.json")
	s := Open(path)
	s.ops = fsutil.AtomicOps{SyncDir: func(string) error { return boom }}
	if err := s.Set(Reveal, false); !errors.Is(err, fsutil.ErrDirSyncFailed) || !s.Off(Reveal) || !Open(path).Off(Reveal) {
		t.Errorf("err %v, in force %v", err, s.SwitchedOff())
	}
}

// A change waits for whoever is acting on the old state.
func TestHold(t *testing.T) {
	s := Open(filepath.Join(t.TempDir(), "s.json"))
	release := s.Hold()
	done := make(chan error)
	go func() { done <- s.Set(Always, false) }()
	select {
	case <-done:
		t.Fatal("changed while held")
	case <-time.After(100 * time.Millisecond):
	}
	if s.Off(Always) {
		t.Error("in force while held")
	}
	release()
	if err := <-done; err != nil || !s.Off(Always) {
		t.Errorf("err %v, off %v", err, s.Off(Always))
	}
}
