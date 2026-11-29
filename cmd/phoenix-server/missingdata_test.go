package main

import (
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/phoenixsec/phoenix/internal/acl"
	"github.com/phoenixsec/phoenix/internal/config"
	"github.com/phoenixsec/phoenix/internal/crypto"
	"github.com/phoenixsec/phoenix/internal/machine"
	"github.com/phoenixsec/phoenix/internal/store"
)

// missingData is refuseMissingData's error.
func missingData(cfg *config.Config) error {
	_, err := refuseMissingData(cfg)
	return err
}

// A new install has no store yet and starts. Where a store or an access list is
// gone, the server refuses, names the file and changes nothing.
func TestMissingDataIsRefused(t *testing.T) {
	line := func(action, status string) string {
		return `{"ts":"2026-01-02T03:04:05Z","agent":"admin","action":"` + action + `","path":"a/b","status":"` + status + `"}` + "\n"
	}
	unused := line("list", "allowed") + line("read_value", "denied") + line("session.mint.approved", "allowed") + line("create-agent", "allowed")
	gz := func(s string) string {
		var b strings.Builder
		zw := gzip.NewWriter(&b)
		zw.Write([]byte(s))
		zw.Close()
		return b.String()
	}
	const archive = "audit-20260102T030405.000Z.log"
	for name, c := range map[string]struct {
		files map[string]string
		want  string // file the refusal names; "" = it starts
	}{
		"new install":             {map[string]string{"acl.json": "{}"}, ""},
		"used, but no secret yet": {map[string]string{"acl.json": "{}", "audit.log": unused, archive: unused, archive + ".gz": gz(unused)}, ""},
		"everything there":        {map[string]string{"acl.json": "{}", "store.json": "{}", "audit.log": line("write", "allowed")}, ""},
		"no access list":          {map[string]string{"store.json": "{}"}, "acl.json"},
		"nothing at all":          {nil, "acl.json"},
		"store written":           {map[string]string{"acl.json": "{}", "audit.log": unused + line("write", "allowed") + unused}, "store.json"},
		"store read":              {map[string]string{"acl.json": "{}", "audit.log": line("resolve", "allowed")}, "store.json"},
		"only in an archive":      {map[string]string{"acl.json": "{}", "audit.log": unused, archive: line("write", "allowed")}, "store.json"},
		"only in a gzipped one":   {map[string]string{"acl.json": "{}", "audit.log": unused, archive + ".gz": gz(line("write", "allowed"))}, "store.json"},
		"half a line at the end":  {map[string]string{"acl.json": "{}", "audit.log": line("write", "allowed") + `{"ts":"2026`}, "store.json"},
		"machines there":          {map[string]string{"acl.json": "{}", "machines.json": "{}", "audit.log": line("machine.add", "allowed")}, ""},
		"machines, refused only":  {map[string]string{"acl.json": "{}", "audit.log": line("machine.auth", "denied") + line("machine.enroll", "denied")}, ""},
		"machine added":           {map[string]string{"acl.json": "{}", "audit.log": unused + line("machine.add", "allowed") + unused}, "machines.json"},
		"machine read, socket":    {map[string]string{"acl.json": "{}", "store.json": "{}", "audit.log": `{"action":"resolve","status":"allowed","attested":true}` + "\n"}, "machines.json"},
		"refused at a socket":     {map[string]string{"acl.json": "{}", archive + ".gz": gz(`{"action":"resolve","status":"denied","attested":true}` + "\n")}, "machines.json"},
		"read with a token":       {map[string]string{"acl.json": "{}", "store.json": "{}", "audit.log": `{"action":"resolve","status":"allowed","attested":false}` + "\n"}, ""},
		"machine in an archive":   {map[string]string{"acl.json": "{}", "audit.log": unused, archive + ".gz": gz(line("machine.allow", "allowed"))}, "machines.json"},
		"machines, archive bad":   {map[string]string{"acl.json": "{}", "store.json": "{}", archive + ".gz": "damaged"}, "machines.json"},
		"an archive is damaged":   {map[string]string{"acl.json": "{}", archive + ".gz": "damaged"}, "store.json"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			for f, content := range c.files {
				if err := os.WriteFile(filepath.Join(dir, f), []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			cfg := config.DefaultConfig()
			cfg.ACL.Path, cfg.Store.Path, cfg.Audit.Path = filepath.Join(dir, "acl.json"), filepath.Join(dir, "store.json"), filepath.Join(dir, "audit.log")
			err := missingData(cfg)
			if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), filepath.Join(dir, c.want)+" is not there")) {
				t.Errorf("got %v, want a refusal naming %q", err, c.want)
			}
			if now, _ := os.ReadDir(dir); len(now) != len(c.files) {
				t.Error("files were made")
			}
			// Machines are kept with every backend.
			machinesGone := c.want == "machines.json" || name == "an archive is damaged"
			cfg.Store.Backend = "1password"
			if err := missingData(cfg); (err != nil) != (c.want == "acl.json" || machinesGone) {
				t.Errorf("1password: %v", err)
			}
			cfg.Store.Backend = "file"
			// The refusal says how to go on with nothing on purpose.
			if c.want == "store.json" {
				if err := os.WriteFile(cfg.Store.Path, []byte(`{"version":1,"secrets":{},"namespaces":{}}`), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if machinesGone {
				if err := os.WriteFile(cfg.MachineStorePath(), []byte(`{"machines":{}}`), 0600); err != nil {
					t.Fatal(err)
				}
				if _, err := machine.Open(machine.Options{Path: cfg.MachineStorePath(), MustExist: true}); err != nil {
					t.Errorf("the empty machines file: %v", err)
				}
			}
			if err := missingData(cfg); err != nil && c.want != "acl.json" {
				t.Errorf("with empty files: %v", err)
			}
		})
	}
}

// Archives lie next to the real log, under its name, not next to a link to it.
func TestLostStoreSeenThroughLinkedLog(t *testing.T) {
	for _, gzipped := range []bool{false, true} {
		dir, logs := t.TempDir(), t.TempDir()
		archive, content := filepath.Join(logs, "phoenix-20260102T030405.000Z.log"), []byte(`{"action":"write","status":"allowed"}`+"\n")
		if gzipped {
			var b strings.Builder
			zw := gzip.NewWriter(&b)
			zw.Write(content)
			zw.Close()
			archive, content = archive+".gz", []byte(b.String())
		}
		cfg := config.DefaultConfig()
		cfg.ACL.Path, cfg.Store.Path, cfg.Audit.Path = filepath.Join(dir, "acl.json"), filepath.Join(dir, "store.json"), filepath.Join(dir, "audit.log")
		if err := errors.Join(os.WriteFile(cfg.ACL.Path, []byte("{}"), 0600), os.WriteFile(archive, content, 0600),
			os.WriteFile(filepath.Join(logs, "phoenix.log"), nil, 0600), os.Symlink(filepath.Join(logs, "phoenix.log"), cfg.Audit.Path)); err != nil {
			t.Fatal(err)
		}
		if err := missingData(cfg); err == nil || !strings.Contains(err.Error(), cfg.Store.Path+" is not there") {
			t.Errorf("gzipped %v: got %v, want a refusal", gzipped, err)
		}
	}
}

// --init makes the store and the machines file, so a new install starts whatever
// its log says, for example one that shares it with a server in use, and a lost
// one is noticed.
func TestInitMakesTheDataFiles(t *testing.T) {
	dir := t.TempDir()
	if err := quietInit(t, dir); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := crypto.LoadMasterKey(cfg.Store.MasterKey)
	if err != nil {
		t.Fatal(err)
	}
	if st, err := store.New(cfg.Store.Path, key); err != nil || st.Count() != 0 {
		t.Fatalf("the new store: %v", err)
	}
	if ms, err := machine.Open(machine.Options{Path: cfg.MachineStorePath(), MustExist: true}); err != nil {
		t.Fatalf("the new machines file: %v", err)
	} else if list, _ := ms.List(); len(list) != 0 {
		t.Error("the new machines file has machines")
	}
	if err := os.WriteFile(cfg.Audit.Path, []byte(`{"action":"write","status":"allowed"}`+"\n"+`{"action":"machine.add","status":"allowed"}`+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := missingData(cfg); err != nil {
		t.Errorf("shared log: %v", err)
	}
	for _, path := range []string{cfg.Store.Path, cfg.MachineStorePath()} {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := missingData(cfg); err == nil || !strings.Contains(err.Error(), path+" is not there") {
			t.Errorf("the lost %s was not noticed: %v", filepath.Base(path), err)
		}
	}
}

// A link to a volume that is not mounted counts as missing.
func TestMissingDataBehindLink(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.ACL.Path, cfg.Store.Path, cfg.Audit.Path = filepath.Join(dir, "acl.json"), filepath.Join(dir, "store.json"), filepath.Join(dir, "audit.log")
	if err := os.Symlink(filepath.Join(dir, "not-mounted", "acl.json"), cfg.ACL.Path); err != nil {
		t.Fatal(err)
	}
	if err := missingData(cfg); err == nil || !strings.Contains(err.Error(), cfg.ACL.Path) {
		t.Errorf("got %v", err)
	}
}

// A file that goes away after the check, here while the server waits for the
// passphrase, is refused when it is read, even if it is back right afterwards.
func TestDataGoneDuringPassphraseWait(t *testing.T) {
	for _, gone := range []string{"store.json", "acl.json", "machines.json"} {
		t.Run(gone, func(t *testing.T) {
			dir := t.TempDir()
			if err := quietInit(t, dir); err != nil {
				t.Fatal(err)
			}
			cfg, err := config.Load(filepath.Join(dir, "config.json"))
			if err != nil {
				t.Fatal(err)
			}
			key, err := crypto.LoadMasterKey(cfg.Store.MasterKey)
			if err != nil {
				t.Fatal(err)
			}
			const pass = "synthetic-passphrase"
			if err := crypto.SaveProtectedMasterKey(cfg.Store.MasterKey, key, pass); err != nil {
				t.Fatal(err)
			}
			st, _, _, err := openFileStore(cfg, true, func() (string, error) { return pass, nil })
			if err != nil {
				t.Fatal(err)
			}
			if err := st.Set("app/key", "synthetic-value", "admin", "", nil); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, gone)
			before, _ := os.ReadFile(path)

			// Startup's steps, in its order.
			there, err := refuseMissingData(cfg)
			if err != nil || !there.store || !there.machines {
				t.Fatalf("check: %v %v", there, err)
			}
			waited := false
			_, _, _, storeErr := openFileStore(cfg, there.store, func() (string, error) {
				waited = true
				return pass, os.Rename(path, path+".away")
			})
			_, aclErr := acl.NewExisting(cfg.ACL.Path)
			_, machinesErr := machine.Open(machine.Options{Path: cfg.MachineStorePath(), MustExist: there.machines})
			if err := os.Rename(path+".away", path); err != nil {
				t.Fatal(err)
			}
			if !waited {
				t.Fatal("no passphrase was asked for")
			}
			got := map[string]error{"store.json": storeErr, "acl.json": aclErr, "machines.json": machinesErr}
			for name, err := range got {
				if refused := errors.Is(err, os.ErrNotExist); refused != (name == gone) {
					t.Errorf("%s: %v, want it refused only if it was gone", name, err)
				}
			}
			if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
				t.Error("the file changed")
			}
		})
	}
}

// A store or machines file that was not there at the first check, with an audit
// log that had no line about one either, is checked again once everything is
// read: the log may have come back, here while the server waits for the
// passphrase, and say that there was one.
func TestAuditHistoryBackDuringPassphraseWait(t *testing.T) {
	const pass = "synthetic-passphrase"
	for _, c := range [][3]string{{"", "", ""}, {"audit.log", "write", "store.json"}, {"audit-20260102T030405.000Z.log", "write", "store.json"},
		{"audit.log", "machine.add", "machines.json"}, {"audit-20260102T030405.000Z.log", "machine.add", "machines.json"}} {
		history, action, gone := c[0], c[1], c[2]
		t.Run("back: "+history+" "+action, func(t *testing.T) {
			dir := t.TempDir()
			if err := quietInit(t, dir); err != nil {
				t.Fatal(err)
			}
			cfg, err := config.Load(filepath.Join(dir, "config.json"))
			if err != nil {
				t.Fatal(err)
			}
			key, err := crypto.LoadMasterKey(cfg.Store.MasterKey)
			if err != nil {
				t.Fatal(err)
			}
			if err := errors.Join(crypto.SaveProtectedMasterKey(cfg.Store.MasterKey, key, pass), os.Remove(cfg.Store.Path), os.Remove(cfg.MachineStorePath())); err != nil {
				t.Fatal(err)
			}

			// Startup's steps, in its order.
			there, err := refuseMissingData(cfg)
			if err != nil || there.store || there.machines {
				t.Fatalf("first check: %v %v", there, err)
			}
			_, _, storeRead, err := openFileStore(cfg, there.store, func() (string, error) {
				if history == "" {
					return pass, nil
				}
				return pass, os.WriteFile(filepath.Join(dir, history), []byte(`{"action":"`+action+`","status":"allowed"}`+"\n"), 0600)
			})
			if err != nil {
				t.Fatal(err)
			}
			_, _, machinesRead, err := openAccess(cfg, there)
			if err != nil || storeRead || machinesRead {
				t.Fatalf("opened: store read %v, machines read %v, %v", storeRead, machinesRead, err)
			}
			err = recheckData(cfg, dataThere{store: storeRead, machines: machinesRead})
			if gone == "" && err != nil || gone != "" && (err == nil || !strings.Contains(err.Error(), filepath.Join(dir, gone)+" is not there")) {
				t.Errorf("got %v, want a refusal naming %q", err, gone)
			}
		})
	}
}

// duringAuditScan runs change once, while the next check reads the audit log: one
// of its archives is a pipe that ends when change is done.
func duringAuditScan(t *testing.T, dir string, change func() error) {
	t.Helper()
	pipe := filepath.Join(dir, "audit-20260102T030405.000Z.log")
	if err := syscall.Mkfifo(pipe, 0600); err != nil {
		t.Skip(err)
	}
	go func() {
		f, err := os.OpenFile(pipe, os.O_WRONLY, 0) // waits for the reader
		if err != nil {
			t.Error(err)
			return
		}
		defer f.Close()
		if err := errors.Join(os.Remove(pipe), change()); err != nil {
			t.Error(err)
		}
	}()
}

// A missing file that comes back after it was opened as empty stops the start
// and is not touched, whatever the log says.
func TestFileBackAfterOpen(t *testing.T) {
	for _, back := range []string{"store.json", "machines.json"} {
		t.Run(back, func(t *testing.T) {
			dir := t.TempDir()
			if err := quietInit(t, dir); err != nil {
				t.Fatal(err)
			}
			cfg, err := config.Load(filepath.Join(dir, "config.json"))
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, back)
			if err := os.Rename(path, path+".away"); err != nil {
				t.Fatal(err)
			}

			// Startup's steps, in its order.
			there, err := refuseMissingData(cfg)
			if err != nil {
				t.Fatal(err)
			}
			var read dataThere
			if _, _, read.store, err = openFileStore(cfg, there.store, nil); err != nil {
				t.Fatal(err)
			}
			if _, _, read.machines, err = openAccess(cfg, there); err != nil {
				t.Fatal(err)
			}
			if err := recheckData(cfg, read); err != nil {
				t.Fatalf("still missing: %v", err)
			}
			restore := func() error { return os.Rename(path+".away", path) }
			duringAuditScan(t, dir, restore)
			for _, when := range []string{"back during the last check", "back before it"} {
				if err := recheckData(cfg, read); err == nil || !strings.Contains(err.Error(), path+" was not there") {
					t.Errorf("%s: %v, want a refusal naming it", when, err)
				}
			}
			// Started again, or back before it was read, it is read.
			if _, _, read.store, err = openFileStore(cfg, there.store, nil); err != nil {
				t.Fatal(err)
			}
			if _, _, read.machines, err = openAccess(cfg, there); err != nil {
				t.Fatal(err)
			}
			if err := recheckData(cfg, read); err != nil {
				t.Errorf("started again: %v", err)
			}
		})
	}
}
