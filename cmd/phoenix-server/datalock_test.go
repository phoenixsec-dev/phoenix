package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/phoenixsec/phoenix/internal/acl"
	"github.com/phoenixsec/phoenix/internal/config"
	"github.com/phoenixsec/phoenix/internal/crypto"
	"github.com/phoenixsec/phoenix/internal/fsutil"
	"github.com/phoenixsec/phoenix/internal/store"
)

// needLocking skips a test where file locks do not work: the server then
// never removes leftover temp files.
func needLocking(t *testing.T) {
	t.Helper()
	l, err := fsutil.Lock(filepath.Join(t.TempDir(), "probe"))
	if err != nil {
		t.Skipf("no file locks here: %v", err)
	}
	l.Release()
}

// lockTestConfig is a config whose files all live in dir.
func lockTestConfig(dir string) *config.Config {
	cfg := config.DefaultConfig()
	cfg.Store.Path = filepath.Join(dir, "store.json")
	cfg.Store.MasterKey = filepath.Join(dir, "master.key")
	cfg.ACL.Path = filepath.Join(dir, "acl.json")
	cfg.Audit.Path = filepath.Join(dir, "audit.log")
	return cfg
}

// Why the lock exists: two servers on one store lose each other's secrets.
func TestTwoStoresOnOneFileLoseWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	key, _ := crypto.GenerateKey()
	a, err := store.New(path, key)
	if err != nil {
		t.Fatal(err)
	}
	b, err := store.New(path, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Set("ns/a", "fake", "x", "", nil); err != nil {
		t.Fatal(err)
	}
	if err := b.Set("ns/b", "fake", "x", "", nil); err != nil {
		t.Fatal(err)
	}
	c, err := store.New(path, key)
	if err != nil {
		t.Fatal(err)
	}
	if c.Count() != 1 {
		t.Skip("the store now merges writes; the lock may no longer be needed")
	}
}

// A second server is refused if it shares any file the first one rewrites,
// and can start once the first is gone.
func TestSecondServerOnSameFilesIsRefused(t *testing.T) {
	first := lockTestConfig(t.TempDir())
	held, err := lockDataFiles(first, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	shares := map[string]func(c *config.Config){
		"everything":                     func(c *config.Config) { *c = *first },
		"only the store":                 func(c *config.Config) { c.Store.Path = first.Store.Path },
		"only the ACL":                   func(c *config.Config) { c.ACL.Path = first.ACL.Path },
		"only the log":                   func(c *config.Config) { c.Audit.Path = first.Audit.Path },
		"a log only one of them rotates": func(c *config.Config) { c.Audit.Path, c.Audit.RotateMB = first.Audit.Path, -1 },
	}
	for name, share := range shares {
		second := lockTestConfig(t.TempDir())
		share(second)
		if _, err := lockDataFiles(second, t.Logf); err == nil || !strings.Contains(err.Error(), "in use by another") {
			t.Errorf("%s: %v, want a refusal", name, err)
		}
	}
	other, err := lockDataFiles(lockTestConfig(t.TempDir()), t.Logf)
	if err != nil {
		t.Errorf("own files: %v", err)
	} else {
		other.release()
	}
	held.release()
	if again, err := lockDataFiles(first, t.Logf); err != nil {
		t.Errorf("after the first server stopped: %v", err)
	} else {
		again.release()
	}
}

// Where no lock file can be made the server still starts, and says so.
func TestLockingUnavailableStillStarts(t *testing.T) {
	cfg := lockTestConfig("/proc/phoenix-cannot-write-here")
	var warned bool
	held, err := lockDataFiles(cfg, func(f string, _ ...any) { warned = warned || strings.HasPrefix(f, "WARNING") })
	if err != nil || !warned {
		t.Fatalf("err %v, warned %v", err, warned)
	}
	held.release()
}

// Appending to one log together keeps working as long as nobody rotates it,
// whichever server starts first.
func TestSharedLogWithoutRotation(t *testing.T) {
	a, b := lockTestConfig(t.TempDir()), lockTestConfig(t.TempDir())
	b.Audit.Path, a.Audit.RotateMB, b.Audit.RotateMB = a.Audit.Path, -1, -1
	for range 2 {
		x, err := lockDataFiles(a, t.Logf)
		if err != nil {
			t.Fatal(err)
		}
		y, err := lockDataFiles(b, t.Logf)
		if err != nil {
			t.Fatalf("sharing a log nobody rotates: %v", err)
		}
		x.release()
		a.Audit.RotateMB = 0 // now rotating, while b still appends
		if _, err := lockDataFiles(a, t.Logf); err == nil {
			t.Error("a rotating server started on a log in use")
		}
		a.Audit.RotateMB = -1
		y.release()
		a, b = b, a
	}
}

// Two servers may share a master key, but then neither may rotate it.
func TestSharedMasterKeyCannotBeRotated(t *testing.T) {
	a, b := lockTestConfig(t.TempDir()), lockTestConfig(t.TempDir())
	b.Store.MasterKey = a.Store.MasterKey
	x, err := lockDataFiles(a, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer x.release()
	y, err := lockDataFiles(b, t.Logf)
	if err != nil {
		t.Fatalf("sharing a key: %v", err)
	}
	if err := x.key.Exclusive(); err == nil {
		t.Error("the key could be rotated while another server uses it")
	}
	y.release()
	if err := x.key.Exclusive(); err != nil {
		t.Errorf("alone: %v", err)
	}
}

// Behind a symlink, a missing directory is a volume that is not mounted: it is
// not created.
func TestMissingVolumeIsNotCreated(t *testing.T) {
	dir := t.TempDir()
	cfg := lockTestConfig(filepath.Join(dir, "data"))
	volume := filepath.Join(dir, "volume")
	if err := errors.Join(os.Mkdir(filepath.Join(dir, "data"), 0700),
		os.Symlink(filepath.Join(volume, "store.json"), cfg.Store.Path), os.Symlink(filepath.Join(volume, "acl.json"), cfg.ACL.Path)); err != nil {
		t.Fatal(err)
	}
	locks, err := lockDataFiles(cfg, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer locks.release()
	key, _ := crypto.GenerateKey()
	st, err := store.New(cfg.Store.Path, key)
	if err != nil {
		t.Fatal(err)
	}
	a, err := acl.New(cfg.ACL.Path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Set("ns/a", "fake", "x", "", nil) == nil || a.AddAgent("worker", "fake", nil) == nil {
		t.Error("a write without its volume should fail")
	}
	if _, err := os.Stat(volume); !os.IsNotExist(err) {
		t.Errorf("the volume's directory was created: %v", err)
	}
}

// A server killed mid-write leaves "<file>.tmp-<n>"; the next start removes it
// for every data file and the store's rotation snapshot, one log line each,
// and nothing else. Those next to the master key may hold a key: they stay,
// with a warning.
func TestStartRemovesLeftoverTemps(t *testing.T) {
	needLocking(t)
	cfg := lockTestConfig(t.TempDir())
	cfg.Session.Enabled = true
	files := []string{cfg.Store.Path, cfg.ACL.Path, cfg.GrantStorePath(), cfg.MachineStorePath(),
		cfg.SettingsStorePath(), cfg.SessionStorePath(), cfg.Store.Path + ".pre-rotate"}
	var leftovers []string
	for _, f := range files {
		leftovers = append(leftovers, f+".tmp-123456")
	}
	kept := []string{cfg.Store.Path + ".tmp-notours", cfg.Store.MasterKey + ".tmp-9",
		cfg.Store.MasterKey + ".prev.new.tmp-9", cfg.Store.Path + ".emergency-key.tmp-9"}
	for _, f := range append(append([]string{}, leftovers...), kept...) {
		if err := os.WriteFile(f, []byte("fake"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var removed, warned []string
	held, err := lockDataFiles(cfg, func(f string, a ...any) {
		if strings.HasPrefix(f, "removed leftover") {
			removed = append(removed, a[0].(string))
		}
		if strings.Contains(f, "may hold a master key") {
			warned = append(warned, a[0].(string))
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer held.release()
	for _, f := range leftovers {
		if _, err := os.Lstat(f); !os.IsNotExist(err) {
			t.Errorf("%s still there: %v", f, err)
		}
	}
	for _, f := range kept {
		if _, err := os.Stat(f); err != nil {
			t.Errorf("%s removed: %v", f, err)
		}
	}
	slices.Sort(removed)
	slices.Sort(leftovers)
	if !slices.Equal(removed, leftovers) {
		t.Errorf("logged removals %v, want %v", removed, leftovers)
	}
	slices.Sort(warned)
	keyTemps := kept[1:]
	slices.Sort(keyTemps)
	if !slices.Equal(warned, keyTemps) {
		t.Errorf("warned about %v, want %v", warned, keyTemps)
	}
}

// A server refused by any lock removes nothing, not even next to files whose
// lock it got first: the other server may be writing them.
func TestRefusedServerKeepsTempInFlight(t *testing.T) {
	needLocking(t)
	first := lockTestConfig(t.TempDir())
	held, err := lockDataFiles(first, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer held.release()
	second := lockTestConfig(t.TempDir())
	second.Store.Path = first.Store.Path // locked after the ACL
	temps := []string{first.Store.Path + ".tmp-99", second.ACL.Path + ".tmp-99"}
	for _, f := range temps {
		if err := os.WriteFile(f, []byte("fake"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := lockDataFiles(second, t.Logf); err == nil {
		t.Fatal("second server started on the same store")
	}
	for _, f := range temps {
		if _, err := os.Stat(f); err != nil {
			t.Errorf("%s was removed: %v", f, err)
		}
	}
}

// --init writes under its own lock, not the data locks: while it runs in a
// folder, a server starting there leaves that folder's temp files alone.
func TestSweepWaitsForInit(t *testing.T) {
	needLocking(t)
	dir := t.TempDir()
	cfg := lockTestConfig(dir)
	initLock, err := fsutil.Lock(filepath.Join(dir, "init"))
	if err != nil {
		t.Fatal(err)
	}
	inFlight := cfg.ACL.Path + ".tmp-3"
	if err := os.WriteFile(inFlight, []byte("fake"), 0600); err != nil {
		t.Fatal(err)
	}
	held, err := lockDataFiles(cfg, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(inFlight); err != nil {
		t.Errorf("--init's temp file was removed: %v", err)
	}
	held.release()
	initLock.Release()
	held, err = lockDataFiles(cfg, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer held.release()
	if _, err := os.Lstat(inFlight); !os.IsNotExist(err) {
		t.Errorf("leftover still there once --init is done: %v", err)
	}
}

// Where --init never ran, the sweep makes no init.lock (that name may be one
// the config uses for a file still to come), and still removes leftovers.
func TestSweepMakesNoInitLock(t *testing.T) {
	needLocking(t)
	cfg := lockTestConfig(t.TempDir())
	leftover := cfg.ACL.Path + ".tmp-4"
	if err := os.WriteFile(leftover, []byte("fake"), 0600); err != nil {
		t.Fatal(err)
	}
	held, err := lockDataFiles(cfg, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer held.release()
	if _, err := os.Lstat(leftover); !os.IsNotExist(err) {
		t.Errorf("leftover still there: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(filepath.Dir(cfg.Store.Path), "init.lock")); !os.IsNotExist(err) {
		t.Errorf("init.lock was made: %v", err)
	}
}

// Behind a link, leftovers next to the real file go too. A .pre-rotate that
// is a link is not followed: it may lead to another server's store, which
// that server may be writing.
func TestSweepFollowsOnlyTheConfiguredLink(t *testing.T) {
	needLocking(t)
	data, volume, other := t.TempDir(), t.TempDir(), t.TempDir()
	cfg := lockTestConfig(data)
	if err := os.Symlink(filepath.Join(volume, "store.json"), cfg.Store.Path); err != nil {
		t.Skipf("no symlinks here: %v", err)
	}
	if err := os.Symlink(filepath.Join(other, "store.json"), filepath.Join(volume, "store.json.pre-rotate")); err != nil {
		t.Fatal(err)
	}
	leftover, othersTemp := filepath.Join(volume, "store.json.tmp-6"), filepath.Join(other, "store.json.tmp-6")
	for _, f := range []string{leftover, othersTemp} {
		if err := os.WriteFile(f, []byte("fake"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	held, err := lockDataFiles(cfg, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer held.release()
	if _, err := os.Lstat(leftover); !os.IsNotExist(err) {
		t.Errorf("leftover next to the real store still there: %v", err)
	}
	if _, err := os.Stat(othersTemp); err != nil {
		t.Errorf("another store's temp file removed: %v", err)
	}
}

// A file the config names stays, by whatever name the sweep finds it: the
// store's own target named like its temp file, and the target of a sessions
// file while sessions are off.
func TestSweepKeepsNamedFiles(t *testing.T) {
	needLocking(t)
	dir := t.TempDir()
	cfg := lockTestConfig(dir)
	cfg.Session.Enabled = false
	storeTarget, sessionsTarget := cfg.Store.Path+".tmp-7", cfg.ACL.Path+".tmp-8"
	for _, f := range []string{storeTarget, sessionsTarget} {
		if err := os.WriteFile(f, []byte("fake"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(storeTarget, cfg.Store.Path); err != nil {
		t.Skipf("no symlinks here: %v", err)
	}
	if err := os.Symlink(sessionsTarget, cfg.SessionStorePath()); err != nil {
		t.Fatal(err)
	}
	held, err := lockDataFiles(cfg, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer held.release()
	for _, f := range []string{storeTarget, sessionsTarget} {
		if _, err := os.Stat(f); err != nil {
			t.Errorf("%s removed: %v", f, err)
		}
	}
}

// With the 1Password backend the master key path is unused, yet a file there
// is still never swept.
func TestSweepKeepsUnusedKeyFile(t *testing.T) {
	needLocking(t)
	cfg := lockTestConfig(t.TempDir())
	cfg.Store.Backend = "1password"
	cfg.Store.MasterKey = cfg.ACL.Path + ".tmp-9"
	if err := os.WriteFile(cfg.Store.MasterKey, []byte("fake"), 0600); err != nil {
		t.Fatal(err)
	}
	held, err := lockDataFiles(cfg, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer held.release()
	if _, err := os.Stat(cfg.Store.MasterKey); err != nil {
		t.Errorf("unused key file removed: %v", err)
	}
}

// R4-1: a named path the server cannot check (a folder on its way it may not
// read) could be any temp-named file, so the sweep removes nothing. Through
// each setting, also those whose path Phoenix cleans when it cannot resolve
// the folder (the cleaned one leads elsewhere and is simply missing).
func TestSweepLeavesAllWhenANamedPathIsUnreadable(t *testing.T) {
	needLocking(t)
	if os.Geteuid() == 0 {
		t.Skip("root reads every folder")
	}
	for _, setting := range []string{"policy.path", "access_requests.store_path", "machines.path", "dashboard.settings_path"} {
		dir := t.TempDir()
		cfg := lockTestConfig(dir)
		live := cfg.ACL.Path + ".tmp-5"
		if err := os.WriteFile(live, []byte("fake"), 0600); err != nil {
			t.Fatal(err)
		}
		// locked/link leads to locked/x/y, so locked/link/../../.. is dir to
		// the kernel, but dir's parent once cleaned.
		locked := filepath.Join(dir, "locked")
		if err := os.MkdirAll(filepath.Join(locked, "x", "y"), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join("x", "y"), filepath.Join(locked, "link")); err != nil {
			t.Skipf("no symlinks here: %v", err)
		}
		p := filepath.Join(locked, "link") + "/../../../" + filepath.Base(live)
		switch setting {
		case "policy.path":
			cfg.Policy.Path = p
		case "access_requests.store_path":
			cfg.AccessRequests = &config.AccessRequestsConfig{StorePath: p}
		case "machines.path":
			cfg.Machines.Path = p
		case "dashboard.settings_path":
			cfg.Dashboard.SettingsPath = p
		}
		if err := os.Chmod(locked, 0); err != nil {
			t.Fatal(err)
		}
		held, err := lockDataFiles(cfg, t.Logf)
		if err != nil {
			t.Fatal(err)
		}
		held.release()
		os.Chmod(locked, 0700)
		if _, err := os.Stat(live); err != nil {
			t.Errorf("%s: a file the config names was removed: %v", setting, err)
		}
	}
}

// A named path the server can't check keeps every leftover, but a temp file
// next to the master key is still named in its warning: it may hold the only
// copy of a key.
func TestKeyTempWarnedWhenANamedPathIsUnreadable(t *testing.T) {
	needLocking(t)
	if os.Geteuid() == 0 {
		t.Skip("root reads every folder")
	}
	dir := t.TempDir()
	cfg := lockTestConfig(dir)
	keyTemp := cfg.Store.MasterKey + ".tmp-9"
	if err := os.WriteFile(keyTemp, []byte("fake"), 0600); err != nil {
		t.Fatal(err)
	}
	locked := filepath.Join(dir, "locked")
	if err := os.Mkdir(locked, 0700); err != nil {
		t.Fatal(err)
	}
	cfg.Policy.Path = filepath.Join(locked, "policy.json")
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(locked, 0700)
	warned := false
	held, err := lockDataFiles(cfg, func(f string, a ...any) {
		if strings.Contains(f, "may hold a master key") && a[0] == keyTemp {
			warned = true
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer held.release()
	if !warned {
		t.Error("the key's temp file got no warning")
	}
	if _, err := os.Stat(keyTemp); err != nil {
		t.Error(err)
	}
}

// The sweep's in-use test decides from one look: a match in it keeps the
// file even if the next look would only have been unsure, and the reverse.
func TestKeepCheckUsesOneLook(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(path)
	for name, looks := range map[string][]struct {
		files  []os.FileInfo
		unsure string
	}{
		"match, then unsure": {{[]os.FileInfo{fi}, ""}, {nil, "/locked/x"}},
		"unsure, then none":  {{nil, "/locked/x"}, {nil, ""}},
	} {
		n := 0
		keep := keepCheck(func() ([]os.FileInfo, string) { l := looks[n%2]; n++; return l.files, l.unsure }, t.Logf)
		if !keep(fi) {
			t.Errorf("%s: the file would be removed", name)
		}
	}
	keep := keepCheck(func() ([]os.FileInfo, string) { return nil, "" }, t.Logf)
	if keep(fi) {
		t.Error("an unnamed file is kept")
	}
}

// An override elsewhere names nothing next to the ACL: a key's temp file
// there with the same name is still warned about.
func TestOverrideNamesNothingNextToACL(t *testing.T) {
	needLocking(t)
	dir := t.TempDir()
	cfg := lockTestConfig(dir)
	keyTemp := cfg.Store.MasterKey + ".tmp-9"
	other := filepath.Join(t.TempDir(), filepath.Base(keyTemp))
	for _, f := range []string{keyTemp, other} {
		if err := os.WriteFile(f, []byte("fake"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	cfg.Machines.Path = other
	warned := false
	held, err := lockDataFiles(cfg, func(f string, a ...any) {
		if strings.Contains(f, "may hold a master key") && a[0] == keyTemp {
			warned = true
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer held.release()
	if !warned {
		t.Error("the key's temp file got no warning")
	}
}
