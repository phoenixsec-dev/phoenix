package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/phoenixsec/phoenix/internal/acl"
	"github.com/phoenixsec/phoenix/internal/config"
	"github.com/phoenixsec/phoenix/internal/fsutil"
	"github.com/phoenixsec/phoenix/internal/settings"
)

// --passphrase was removed; --init takes the passphrase from the environment
// (or stdin), and no passphrase at all means an unprotected key.
func TestInitPassphraseFromEnv(t *testing.T) {
	t.Setenv("PHOENIX_MASTER_PASSPHRASE", "")
	if p, err := initPassphrase(false); err != nil || p != "" {
		t.Fatalf("no source: got %d characters, %v", len(p), err)
	}
	t.Setenv("PHOENIX_MASTER_PASSPHRASE", "from-env")
	if p, err := initPassphrase(false); err != nil || p != "from-env" {
		t.Fatalf("env: wrong passphrase, %v", err)
	}
}

// A fresh install must be able to approve: --init leaves a config that starts
// as is, with the dashboard on and only a hash of its password on disk.
func TestInitTurnsDashboardOn(t *testing.T) {
	const password = "synthetic-dash-password"
	// runInit prints the admin token; keep it out of the test output.
	devNull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer devNull.Close()
	stdout := os.Stdout
	os.Stdout = devNull
	defer func() { os.Stdout = stdout }()
	for _, https := range []bool{false, true} {
		dir := filepath.Join(t.TempDir(), "data")
		origin := ""
		if https {
			origin = "https://phoenix.example.com"
		}
		if err := runInit(dir, initOptions{DashboardPassword: password, HTTPS: https, Reveal: https, PasskeyOrigin: origin}); err != nil {
			t.Fatal(err)
		}
		cfg, err := config.Load(filepath.Join(dir, "config.json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("new config does not validate: %v", err)
		}
		if !cfg.Dashboard.Enabled || bcrypt.CompareHashAndPassword([]byte(cfg.Dashboard.PasswordHash), []byte(password)) != nil {
			t.Fatal("the dashboard is off, or its hash does not match the password")
		}
		if !cfg.AccessRequestsSettings().Enabled || cfg.HTTPSListener.Enabled != https {
			t.Fatalf("access requests %v, https %v (want %v)", cfg.AccessRequestsSettings().Enabled, cfg.HTTPSListener.Enabled, https)
		}
		// Agents use secrets without seeing them, and it can be switched live.
		st := settings.Open(cfg.SettingsStorePath())
		if f, ok := settings.Features(cfg, st, "").Find(settings.UseWithoutSeeing); !ok || !f.On || st.Problem() != "" {
			t.Fatalf("use without seeing: %+v %q", f, st.Problem())
		}
		if a, err := acl.New(cfg.ACL.Path); err != nil || a.Identities()[0].Kind != "person" {
			t.Fatalf("the first admin is not recorded as a person (%v)", err)
		}
		if cfg.Dashboard.PasskeyOrigin != origin {
			t.Fatalf("passkey_origin %q, want %q", cfg.Dashboard.PasskeyOrigin, origin)
		}
		if cfg.Dashboard.Reveal != https || !cfg.Dashboard.NotifyOnRevealEnabled() {
			t.Fatalf("showing secrets %v (want %v), ping %v (want true)", cfg.Dashboard.Reveal, https, cfg.Dashboard.NotifyOnRevealEnabled())
		}
		files, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			data, err := os.ReadFile(filepath.Join(dir, f.Name()))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(data), password) {
				t.Fatalf("%s holds the dashboard password in plain text", f.Name())
			}
		}
		if err := runInit(dir, initOptions{DashboardPassword: password}); err == nil {
			t.Fatal("a second --init on the same directory was not refused")
		}
	}
}

// A password bcrypt cannot take must not leave a half-made directory, because
// the next --init would refuse it.
func TestInitBadPasswordCreatesNothing(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	if err := runInit(dir, initOptions{DashboardPassword: strings.Repeat("x", 73)}); err == nil {
		t.Fatal("a 73-byte password was accepted")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("the directory exists after a refused --init (%v)", err)
	}
}

func TestAskDashboardPassword(t *testing.T) {
	old := promptHidden
	defer func() { promptHidden = old }()
	ask := func(answers ...string) (string, bool, error) {
		promptHidden = func(string) (string, error) {
			a := answers[0]
			answers = answers[1:]
			return a, nil
		}
		return askDashboardPassword()
	}
	if p, generated, err := ask("long-enough-pw", "long-enough-pw"); err != nil || generated || p != "long-enough-pw" {
		t.Fatalf("chosen password: generated=%v, err=%v", generated, err)
	}
	if _, _, err := ask("long-enough-pw", "something-else"); err == nil {
		t.Fatal("two different answers were accepted")
	}
	if _, _, err := ask("short"); err == nil {
		t.Fatal("a short password was accepted")
	}
	if _, _, err := ask("\U0001F525\U0001F525\U0001F525"); err == nil {
		t.Fatal("three characters of four bytes each were accepted")
	}
	p1, generated, err := ask("")
	if err != nil || !generated || len(p1) != 23 {
		t.Fatalf("empty answer: generated=%v, length %d, err=%v", generated, len(p1), err)
	}
	if p2, _, _ := ask(""); p1 == p2 {
		t.Fatal("two generated passwords are the same")
	}
}

// Only a clear yes lets the dashboard show secrets, and only at a terminal.
func TestAskReveal(t *testing.T) {
	for answer, want := range map[string]bool{"y\n": true, "YES\n": true, "yes": true, "\n": false, "": false, "n\n": false, "yep\n": false, "maybe\ny\n": false} {
		if got := askReveal(strings.NewReader(answer)); got != want {
			t.Errorf("%q: %v", answer, got)
		}
	}
	if initReveal() { // tests have no terminal
		t.Error("on without a terminal")
	}
}

// The passkey address is asked again until it is one passkeys can work at, or
// skipped with Enter.
func TestAskPasskeyOrigin(t *testing.T) {
	for answer, want := range map[string]string{
		"https://phoenix.example.com\n": "https://phoenix.example.com", "\n": "", "": "",
		"https://192.0.2.1\nhttps://phoenix.example.com\n":            "https://phoenix.example.com",
		"http://x\nhttp://y\nhttp://z\nhttps://phoenix.example.com\n": "",
	} {
		if got := askPasskeyOrigin(strings.NewReader(answer)); got != want {
			t.Errorf("%q: %q", answer, got)
		}
	}
	if initPasskeyOrigin() != "" { // tests have no terminal
		t.Error("an address without a terminal")
	}
}

// --init never replaces a file that is already there. A data directory whose
// master key lives elsewhere, or was lost, still holds a store, CA and config
// that nothing can make again.
func TestInitRefusesToReplaceAnything(t *testing.T) {
	for _, name := range []string{"master.key", "store.json", "acl.json", "config.json", "ca.crt", "ca.key", "server.crt", "server.key", "dashboard-passkeys.json", "dashboard-passkey-code.json", "dashboard-push.json", "dashboard-settings.json"} {
		for _, kind := range []string{"file", "dangling link"} {
			t.Run(name+" "+kind, func(t *testing.T) {
				dir := t.TempDir()
				path := filepath.Join(dir, name)
				var err error
				if kind == "file" {
					err = os.WriteFile(path, []byte("{}"), 0600)
				} else {
					err = os.Symlink(filepath.Join(dir, "elsewhere", "x"), path)
				}
				if err != nil {
					t.Fatal(err)
				}
				if err := quietInit(t, dir); err == nil || !strings.Contains(err.Error(), name) {
					t.Errorf("runInit = %v, want a refusal naming %s", err, name)
				}
				if ents, _ := os.ReadDir(dir); len(ents) != 2 {
					t.Errorf("init left %d files, want only the one that was there and its lock", len(ents))
				}
			})
		}
	}
}

// Two at once would both find the directory empty.
func TestInitRefusesWhileAnotherRuns(t *testing.T) {
	dir := t.TempDir()
	lock, err := fsutil.Lock(filepath.Join(dir, "init"))
	if err != nil {
		t.Fatal(err)
	}
	if err := quietInit(t, dir); err == nil || !strings.Contains(err.Error(), "another --init") {
		t.Errorf("runInit = %v, want a refusal", err)
	}
	lock.Release()
	if err := quietInit(t, dir); err != nil {
		t.Errorf("afterwards: %v", err)
	}
}

// A new directory, and one that holds unrelated files, both work.
func TestInitNextToOtherFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "README"), []byte("mine"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := quietInit(t, dir); err != nil {
		t.Fatal(err)
	}
	if err := runCheckConfig(filepath.Join(dir, "config.json")); err != nil {
		t.Errorf("the config --init wrote: %v", err)
	}
}

// --init --config writes the config there and nothing in the data directory
// by that name; a config already there stops it, as one in the directory does.
func TestInitConfigElsewhere(t *testing.T) {
	dir, etc := filepath.Join(t.TempDir(), "data"), t.TempDir()
	cfgPath := filepath.Join(etc, "config.json")
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	stdout := os.Stdout
	os.Stdout = null
	defer func() { os.Stdout = stdout }()
	opts := initOptions{DashboardPassword: "synthetic-dash-password", ConfigPath: cfgPath}
	if err := runInit(dir, opts); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "config.json")); !os.IsNotExist(err) {
		t.Errorf("a config.json in the data directory too: %v", err)
	}
	if err := runCheckConfig(cfgPath); err != nil {
		t.Errorf("the config --init wrote: %v", err)
	}
	fresh := filepath.Join(t.TempDir(), "data")
	if err := runInit(fresh, opts); err == nil || !strings.Contains(err.Error(), cfgPath) {
		t.Errorf("runInit over an existing config = %v, want a refusal naming it", err)
	}
	if _, err := os.Lstat(filepath.Join(fresh, "master.key")); !os.IsNotExist(err) {
		t.Errorf("the refused --init made a key: %v", err)
	}
}

// Under the installer the closing lines name the service, never a second
// server to start by hand.
func TestInitForService(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = w
	err = runInit(t.TempDir(), initOptions{DashboardPassword: "synthetic-dash-password", Service: "phoenix"})
	os.Stdout = stdout
	w.Close()
	if err != nil {
		t.Fatal(err)
	}
	out, _ := io.ReadAll(r)
	text := string(out)
	if strings.Contains(text, "Start the server with") || !strings.Contains(text, "runs as the phoenix service") ||
		!strings.Contains(text, "sudo systemctl restart phoenix") {
		t.Error("the closing lines do not point at the service")
	}
}

// A --config that would land on a file --init makes, or in a folder that is
// not there, is refused before any key is made.
func TestInitConfigPathRefused(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "data")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "alias")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	stdout := os.Stdout
	os.Stdout = null // a regression would print an admin token
	defer func() { os.Stdout = stdout }()
	for _, cfg := range []string{
		filepath.Join(dir, "master.key"),
		filepath.Join(dir, "audit.log"),
		filepath.Join(link, "acl.json"),
		filepath.Join(root, "missing", "config.json"),
	} {
		opts := initOptions{DashboardPassword: "synthetic-dash-password", ConfigPath: cfg}
		if err := runInit(dir, opts); err == nil {
			t.Errorf("--config %s was not refused", cfg)
		}
		if ents, _ := os.ReadDir(dir); len(ents) > 1 { // the init lock may be there
			t.Fatalf("--config %s: init made files before refusing", cfg)
		}
	}
	if err := checkInitConfigPath(dir, filepath.Join(dir, "config.json")); err != nil {
		t.Errorf("config.json in the data directory: %v", err)
	}
	// A data directory --init is about to make, with its config.json named: the
	// check main runs before any question must let it through.
	fresh := filepath.Join(root, "fresh")
	if err := refuseExisting(fresh, filepath.Join(fresh, "config.json")); err != nil {
		t.Errorf("--init NEW --config NEW/config.json: %v", err)
	}
	// ".." after a link leads elsewhere than it reads; built by hand, because
	// filepath.Join would clean it away before the check sees it.
	for _, c := range []struct{ dir, cfg, flag string }{
		{dir, link + "/../data/audit.log", "--config"},
		{link + "/../data", filepath.Join(root, "etc-config.json"), "--init"},
	} {
		err := refuseExisting(c.dir, c.cfg)
		if err == nil || !strings.HasPrefix(err.Error(), c.flag) || !strings.Contains(err.Error(), `give the path without ".."`) {
			t.Errorf("--init %s --config %s = %v, want %s refused for ..", c.dir, c.cfg, err, c.flag)
		}
	}
}

// quietInit is runInit without its output, which ends with an admin token.
func quietInit(t *testing.T, dir string) error {
	t.Helper()
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	stdout := os.Stdout
	os.Stdout = null
	defer func() { os.Stdout = stdout }()
	return runInit(dir, initOptions{DashboardPassword: "synthetic-dash-password"})
}

// Pages name the config file the server opened, also through "link/..".
func TestRealConfigPath(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(dir, "real", "config.json")
	for _, p := range []string{real, filepath.Join(dir, "config.json")} {
		if err := os.MkdirAll(filepath.Join(filepath.Dir(p), "sub"), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("{}"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(dir, "real", "sub"), filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if got := realConfigPath(dir + "/link/../config.json"); got != real {
		t.Errorf("got %s, want %s", got, real)
	}
	t.Chdir(filepath.Join(dir, "link"))
	t.Setenv("PWD", filepath.Join(dir, "link")) // as a shell that came in through the link
	if got := realConfigPath("../config.json"); got != real {
		t.Errorf("from a linked folder: got %s, want %s", got, real)
	}
	if got := realConfigPath("missing.json"); !filepath.IsAbs(got) {
		t.Errorf("missing file: %s is not a full path", got)
	}
}
