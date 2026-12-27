// Phoenix server — secrets management API.
//
// Usage:
//
//	phoenix-server [--config /data/config.json]
//	phoenix-server --init /data [--https]  (first-time setup)
//	phoenix-server --init /var/lib/phoenix --config /etc/phoenix/config.json
//	phoenix-server --reissue-cert --san <ip-or-host> [--san ...] --config /data/config.json
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/phoenixsec/phoenix/internal/acl"
	"github.com/phoenixsec/phoenix/internal/api"
	"github.com/phoenixsec/phoenix/internal/audit"
	"github.com/phoenixsec/phoenix/internal/ca"
	"github.com/phoenixsec/phoenix/internal/change"
	"github.com/phoenixsec/phoenix/internal/config"
	"github.com/phoenixsec/phoenix/internal/crypto"
	"github.com/phoenixsec/phoenix/internal/dashboard"
	"github.com/phoenixsec/phoenix/internal/fsutil"
	"github.com/phoenixsec/phoenix/internal/grant"
	"github.com/phoenixsec/phoenix/internal/machine"
	"github.com/phoenixsec/phoenix/internal/op"
	"github.com/phoenixsec/phoenix/internal/policy"
	"github.com/phoenixsec/phoenix/internal/recognize"
	"github.com/phoenixsec/phoenix/internal/session"
	"github.com/phoenixsec/phoenix/internal/settings"
	"github.com/phoenixsec/phoenix/internal/sshca"
	"github.com/phoenixsec/phoenix/internal/store"
	"github.com/phoenixsec/phoenix/internal/transport"
	"github.com/phoenixsec/phoenix/internal/version"
	"github.com/phoenixsec/phoenix/internal/webpush"
)

// sanList is a flag.Value that collects multiple --san values.
type sanList []string

func (s *sanList) String() string { return strings.Join(*s, ",") }
func (s *sanList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func main() {
	configPath := flag.String("config", "", "Path to config file (default: /data/config.json). With --init: where to write the new config (default: <init dir>/config.json)")
	initDir := flag.String("init", "", "Initialize a new Phoenix data directory")
	initHTTPS := flag.Bool("https", false, "With --init: turn on the HTTPS address (0.0.0.0:9443) in the new config")
	showVersion := flag.Bool("version", false, "Print version and exit")
	passphraseStdin := flag.Bool("passphrase-stdin", false, "Read master key passphrase from stdin")
	flag.String("passphrase", "", "Removed: use --passphrase-stdin or PHOENIX_MASTER_PASSPHRASE")
	protectKey := flag.Bool("protect-key", false, "Add, change, or remove passphrase on existing master key")
	hashPassword := flag.Bool("hash-password", false, "Generate a bcrypt hash for dashboard password_hash config")
	checkConfig := flag.Bool("check-config", false, "Check the config, required data files, policy and HTTPS certificate, then exit without starting")
	printListen := flag.Bool("print-listen", false, "Print server.listen from the config, as the server reads it, then exit (for install scripts)")
	reissueCert := flag.Bool("reissue-cert", false, "Re-issue the server TLS certificate with new SANs")
	passkeyCode := flag.Bool("passkey-code", false, "Print a one-time code for adding a dashboard passkey (as root or the server's own account), then exit")
	var sans sanList
	flag.Var(&sans, "san", "Subject Alternative Name for --reissue-cert (repeatable: IPs and hostnames)")
	flag.Parse()

	if flagSet("passphrase") {
		fmt.Fprintln(os.Stderr, "phoenix-server --passphrase was removed: a passphrase on the command line is visible to every user in the process list and lands in shell history. "+
			"Pipe it in with --passphrase-stdin, or set PHOENIX_MASTER_PASSPHRASE.")
		os.Exit(2)
	}

	// A variable that was not set, and not the same as leaving --config out.
	if flagSet("config") && *configPath == "" {
		fmt.Fprintln(os.Stderr, "phoenix-server --config is empty: give it a path, or leave it out for PHOENIX_CONFIG or /data/config.json.")
		os.Exit(2)
	}

	if *initHTTPS && *initDir == "" {
		fmt.Fprintln(os.Stderr, "phoenix-server --https only works together with --init; for an existing install set https_listener.enabled to true in its config.")
		os.Exit(2)
	}

	if *showVersion {
		fmt.Printf("phoenix-server %s\n", version.Version)
		return
	}

	if *hashPassword {
		if err := runHashPassword(); err != nil {
			log.Fatalf("hash-password failed: %v", err)
		}
		return
	}

	if *passkeyCode {
		cfg, err := loadConfig(*configPath)
		if err != nil {
			log.Fatalf("loading config: %v", err)
		}
		if err := runPasskeyCode(cfg); err != nil {
			fmt.Fprintf(os.Stderr, "phoenix-server --passkey-code: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if *reissueCert {
		if len(sans) == 0 {
			log.Fatal("--reissue-cert requires at least one --san value")
		}
		cfg, err := loadConfig(*configPath)
		if err != nil {
			log.Fatalf("loading config: %v", err)
		}
		if err := runReissueCert(cfg, sans); err != nil {
			log.Fatalf("reissue-cert failed: %v", err)
		}
		return
	}

	if *initDir != "" {
		// Checked before any question is asked; runInit checks again.
		if err := refuseExisting(*initDir, *configPath); err != nil {
			log.Fatalf("init failed: %v", err)
		}
		passphrase, err := initPassphrase(*passphraseStdin)
		if err != nil {
			log.Fatalf("init failed: %v", err)
		}
		password, generated, err := initDashboardPassword()
		if err != nil {
			log.Fatalf("init failed: %v", err)
		}
		opts := initOptions{Passphrase: passphrase, DashboardPassword: password, ShowPassword: generated, HTTPS: *initHTTPS, Reveal: initReveal(), PasskeyOrigin: initPasskeyOrigin(), ConfigPath: *configPath,
			Service: os.Getenv("PHOENIX_INIT_SERVICE")}
		if err := runInit(*initDir, opts); err != nil {
			log.Fatalf("init failed: %v", err)
		}
		return
	}

	if *protectKey {
		cfg, err := loadConfig(*configPath)
		if err != nil {
			log.Fatalf("loading config: %v", err)
		}
		if err := runProtectKey(cfg.Store.MasterKey); err != nil {
			log.Fatalf("protect-key failed: %v", err)
		}
		return
	}

	if *printListen {
		listen, err := listenAddress(*configPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "reading the config: %v\n", err)
			os.Exit(1)
		}
		fmt.Println(listen)
		return
	}

	if *checkConfig {
		if err := runCheckConfig(resolveConfigPath(*configPath)); err != nil {
			fmt.Fprintf(os.Stderr, "config check failed: %v\n", err)
			os.Exit(1)
		}
		return
	}

	// Load config
	cfg, err := loadConfig(*configPath)
	if err != nil {
		log.Fatalf("loading config: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		log.Fatalf("invalid config: %v", err)
	}
	// Load the optional HTTPS certificate before anything else starts: a bad
	// path or mismatched key is a config error and stops startup, like any other.
	optionalHTTPS, err := loadHTTPSListener(cfg.HTTPSListener)
	if err != nil {
		log.Fatalf("invalid config: %v", err)
	}

	// Before anything is made, lock files included, where data is missing.
	there, err := refuseMissingData(cfg)
	if err != nil {
		log.Fatalf("not starting: %v", err)
	}

	// Before anything is opened: opening a data file can already write to it.
	locks, err := lockDataFiles(cfg, log.Printf)
	if err != nil {
		log.Fatalf("%v", err)
	}
	defer locks.release()

	// Initialize backend
	var backend store.SecretBackend
	// Session signing key derived from the master key, so role sessions
	// survive a restart. Stays nil without a master key (1Password backend):
	// sessions then get a random key and die at every restart.
	var sessionSigningKey []byte

	switch cfg.Backend() {
	case "1password":
		tokenEnv := cfg.OnePassword.ServiceAccountTokenEnv
		if tokenEnv == "" {
			tokenEnv = "OP_SERVICE_ACCOUNT_TOKEN"
		}
		opClient := op.New(tokenEnv)
		if err := opClient.Available(); err != nil {
			log.Fatalf("1Password backend: %v", err)
		}
		cacheTTL := 60 * time.Second // default
		if cfg.OnePassword.CacheTTL != "" {
			cacheTTL, _ = time.ParseDuration(cfg.OnePassword.CacheTTL) // validated above
		}
		backend = store.NewOPBackend(opClient, cfg.OnePassword.Vault, cacheTTL)
		log.Printf("  Backend: 1password (vault=%s, cache=%s)", cfg.OnePassword.Vault, cacheTTL)

	default: // "file"
		s, keyProvider, err := openFileStore(cfg, func() (string, error) { return crypto.ReadPassphrase(*passphraseStdin) })
		if err != nil {
			log.Fatalf("%v", err)
		}
		mk := keyProvider.MasterKey()
		sessionSigningKey, err = session.DeriveSigningKey(mk)
		crypto.ZeroBytes(mk)
		if err != nil {
			log.Fatalf("%v", err)
		}
		backend = store.NewFileBackend(s)
		log.Printf("  Backend: file (provider=%s)", keyProvider.Name())
	}

	// Initialize the ACL and the machine records
	a, machines, machinesRead, err := openAccess(cfg, there)
	if err != nil {
		log.Fatalf("%v", err)
	}
	if err := recheckData(cfg, machinesRead); err != nil { // before anything is written
		log.Fatalf("not starting: %v", err)
	}

	// Initialize audit logger
	al, err := audit.NewRotatingLogger(cfg.Audit.Path, cfg.AuditRotateBytes())
	if err != nil {
		log.Fatalf("initializing audit logger: %v", err)
	}
	defer al.Close()

	// Create API server
	srv := api.NewServer(backend, a, al, cfg.Audit.Path)
	srv.SetBearerEnabled(cfg.Auth.Bearer.Enabled)
	srv.SetMasterKeyPath(cfg.Store.MasterKey)
	srv.SetMasterKeyLock(locks.key)

	// Load attestation policy if configured
	var pe *policy.Engine
	if cfg.Policy.Path != "" {
		pe, err = policy.LoadFile(cfg.Policy.Path)
		if err != nil {
			log.Fatalf("loading attestation policy: %v", err)
		}
		// A request-only secret nobody may ask for could never be read.
		if err := pe.DeadEnds(cfg.AccessRequestsSettings().DenyPaths); err != nil {
			log.Fatalf("loading attestation policy: %v", err)
		}
		srv.SetPolicy(pe)
		log.Printf("  Policy: %s (%d rules)", cfg.Policy.Path, len(pe.Rules()))
	}

	// What the dashboard's Settings page switched off. It applies whether or not
	// the dashboard is on now.
	switches := settings.Open(cfg.SettingsStorePath())
	logSwitches(switches)
	shownConfig := realConfigPath(resolveConfigPath(*configPath))
	var devices *webpush.Service
	if cfg.WebPushAllowed() && locks.pushLocked {
		devices, err = webpush.Open(cfg.PushStorePath())
		if err != nil {
			log.Printf("WARNING: Web Push paused. Check the owner, permissions and contents of %s", cfg.PushStorePath())
		} else {
			defer devices.Close()
			srv.SetPush(devices)
		}
	}
	features := func() settings.List {
		return settings.FeaturesWithPush(cfg, switches, shownConfig, devices.Enabled(true), devices.Enabled(false))
	}
	srv.SetSettings(switches, features)
	srv.SetUseWithoutSeeing(cfg.Agents.UseWithoutSeeing)

	// Initialize session identity if enabled
	var sessionStore *session.Store
	if cfg.Session.Enabled {
		sessionTTL := session.DefaultTTL
		if cfg.Session.TTL != "" {
			sessionTTL, _ = time.ParseDuration(cfg.Session.TTL) // validated above
		}
		var err error
		sessionStore, err = session.OpenStore(session.Options{
			TTL:        sessionTTL,
			SigningKey: sessionSigningKey,
			Path:       cfg.SessionStorePath(),
			// Sessions of a removed or changed role end at restart.
			RoleFingerprints: cfg.RoleFingerprints(),
		})
		if err != nil {
			log.Fatalf("initializing session store: %v", err)
		}
		if err := srv.SetSessionStore(sessionStore); err != nil {
			// Ended in memory, and the ACL no longer has their credential.
			log.Printf("WARNING: sessions that ended at start are not saved as ended yet, will retry: %v", err)
		}
		srv.SetSessionRoles(cfg.Session.Roles)
		defer sessionStore.Stop()
		log.Printf("  Sessions: %s (roles=%d, ttl=%s, saved in %s, %d loaded)", onUnless(switches.Off(settings.Sessions)),
			len(cfg.Session.Roles), sessionTTL, cfg.SessionStorePath(), sessionStore.ActiveCount())
		if sessionSigningKey == nil {
			log.Printf("  WARNING: no master key (backend %s): role sessions use a random key and end at every restart; clients re-mint", cfg.Backend())
		}
	} else {
		log.Printf("  Sessions: disabled")
	}

	// Request-use grants. The store is always opened (it only creates
	// grants.json on the first change), so listing and revoking keep working
	// while the feature is disabled. A missing access_requests block = off.
	grantStore, err := openGrantStore(cfg, a, al)
	if err != nil {
		log.Fatalf("opening grant store: %v", err)
	}
	srv.SetMachineStore(machines) // grant cleanup checks the live socket mappings
	callerRules, err := openCallerRules(cfg)
	if err != nil {
		log.Fatal(err)
	}
	srv.SetCallerRules(callerRules)
	srv.SetGrantStore(grantStore)
	srv.SetAccessRequests(cfg.AccessRequestsSettings())
	grantCtx, stopGrants := context.WithCancel(context.Background())
	defer stopGrants()
	go grantStore.Run(grantCtx, 30*time.Second)
	go a.RetrySaves(grantCtx, 30*time.Second)
	// Live permission and rule changes: what waits for a person, and what
	// can be undone.
	changes, err := change.Open(cfg.ChangesStorePath())
	if err != nil {
		log.Fatalf("opening the change record: %v", err)
	}
	srv.SetChanges(changes, cfg.PermissionChanges)
	go changes.RetrySaves(grantCtx, 30*time.Second)
	if pe != nil {
		go pe.RetrySaves(grantCtx, 30*time.Second)
	}
	logChanges(cfg, switches, pe)
	logAccessRequests(cfg, a, switches, srv.AccessRequestSettings())
	logNotifyToken(cfg)
	// Machines that run the local service. Always on: where --init did not make
	// the file, adding the first machine does.
	go machines.Run(grantCtx, time.Minute)
	if cfg.SSHCAEnabled() {
		ca, created, err := sshca.LoadOrCreate(cfg.SSHCAKeyPath())
		switch {
		case fsutil.NoSpace(err):
			log.Printf("WARNING: SSH certificates are off until the next start: the disk is full and the new CA key could not be saved: %v", err)
		case err != nil:
			log.Fatalf("loading SSH CA key: %v", err)
		default:
			srv.SetSSHCA(ca, cfg.SSHCAHosts())
			log.Printf("SSH certificates: %s for %d host(s), new key=%v, CA %s", onUnless(switches.Off(settings.SSHLogins) || !srv.AccessRequestSettings().Enabled),
				len(cfg.SSHCA.Hosts), created, sshca.PublicKey(ca))
		}
	}

	// Initialize dashboard if enabled
	if cfg.Dashboard.Enabled {
		deps := dashboard.Deps{
			Sessions:        sessionStore,
			SessionRoles:    cfg.Session.Roles,
			AuditPath:       cfg.Audit.Path,
			Backend:         backend,
			ACL:             a,
			StartTime:       time.Now(),
			Audit:           al,
			Policy:          pe,
			Grants:          grantStore,
			Access:          srv,
			Changes:         srv,
			Machines:        machines,
			CallerRules:     callerRules,
			Notify:          srv,
			Push:            devices,
			PushDisabled:    !cfg.WebPushAllowed(),
			Settings:        switches,
			Features:        features,
			ConfigPath:      shownConfig,
			PasskeyPath:     cfg.PasskeyStorePath(),
			PasskeyCodePath: cfg.PasskeyCodePath(),
		}
		dash, err := dashboard.New(cfg.Dashboard, deps)
		if err != nil {
			log.Fatalf("initializing dashboard: %v", err)
		}
		srv.SetDashboard(dash)
		log.Printf("  Dashboard: enabled at /dashboard/")
		logReveal(cfg, switches, devices.Enabled(false))
	}

	log.Printf("Phoenix server starting on %s", cfg.Server.Listen)
	log.Printf("  ACL: %s (%d agents)", cfg.ACL.Path, len(a.ListAgents()))
	if rb := cfg.AuditRotateBytes(); rb > 0 {
		log.Printf("  Audit: %s (rotates at %d MB; archives are kept)", cfg.Audit.Path, rb>>20)
	} else {
		log.Printf("  Audit: %s (rotation off)", cfg.Audit.Path)
	}

	httpSrv := newHTTPServer(cfg.Server.Listen, srv, nil)

	if !transport.IsLoopbackListen(cfg.Server.Listen) {
		// Loud, never fatal: loopback plaintext is the supported default,
		// but a non-loopback bind puts bearer tokens and secret values on
		// the wire in cleartext. HTTPS is https_listener's job.
		log.Printf("\n%s", transport.ServerPlaintextWarning(cfg.Server.Listen, cfg.Dashboard.Enabled))
	}
	if err := serveListeners(httpSrv, optionalHTTPS, log.Printf); err != nil {
		log.Fatalf("server error: %v", err)
	}
}

// openFileStore loads the master key, asking passphrase for one if it is
// protected. Require the file at read time too, even after a long wait.
func openFileStore(cfg *config.Config, passphrase func() (string, error)) (s *store.Store, provider *crypto.FileKeyProvider, err error) {
	if p := cfg.Crypto.Provider; p != "file" && p != "" {
		return nil, nil, fmt.Errorf("unknown crypto provider: %q (supported: file)", p)
	}
	var pass string
	key, err := crypto.LoadMasterKey(cfg.Store.MasterKey)
	if err == crypto.ErrPassphraseRequired {
		if pass, err = passphrase(); err != nil {
			return nil, nil, fmt.Errorf("master key is passphrase-protected: %w", err)
		}
		if key, err = crypto.LoadMasterKeyWithPassphrase(cfg.Store.MasterKey, pass); err != nil {
			return nil, nil, fmt.Errorf("decrypting master key: %w", err)
		}
	} else if err != nil {
		return nil, nil, fmt.Errorf("loading master key: %w", err)
	}
	if provider, err = crypto.NewFileKeyProvider(key); err != nil {
		return nil, nil, fmt.Errorf("creating key provider: %w", err)
	}
	if pass != "" {
		provider.SetPassphrase(pass)
	}
	s, err = store.NewExisting(cfg.Store.Path, provider)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, missingStore(cfg.Store.Path, err)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("initializing store: %w", err)
	}
	return s, provider, nil
}

// openCallerRules opens the rules that recognize a caller by its program. No
// file is no rules, which lets nobody in.
func openCallerRules(cfg *config.Config) (*recognize.Store, error) {
	if err := cfg.ValidateCallerRulesPath(); err != nil {
		return nil, fmt.Errorf("opening caller rules: %w", err)
	}
	return recognize.Open(cfg.CallerRulesPath())
}

// openAccess opens the access list and the machine records, which must still be
// there if the first check saw them (there). read is false for records that are
// empty because there was no file.
func openAccess(cfg *config.Config, there dataThere) (a *acl.ACL, machines *machine.Store, read bool, err error) {
	if a, err = acl.NewExisting(cfg.ACL.Path); err != nil {
		return nil, nil, false, fmt.Errorf("initializing ACL: %w", err)
	}
	if err := cfg.ValidateMachineStorePath(); err != nil {
		return nil, nil, false, fmt.Errorf("opening machine store: %w", err)
	}
	machines, err = machine.Open(machine.Options{Path: cfg.MachineStorePath(), MustExist: true})
	read = true
	if !there.machines && errors.Is(err, os.ErrNotExist) {
		machines, err = machine.Open(machine.Options{Path: cfg.MachineStorePath()})
		read = false
	}
	if err != nil {
		return nil, nil, false, fmt.Errorf("opening machine store: %w", err)
	}
	return a, machines, read, nil
}

// recheckData checks for lost files and newly visible audit history before
// serving. A machines file that appeared after opening empty must be read too.
func recheckData(cfg *config.Config, machinesRead bool) error {
	if _, err := refuseMissingData(cfg); err != nil {
		return err
	}
	if !machinesRead && !missing(cfg.MachineStorePath()) {
		return fmt.Errorf("machines file: %s was not there when it was read and now is. Start again", cfg.MachineStorePath())
	}
	return nil
}

// resolveConfigPath picks the config file: --config, then $PHOENIX_CONFIG,
// then /data/config.json.
func resolveConfigPath(flagValue string) string {
	if flagValue != "" {
		return flagValue
	}
	if env := os.Getenv("PHOENIX_CONFIG"); env != "" {
		return env
	}
	return "/data/config.json"
}

// loadConfig reads the config file resolveConfigPath picks. One that was named,
// with --config or $PHOENIX_CONFIG, must exist. Only the usual path may be
// missing, which means the defaults.
func loadConfig(flagValue string) (*config.Config, error) {
	path, named := resolveConfigPath(flagValue), ""
	if flagValue != "" {
		named = "--config"
	} else if os.Getenv("PHOENIX_CONFIG") != "" {
		named = "PHOENIX_CONFIG"
	}
	if named == "" {
		return config.Load(path)
	}
	cfg, err := config.LoadExisting(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%s names %s, which does not exist. Check the path; for a new install run phoenix-server --init %s first", named, path, filepath.Dir(path))
	}
	return cfg, err
}

// realConfigPath is the full path of the config file pages tell the owner to
// edit. Links are followed first: "link/../x" is not always "x".
func realConfigPath(path string) string {
	// The working directory may be a link too, so it is put in front as is:
	// Abs and Join would remove a ".." before the link was followed.
	if wd, err := os.Getwd(); err == nil && !filepath.IsAbs(path) {
		path = wd + string(filepath.Separator) + path
	}
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	}
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	return path
}

// listenAddress is --print-listen: server.listen read the way the server
// reads it (Go's JSON rules, escapes and any key case, and its default), so
// scripts never parse the config themselves.
func listenAddress(configFlag string) (string, error) {
	cfg, err := loadConfig(configFlag)
	if err != nil {
		return "", err
	}
	return cfg.Server.Listen, nil
}

// runCheckConfig is --check-config: it runs the same checks startup does on
// the config, required data files, policy and HTTPS certificate,
// without opening the store or binding any port, so an operator can check a
// config (including one with removed settings) before deploying a new
// version. Every file is checked, so one run lists every problem.
func runCheckConfig(path string) error {
	cfg, err := config.LoadExisting(path)
	if err != nil {
		return err
	}
	var errs []error
	if err := cfg.Validate(); err != nil {
		errs = append(errs, err)
	}
	if cfg.Policy.Path != "" {
		pe, err := policy.LoadFile(cfg.Policy.Path)
		if err == nil {
			err = pe.DeadEnds(cfg.AccessRequestsSettings().DenyPaths)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("policy %s: %w", cfg.Policy.Path, err))
		} else {
			fmt.Printf("policy OK: %s (%d rules)\n", cfg.Policy.Path, len(pe.Rules()))
		}
	}
	there, err := refuseMissingData(cfg)
	if err != nil {
		errs = append(errs, err)
	}
	if there.acl {
		a, err := acl.NewExisting(cfg.ACL.Path)
		if err != nil {
			errs = append(errs, fmt.Errorf("acl %s: %w", cfg.ACL.Path, err))
		} else {
			fmt.Printf("acl OK: %s (%d agents)\n", cfg.ACL.Path, len(a.ListAgents()))
		}
	}
	if _, err := change.Open(cfg.ChangesStorePath()); err != nil {
		errs = append(errs, err)
	}
	if m, err := machine.Open(machine.Options{Path: cfg.MachineStorePath(), MustExist: there.machines}); err != nil {
		errs = append(errs, err)
	} else if list, _ := m.List(); len(list) > 0 {
		fmt.Printf("machines OK: %s (%d machines)\n", cfg.MachineStorePath(), len(list))
	}
	if _, err := openCallerRules(cfg); err != nil {
		errs = append(errs, err)
	}
	if _, err := loadHTTPSListener(cfg.HTTPSListener); err != nil {
		errs = append(errs, err)
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	fmt.Printf("config OK: %s\n", path)
	return nil
}

// flagSet reports whether the named flag was given on the command line, even
// with an empty value.
func flagSet(name string) bool {
	found := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}

// initPassphrase picks the passphrase that protects a new master key for
// --init: stdin with --passphrase-stdin, else PHOENIX_MASTER_PASSPHRASE.
// Neither means an unprotected key (add one later with --protect-key).
func initPassphrase(stdin bool) (string, error) {
	if !stdin && os.Getenv("PHOENIX_MASTER_PASSPHRASE") == "" {
		return "", nil
	}
	return crypto.ReadPassphrase(stdin)
}

// initOptions is what --init was asked for.
type initOptions struct {
	Passphrase        string // protects the master key; empty = unprotected
	DashboardPassword string // stored only as a bcrypt hash
	ShowPassword      bool   // print it once (it was generated)
	HTTPS             bool   // write https_listener switched on
	Reveal            bool   // let the dashboard show secret values
	PasskeyOrigin     string // the https address the dashboard is opened at; "" = no passkeys yet
	ConfigPath        string // where the config goes; empty = <dir>/config.json
	// Service is the systemd unit that will run this server, set by
	// scripts/install-server.sh (PHOENIX_INIT_SERVICE). The closing lines then
	// say it starts there, instead of how to start a server by hand: a second
	// server on the same files would be refused.
	Service string
}

// initConfigPath is where --init writes the config: configPath if given (the
// install script keeps it in /etc/phoenix, apart from the data), else
// config.json in the data directory.
func initConfigPath(dir, configPath string) string {
	if configPath != "" {
		return configPath
	}
	return filepath.Join(dir, "config.json")
}

// checkInitConfigPath refuses a --config given with --init that would land on
// a file --init makes (in the data directory only config.json is the
// config's), or whose folder does not exist: found out only after the key and
// token are made, a run again would refuse the half-made directory. The data
// directory itself may not exist yet; --init makes it. The final write never
// replaces a file either (writeNewConfig), whatever name reaches it.
func checkInitConfigPath(dir, configPath string) error {
	if configPath == "" {
		return nil
	}
	// "link/.." is not "." to the kernel, and the checks below would clean it
	// away: in the data directory's path as much as in the config's.
	for _, p := range []struct{ flag, path string }{{"--config", configPath}, {"--init", dir}} {
		for _, part := range strings.Split(filepath.ToSlash(p.path), "/") {
			if part == ".." {
				return fmt.Errorf("%s %s: give the path without \"..\"", p.flag, p.path)
			}
		}
	}
	parent, err := filepath.Abs(filepath.Dir(configPath))
	if err != nil {
		return err
	}
	data, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	same := parent == data
	if pfi, err := os.Stat(parent); err == nil && pfi.IsDir() {
		if dfi, err := os.Stat(dir); err == nil && os.SameFile(pfi, dfi) {
			same = true // a link or a second mount of the same folder
		}
	} else if !same {
		return fmt.Errorf("--config %s: its folder %s must exist first", configPath, parent)
	}
	if same && filepath.Base(configPath) != "config.json" {
		return fmt.Errorf("--config %s is in the data directory, where --init writes its own files; put the config elsewhere, or name it config.json", configPath)
	}
	return nil
}

// refuseExisting stops --init on a directory that already has any file it would
// write, or a store: a key, store, machine records, CA or config there is one
// nobody can make again. Lstat, so a link that leads nowhere counts. configPath
// is the --config given with --init, if any.
func refuseExisting(dir, configPath string) error {
	if err := checkInitConfigPath(dir, configPath); err != nil {
		return err
	}
	paths := []string{initConfigPath(dir, configPath)}
	// A new install must never inherit another owner's passkeys, waiting
	// one-time code, devices that would receive its notifications or switches.
	for _, name := range []string{"master.key", "store.json", "acl.json", "machines.json", "caller-rules.json", "policy.json", "changes.json", "config.json", "ca.crt", "ca.key", "server.crt", "server.key",
		"dashboard-passkeys.json", "dashboard-passkey-code.json", "dashboard-push.json", "dashboard-settings.json"} {
		paths = append(paths, filepath.Join(dir, name))
	}
	for _, path := range paths {
		if _, err := os.Lstat(path); err == nil {
			return fmt.Errorf("%s already exists — refusing to overwrite. --init is for a new directory; "+
				"to start over, move the old files away first", path)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// logChanges says at start how agents' permission and rule changes work.
func logChanges(cfg *config.Config, switches *settings.Store, pe *policy.Engine) {
	self := "ask (a person approves)"
	if cfg.PermissionChanges.SelfWidenLive() && !switches.Off(settings.SelfWidenLive) {
		self = "live"
	}
	live := "at once for admin on agents/policy"
	if switches.Off(settings.LiveChanges) {
		live = "every change waits for a person (switched on the Settings page)"
	}
	rules := "no policy file, so rules can't be changed live (set policy.path)"
	if pe != nil {
		rules = "saved to " + pe.Path()
	}
	log.Printf("  Changes: %s; an agent widening its own: %s; rules %s; record %s", live, self, rules, cfg.ChangesStorePath())
}

// runInit is --init: it fills dir with everything a first start needs (master
// key, admin token, CA and certificate, config with the dashboard on).
func runInit(dir string, opts initOptions) error {
	// First, so a password that cannot be used leaves nothing half made.
	passwordHash, err := hashDashboardPassword(opts.DashboardPassword)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("creating directory: %w", err)
	}

	// Two --init at once would both find the directory empty.
	lock, err := fsutil.Lock(filepath.Join(dir, "init"))
	switch {
	case err == nil:
		defer lock.Release()
	case errors.Is(err, fsutil.ErrLocked):
		return fmt.Errorf("another --init is running in %s", dir)
	default:
		log.Printf("WARNING: cannot lock %s: %v", dir, err)
	}

	if err := refuseExisting(dir, opts.ConfigPath); err != nil {
		return err
	}

	// Generate master key
	keyPath := filepath.Join(dir, "master.key")
	if opts.Passphrase != "" {
		key, err := crypto.GenerateKey()
		if err != nil {
			return fmt.Errorf("generating master key: %w", err)
		}
		if err := crypto.SaveProtectedMasterKey(keyPath, key, opts.Passphrase); err != nil {
			return fmt.Errorf("saving protected master key: %w", err)
		}
		fmt.Printf("Generated passphrase-protected master key: %s\n", keyPath)
	} else {
		_, err := crypto.GenerateAndSaveMasterKey(keyPath)
		if err != nil {
			return fmt.Errorf("generating master key: %w", err)
		}
		fmt.Printf("Generated master key: %s\n", keyPath)
	}

	// Generate admin token
	tokenBytes, err := crypto.GenerateKey()
	if err != nil {
		return err
	}
	adminToken := fmt.Sprintf("%x", tokenBytes)

	// Create initial ACL with admin agent
	aclPath := filepath.Join(dir, "acl.json")
	a, err := acl.New(aclPath)
	if err != nil {
		return fmt.Errorf("creating ACL: %w", err)
	}
	if err := a.AddAgent("admin", adminToken, []acl.Permission{
		{Path: "*", Actions: []acl.Action{acl.ActionAdmin}},
	}); err != nil {
		return fmt.Errorf("adding admin agent: %w", err)
	}
	// A person uses this one, so it may read values (use_without_seeing).
	person := "person"
	if _, err := a.SetLabels("admin", acl.LabelChange{Kind: &person}); err != nil {
		return fmt.Errorf("labelling admin agent: %w", err)
	}
	if err := a.Save(); err != nil {
		return fmt.Errorf("saving ACL: %w", err)
	}
	fmt.Printf("Created ACL: %s\n", aclPath)
	// The store and the machine records too: a missing one then means it was lost
	// (refuseMissingData).
	if err := store.CreateEmpty(filepath.Join(dir, "store.json")); err != nil {
		return fmt.Errorf("creating store: %w", err)
	}
	if err := machine.CreateEmpty(filepath.Join(dir, "machines.json")); err != nil {
		return fmt.Errorf("creating machines file: %w", err)
	}
	// An empty rule file, so rules for secrets can be changed live from the
	// first start (phoenix policy set).
	policyPath := config.NewInstallPolicyPath(dir)
	if err := fsutil.WriteFileAtomic(policyPath, []byte("{\n  \"attestation\": {}\n}\n"), 0600); err != nil {
		return fmt.Errorf("creating policy file: %w", err)
	}
	fmt.Printf("\n*** ADMIN TOKEN (save this — it won't be shown again): ***\n%s\n\n", adminToken)

	// Generate internal CA
	caCertPath := filepath.Join(dir, "ca.crt")
	caKeyPath := filepath.Join(dir, "ca.key")
	authority, err := ca.GenerateCA("Phoenix")
	if err != nil {
		return fmt.Errorf("generating CA: %w", err)
	}
	if err := authority.Save(caCertPath, caKeyPath); err != nil {
		return fmt.Errorf("saving CA: %w", err)
	}
	fmt.Printf("Generated CA certificate: %s\n", caCertPath)
	fmt.Printf("  Fingerprint: %s\n", authority.Fingerprint())

	// Generate server leaf certificate (for TLS server identity)
	serverCertPath := filepath.Join(dir, "server.crt")
	serverKeyPath := filepath.Join(dir, "server.key")
	serverBundle, err := authority.IssueServerCert([]string{"localhost", "127.0.0.1", "0.0.0.0"})
	if err != nil {
		return fmt.Errorf("generating server cert: %w", err)
	}
	if err := serverBundle.Save(serverCertPath, serverKeyPath, caCertPath); err != nil {
		return fmt.Errorf("saving server cert: %w", err)
	}
	fmt.Printf("Generated server certificate: %s\n", serverCertPath)

	// Write config with actual paths
	cfgPath := initConfigPath(dir, opts.ConfigPath)
	cfg := config.DefaultConfig()
	cfg.Store.Path = filepath.Join(dir, "store.json")
	cfg.Store.MasterKey = keyPath
	cfg.ACL.Path = aclPath
	cfg.Audit.Path = filepath.Join(dir, "audit.log")
	// Without --https this is written off: turning it on is one setting
	// ("enabled": true) once clients have ca.crt. --reissue-cert uses
	// ca_cert/ca_key.
	cfg.HTTPSListener = config.HTTPSListenerConfig{
		Enabled: opts.HTTPS,
		Listen:  "0.0.0.0:9443",
		Cert:    serverCertPath,
		Key:     serverKeyPath,
		CACert:  caCertPath,
		CAKey:   caKeyPath,
	}
	// New installs get request-use grants switched on (plan Q1); configs
	// written before this release have no block and stay off.
	cfg.AccessRequests = config.NewInstallAccessRequests()
	cfg.Policy.Path = policyPath
	cfg.PermissionChanges = config.NewInstallPermissionChanges()
	// On, so there is somebody who can answer those requests.
	cfg.Dashboard.Enabled = true
	cfg.Dashboard.PasswordHash = passwordHash
	cfg.Dashboard.Reveal = opts.Reveal
	cfg.Dashboard.PasskeyOrigin = opts.PasskeyOrigin
	pingOn := true // the default, written out so the owner sees the setting
	cfg.Dashboard.NotifyOnReveal = &pingOn
	// Agents use secrets without seeing them from the first start. On the
	// Settings page and not in the config, so it can be switched live; an
	// upgraded install has neither and stays as it was.
	if err := settings.Open(cfg.SettingsStorePath()).Set(settings.UseWithoutSeeing, true); err != nil {
		return fmt.Errorf("saving settings: %w", err)
	}

	cfgData, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling config: %w", err)
	}
	// Never over a file: --config may name one --init just made.
	if err := fsutil.WriteFileNew(cfgPath, cfgData, 0600); err != nil {
		return fmt.Errorf("writing config: %w", err)
	}
	fmt.Printf("Created config: %s\n", cfgPath)

	if opts.ShowPassword {
		fmt.Printf("\n*** DASHBOARD PASSWORD (save this — it won't be shown again): ***\n%s\n", opts.DashboardPassword)
	}

	restart := "restart"
	if opts.Service != "" {
		fmt.Printf("\nPhoenix initialized. It runs as the %s service; the installer starts it next.\n", opts.Service)
		restart = "run: sudo systemctl restart " + opts.Service
	} else {
		fmt.Println("\nPhoenix initialized. Start the server with:")
		fmt.Printf("  phoenix-server --config %s\n", cfgPath)
	}
	dashURL := "http://" + cfg.Server.Listen
	if opts.HTTPS {
		dashURL = "https://127.0.0.1:9443"
	}
	fmt.Printf("Then sign in at %s/dashboard/ to answer agents' requests.\n", dashURL)
	if opts.Reveal {
		fmt.Printf("The dashboard can show and copy secrets. To turn that off, set \"reveal\": false inside \"dashboard\" in %s.\n", cfgPath)
	} else {
		fmt.Printf("The dashboard can find and add secrets, not show them. To turn that on, set \"reveal\": true inside \"dashboard\" in %s and %s.\n", cfgPath, restart)
	}
	if opts.PasskeyOrigin != "" {
		fmt.Printf("Passkeys: open %s/dashboard/passkeys and add your first one with a one-time code from: phoenix-server --passkey-code --config %s (as root or the account Phoenix runs as).\n", opts.PasskeyOrigin, cfgPath)
	} else {
		fmt.Printf("Passkeys (fingerprint or face) are off: they need \"passkey_origin\" inside \"dashboard\" in %s, the https address you open the dashboard at. See docs/passkeys.md.\n", cfgPath)
	}
	fmt.Println("Keep the dashboard password and the admin token away from agents.")

	return nil
}

// runProtectKey adds, changes, or removes the passphrase on an existing master key.
// Requires an interactive TTY — passphrase removal is too dangerous for piped input.
func runProtectKey(keyPath string) error {
	if !crypto.IsTerminal() {
		return fmt.Errorf("--protect-key requires an interactive terminal (TTY)")
	}

	// What the prompts below are about; see replaceKeyFile.
	before, err := os.ReadFile(keyPath)
	if err != nil {
		return fmt.Errorf("loading master key: %w", err)
	}

	keyPath = fsutil.RealPath(keyPath) // replace the file, not a symlink to it

	// Load current key (with old passphrase if needed)
	key, err := crypto.LoadMasterKey(keyPath)
	if err == crypto.ErrPassphraseRequired {
		fmt.Fprintln(os.Stderr, "Current master key is passphrase-protected.")
		oldPass, ppErr := crypto.PromptPassphrase("Enter current passphrase: ")
		if ppErr != nil {
			return fmt.Errorf("reading current passphrase: %w", ppErr)
		}
		key, err = crypto.LoadMasterKeyWithPassphrase(keyPath, oldPass)
		if err != nil {
			return fmt.Errorf("decrypting with current passphrase: %w", err)
		}
	} else if err != nil {
		return fmt.Errorf("loading master key: %w", err)
	}

	// Prompt for new passphrase — empty means remove protection
	newPass, ppErr := crypto.PromptPassphraseAllowEmpty("Enter new passphrase (empty to remove protection): ")
	if ppErr != nil {
		return fmt.Errorf("reading new passphrase: %w", ppErr)
	}

	if newPass == "" {
		// Confirm removal
		confirm, cErr := crypto.PromptPassphraseAllowEmpty("Confirm passphrase removal — type REMOVE: ")
		if cErr != nil || confirm != "REMOVE" {
			return fmt.Errorf("aborted — passphrase not changed")
		}
		if err := replaceKeyFile(keyPath, before, func() error { return crypto.SaveMasterKeyAtomic(keyPath, key) }); err != nil {
			return fmt.Errorf("saving unprotected key: %w", err)
		}
		fmt.Println("Master key passphrase removed. Restart the server.")
	} else {
		if err := replaceKeyFile(keyPath, before, func() error { return crypto.SaveProtectedMasterKey(keyPath, key, newPass) }); err != nil {
			return fmt.Errorf("saving protected key: %w", err)
		}
		fmt.Println("Master key passphrase updated. Restart the server.")
	}

	return nil
}

// replaceKeyFile runs save unless the key file is no longer what it was when
// read. A running server may have rotated the key while a person was typing a
// passphrase; saving the old key over it would leave a store no key opens. The
// lock is the one rotate-master holds while it works.
func replaceKeyFile(keyPath string, before []byte, save func() error) error {
	lock, err := fsutil.Lock(keyPath)
	switch {
	case err == nil:
		defer lock.Release()
	case errors.Is(err, fsutil.ErrLocked):
		return fmt.Errorf("a key rotation is running, nothing was changed; run this again: %w", err)
	default:
		log.Printf("WARNING: cannot lock %s: %v", keyPath, err)
	}
	now, err := os.ReadFile(keyPath)
	if err != nil {
		return err
	}
	if !bytes.Equal(now, before) {
		return errors.New("the key file was changed by something else meanwhile (a key rotation?), nothing was changed; run this again")
	}
	return save()
}

// runHashPassword prompts for a password and prints its bcrypt hash.
// The hash can be pasted into config.json as dashboard.password_hash.
func runHashPassword() error {
	pass, err := crypto.PromptPassphrase("Enter dashboard password: ")
	if err != nil {
		return err
	}
	confirm, err := crypto.PromptPassphrase("Confirm dashboard password: ")
	if err != nil {
		return err
	}
	if pass != confirm {
		return fmt.Errorf("passwords do not match")
	}
	hash, err := hashDashboardPassword(pass)
	if err != nil {
		return err
	}
	fmt.Println(hash)
	return nil
}

// runReissueCert is --reissue-cert: it signs a new server certificate for
// https_listener with the internal CA, adding the given names (SANs).
func runReissueCert(cfg *config.Config, sans []string) error {
	hl := cfg.HTTPSListener
	if hl.CACert == "" || hl.CAKey == "" {
		return fmt.Errorf("config is missing https_listener.ca_cert and https_listener.ca_key (--init writes them; older configs had them under auth.mtls)")
	}
	if hl.Cert == "" || hl.Key == "" {
		return fmt.Errorf("config is missing https_listener.cert and https_listener.key paths")
	}

	if err := cfg.ValidateReissuePaths(); err != nil {
		return err
	}

	// Always include localhost and loopback
	allSANs := append([]string{"localhost", "127.0.0.1"}, sans...)

	authority, err := ca.LoadCA(hl.CACert, hl.CAKey)
	if err != nil {
		return fmt.Errorf("loading CA: %w", err)
	}

	bundle, err := authority.IssueServerCert(allSANs)
	if err != nil {
		return fmt.Errorf("issuing server cert: %w", err)
	}

	if err := bundle.Save(hl.Cert, hl.Key, hl.CACert); err != nil {
		return fmt.Errorf("saving server cert: %w", err)
	}

	fmt.Printf("Server certificate reissued: %s\n", hl.Cert)
	fmt.Printf("SANs: %s\n", strings.Join(allSANs, ", "))
	fmt.Println("Restart the server for the new certificate to take effect.")
	return nil
}

// openGrantStore opens grants.json (access_requests.store_path, default next
// to the ACL file).
func openGrantStore(cfg *config.Config, a *acl.ACL, al *audit.Logger) (*grant.Store, error) {
	// Checked again here (Validate already did) so no caller can open a
	// store that would overwrite or quarantine another Phoenix file.
	if err := cfg.ValidateGrantStorePath(); err != nil {
		return nil, err
	}
	set := cfg.AccessRequestsSettings()
	return grant.Open(grant.Options{
		Path:   set.StorePath,
		Audit:  api.NewGrantAuditSink(al),
		Always: api.NewAlwaysRules(a),
		AgentExists: func(name string) bool {
			_, err := a.GetAgent(name)
			return err == nil
		},
		TokenCurrent:    api.NewTokenCheck(a),
		RequestTTL:      set.RequestTTL,
		DefaultGrantTTL: set.DefaultGrantTTL,
		MaxGrantTTL:     set.MaxGrantTTL,
	})
}

// logAccessRequests prints the request-use status and the startup warnings
// from plan section 6 (unknown approver names; nobody able to approve), plus
// the notify hook summary. eff is what is in force, the Settings page's
// switches included.
func logAccessRequests(cfg *config.Config, a *acl.ACL, switches *settings.Store, eff config.AccessRequestsSettings) {
	if !cfg.AccessRequestsSettings().Enabled {
		log.Printf("  Access requests: disabled (grants file: %s)", eff.StorePath)
		return
	}
	state := "enabled"
	if switches.Off(settings.Requests) {
		state = "off on the Settings page"
	}
	set := eff
	log.Printf("  Access requests: %s (grants file: %s, approvers=%d, sealed=%v)",
		state, set.StorePath, len(set.Approvers), set.RequireSealed)
	for _, name := range cfg.AccessRequestsSettings().Approvers {
		if _, err := a.GetAgent(name); err != nil {
			log.Printf("WARNING: access_requests.approvers: %q is not an agent in the ACL", name)
		}
	}
	if set.NotifyURL != "" && switches.Off(settings.RequestAlerts) {
		log.Printf("  Access request notifications: off on the Settings page")
	} else if set.NotifyURL != "" {
		// Host only: an ntfy topic name in the path works like a password.
		host := "?"
		if u, err := url.Parse(set.NotifyURL); err == nil {
			host = u.Host
		}
		log.Printf("  Access request notifications: on (host %s, paths=%v, link=%v)",
			host, set.NotifyIncludePaths, set.NotifyDashboardURL != "")
	}
	if !cfg.Dashboard.Enabled && len(set.Approvers) == 0 {
		// Worded without "dashboard": e2e scenario 19 checks that the startup
		// log never mentions it when that UI is off.
		log.Printf("WARNING: access_requests is enabled but nobody can approve requests: access_requests.approvers is empty and the operator web UI is off")
	}
}

// logNotifyToken warns when the notify token would cross the network readable.
// Requests, secrets shown and changes on the Settings page all send it.
func logNotifyToken(cfg *config.Config) {
	set := cfg.AccessRequestsSettings()
	if (set.Enabled || cfg.Dashboard.Enabled) && set.NotifyTokenRef != "" && transport.IsPlaintextNonLoopbackURL(set.NotifyURL) {
		log.Printf("WARNING: access_requests.notify_url uses plain http:// with notify_token_ref set: the notify token crosses the network unencrypted; use https://")
	}
}

// onUnless is "enabled", or what the Settings page made of it.
func onUnless(off bool) string {
	if off {
		return "off on the Settings page"
	}
	return "enabled"
}

// logSwitches says at startup what the Settings page switched off, or that its
// file cannot be used.
func logSwitches(switches *settings.Store) {
	off, on := switches.SwitchedOff(), switches.SwitchedOn()
	if p := switches.Problem(); p != "" {
		log.Printf("WARNING: the settings file %s can't be used: %s. On the safe side until set again on the Settings page: off %v, on %v",
			switches.Path(), p, off, on)
		return
	}
	if len(off)+len(on) > 0 {
		log.Printf("  Settings: switched on the Settings page: off %v, on %v (%s)", off, on, switches.Path())
	}
}

// logReveal says at startup whether the dashboard may show secrets, and
// whether doing so pings the owner.
func logReveal(cfg *config.Config, switches *settings.Store, securityPush bool) {
	if !cfg.Dashboard.Reveal {
		log.Printf("  Dashboard: showing secrets is off (dashboard.reveal)")
		return
	}
	if switches.Off(settings.Reveal) || switches.Off(settings.FindSecrets) {
		log.Printf("  Dashboard: showing secrets is off (Settings page)")
		return
	}
	set := cfg.AccessRequestsSettings()
	ping := "pings the owner"
	switch {
	case switches.Off(settings.RevealAlerts):
		ping = "pings nobody (switched off on the Settings page)"
	case !cfg.Dashboard.NotifyOnRevealEnabled():
		ping = "pings nobody (dashboard.notify_on_reveal is off)"
	case set.NotifyURL == "" && !securityPush:
		ping = "pings nobody (access_requests.notify_url is not set)"
	}
	log.Printf("  Dashboard: showing secrets is ON; a secret shown or copied %s", ping)
}
