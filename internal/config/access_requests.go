package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/phoenixsec/phoenix/internal/ref"
)

// AccessRequestsConfig is the "access_requests" block: agents may ask a
// human for temporary use of exact secret paths (request-use grants).
// See docs/access-requests.md. Durations are strings like "15m".
type AccessRequestsConfig struct {
	Enabled          bool     `json:"enabled"`
	RequestTTL       string   `json:"request_ttl,omitempty"`       // how long a request waits for a human (default 1h)
	DefaultGrantTTL  string   `json:"default_grant_ttl,omitempty"` // grant length when the agent does not ask (default 1h)
	MaxGrantTTL      string   `json:"max_grant_ttl,omitempty"`     // ceiling for any grant (default 8h, at most 24h)
	GrantableActions []string `json:"grantable_actions,omitempty"` // must be ["read_value"] in this version
	// RequireSealed and BindSourceIP default to true when left out, so they
	// are pointers: a missing value and an explicit false must differ.
	RequireSealed *bool    `json:"require_sealed,omitempty"`
	BindSourceIP  *bool    `json:"bind_source_ip,omitempty"`
	Approvers     []string `json:"approvers"`  // ACL agent names allowed to approve over the API; empty = dashboard only
	DenyPaths     []string `json:"deny_paths"` // globs that can never be requested, e.g. "phoenix/**"
	// Notify hook: one POST per new request (see docs/access-requests.md).
	NotifyURL          string `json:"notify_url,omitempty"`           // e.g. an ntfy topic URL; empty = no notifications
	NotifyTokenRef     string `json:"notify_token_ref,omitempty"`     // phoenix:// ref resolved at send time, sent as a bearer token
	NotifyIncludePaths bool   `json:"notify_include_paths,omitempty"` // add the requested paths to the message (off by default)
	NotifyDashboardURL string `json:"notify_dashboard_url,omitempty"` // the dashboard's external base URL, for the link in the message
	StorePath          string `json:"store_path,omitempty"`           // empty = grants.json next to the ACL file
}

// AccessRequestsSettings is the parsed, defaulted form of the block that the
// server uses at runtime. A config without the block gives Enabled=false.
type AccessRequestsSettings struct {
	Enabled          bool
	RequestTTL       time.Duration
	DefaultGrantTTL  time.Duration
	MaxGrantTTL      time.Duration
	GrantableActions []string
	RequireSealed    bool
	BindSourceIP     bool
	Approvers        []string
	DenyPaths        []string
	StorePath        string

	NotifyURL          string
	NotifyTokenRef     string
	NotifyIncludePaths bool
	NotifyDashboardURL string
}

// Access-request defaults and limits (plan section 6).
const (
	DefaultAccessRequestTTL  = time.Hour
	DefaultAccessGrantTTL    = time.Hour
	DefaultAccessMaxGrantTTL = 8 * time.Hour
	maxAccessGrantTTLLimit   = 24 * time.Hour
	minAccessTTL             = time.Minute
	grantsFileName           = "grants.json"
)

// grantableNow is the only grantable action in this version.
var grantableNow = []string{"read_value"}

// NewInstallAccessRequests is the block written for new installs (--init and
// config.example.json): the feature is on with all defaults. Existing configs
// without the block stay off.
func NewInstallAccessRequests() *AccessRequestsConfig {
	t := true
	return &AccessRequestsConfig{
		Enabled:          true,
		RequestTTL:       "1h",
		DefaultGrantTTL:  "1h",
		MaxGrantTTL:      "8h",
		GrantableActions: []string{"read_value"},
		RequireSealed:    &t,
		BindSourceIP:     &t,
		Approvers:        []string{},
		DenyPaths:        []string{},
	}
}

// AccessRequestsSettings returns the parsed settings. Call Validate first;
// invalid durations here fall back to defaults.
func (c *Config) AccessRequestsSettings() AccessRequestsSettings {
	s := AccessRequestsSettings{
		RequestTTL:       DefaultAccessRequestTTL,
		DefaultGrantTTL:  DefaultAccessGrantTTL,
		MaxGrantTTL:      DefaultAccessMaxGrantTTL,
		GrantableActions: append([]string(nil), grantableNow...),
		RequireSealed:    true,
		BindSourceIP:     true,
		StorePath:        c.GrantStorePath(),
	}
	ar := c.AccessRequests
	if ar == nil {
		return s
	}
	s.Enabled = ar.Enabled
	s.RequestTTL = durationOr(ar.RequestTTL, s.RequestTTL)
	s.DefaultGrantTTL = durationOr(ar.DefaultGrantTTL, s.DefaultGrantTTL)
	s.MaxGrantTTL = durationOr(ar.MaxGrantTTL, s.MaxGrantTTL)
	if ar.RequireSealed != nil {
		s.RequireSealed = *ar.RequireSealed
	}
	if ar.BindSourceIP != nil {
		s.BindSourceIP = *ar.BindSourceIP
	}
	s.Approvers = append([]string(nil), ar.Approvers...)
	s.DenyPaths = append([]string(nil), ar.DenyPaths...)
	s.NotifyURL = ar.NotifyURL
	s.NotifyTokenRef = ar.NotifyTokenRef
	s.NotifyIncludePaths = ar.NotifyIncludePaths
	s.NotifyDashboardURL = ar.NotifyDashboardURL
	return s
}

// GrantStorePath is where grants.json lives: access_requests.store_path, or
// grants.json in the same directory as the ACL file.
//
// The result is canonical: absolute, with the directory's symlinks and ".."
// resolved the way the kernel resolves them. The server opens exactly this
// path and ValidateGrantStorePath checks exactly this path, so a spelling
// like "link/../x" cannot make the two disagree about which file it is.
func (c *Config) GrantStorePath() string {
	if c.AccessRequests != nil && c.AccessRequests.StorePath != "" {
		return parentResolved(c.AccessRequests.StorePath)
	}
	// rawDir, not filepath.Dir: Dir would clean "link/.." away before the
	// symlink is followed.
	return parentResolved(rawDir(c.ACL.Path) + "/" + grantsFileName)
}

func durationOr(s string, def time.Duration) time.Duration {
	if s == "" {
		return def
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return def
	}
	return d
}

// validateAccessRequests applies the load-time rules from plan section 6.
// A missing block is valid (feature off). Rules are checked even when
// enabled is false, so a block that is switched on later cannot be broken.
func (c *Config) validateAccessRequests() error {
	ar := c.AccessRequests
	if ar == nil {
		return nil
	}
	parse := func(field, v string, def time.Duration) (time.Duration, error) {
		if v == "" {
			return def, nil
		}
		d, err := time.ParseDuration(v)
		if err != nil {
			return 0, fmt.Errorf("access_requests.%s: invalid duration %q: %w", field, v, err)
		}
		return d, nil
	}
	reqTTL, err := parse("request_ttl", ar.RequestTTL, DefaultAccessRequestTTL)
	if err != nil {
		return err
	}
	defTTL, err := parse("default_grant_ttl", ar.DefaultGrantTTL, DefaultAccessGrantTTL)
	if err != nil {
		return err
	}
	maxTTL, err := parse("max_grant_ttl", ar.MaxGrantTTL, DefaultAccessMaxGrantTTL)
	if err != nil {
		return err
	}
	if reqTTL < minAccessTTL {
		return errors.New("access_requests.request_ttl must be at least 1m")
	}
	if defTTL < minAccessTTL || defTTL > maxTTL || maxTTL > maxAccessGrantTTLLimit {
		return errors.New("access_requests: need 1m <= default_grant_ttl <= max_grant_ttl <= 24h")
	}

	if len(ar.GrantableActions) > 0 {
		for _, a := range ar.GrantableActions {
			switch a {
			case "read_value":
			case "write":
				return errors.New("access_requests.grantable_actions: write grants are not supported yet; use [\"read_value\"]")
			case "list", "delete", "admin":
				return fmt.Errorf("access_requests.grantable_actions: %q can never be granted; use [\"read_value\"]", a)
			default:
				return fmt.Errorf("access_requests.grantable_actions: unknown action %q; use [\"read_value\"]", a)
			}
		}
		if len(ar.GrantableActions) != 1 {
			return errors.New("access_requests.grantable_actions must be exactly [\"read_value\"]")
		}
	}

	for _, p := range ar.DenyPaths {
		if err := ValidatePathGlob(p); err != nil {
			return fmt.Errorf("access_requests.deny_paths: %w", err)
		}
	}
	for _, name := range ar.Approvers {
		if strings.TrimSpace(name) == "" {
			return errors.New("access_requests.approvers: empty agent name")
		}
	}

	if ar.NotifyURL != "" {
		if err := checkHTTPURL(ar.NotifyURL); err != nil {
			return fmt.Errorf("access_requests.notify_url: %w", err)
		}
	}
	if ar.NotifyDashboardURL != "" {
		if err := checkHTTPURL(ar.NotifyDashboardURL); err != nil {
			return fmt.Errorf("access_requests.notify_dashboard_url: %w", err)
		}
	}
	if ar.NotifyTokenRef != "" {
		if _, err := ref.Parse(ar.NotifyTokenRef); err != nil {
			// No wrapped parse error: it would quote the value, and a token
			// pasted here by mistake would end up in the startup log.
			return errors.New("access_requests.notify_token_ref must be a phoenix:// reference such as phoenix://phoenix/ntfy-token")
		}
	}

	return nil
}

// checkHTTPURL accepts an absolute http(s) URL with a host and no
// user:password part (credentials belong in notify_token_ref, never in the
// config file), query or fragment.
func checkHTTPURL(raw string) error {
	// No message echoes the URL: it could hold a password or a private ntfy
	// topic, and this message ends up in the startup log.
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("not a valid URL")
	}
	if u.User != nil {
		return errors.New("the URL must not contain a user name or password; put a token in Phoenix and set notify_token_ref")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("the URL must start with https:// or http://")
	}
	if u.Host == "" {
		return errors.New("the URL has no host")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return errors.New("the URL must not contain a query (?) or fragment (#)")
	}
	return nil
}

// ValidateGrantStorePath checks that the EFFECTIVE grants file (store_path,
// or the default grants.json next to the ACL file) and its temp files are
// not the same file as another Phoenix file or one of its temp files. It
// runs whether or not the access_requests block exists, because the server
// always opens the grant store; without it an install whose secrets file or
// ACL happens to be grants.json would have it overwritten or quarantined.
// Paths are compared absolute and with symlinks resolved, so "data/x" vs
// "/srv/data/x" or a symlinked directory cannot slip past. It only reads
// the filesystem.
func (c *Config) ValidateGrantStorePath() error {
	return c.validateOwnFile(c.GrantStorePath(), "access_requests", "the grants file",
		"set access_requests.store_path to a regular file path",
		"set access_requests.store_path to a separate file such as %q", "phoenix-grants.json")
}

// ValidateSessionStorePath is ValidateGrantStorePath for role-sessions.json
// (always next to the ACL file): a secrets file, ACL, master key or grants
// file at that path would be overwritten by the first session mint.
func (c *Config) ValidateSessionStorePath() error {
	return c.validateOwnFile(c.SessionStorePath(), "session", "the role sessions file",
		"remove the symlink; role-sessions.json next to the ACL file is reserved for sessions",
		"role-sessions.json next to the ACL file is reserved for sessions; rename that file, e.g. to %q", "phoenix-data.json",
		struct{ field, path string }{"access_requests grants file", c.GrantStorePath()})
}

// ValidateSettingsStorePath is ValidateGrantStorePath for the settings file,
// which the Settings page writes whole.
func (c *Config) ValidateSettingsStorePath() error {
	// Saving replaces the file. Something that is not a file (a pipe, a socket)
	// would be replaced too, and read as a damaged settings file until then.
	if fi, err := os.Lstat(c.SettingsStorePath()); err == nil && fi.Mode()&os.ModeSymlink == 0 && !fi.Mode().IsRegular() {
		return fmt.Errorf("dashboard: the settings file %q is not a regular file; set dashboard.settings_path to a file path", c.SettingsStorePath())
	}
	return c.validateOwnFile(c.SettingsStorePath(), "dashboard", "the settings file",
		"set dashboard.settings_path to a regular file path",
		"set dashboard.settings_path to a separate file such as %q", "phoenix-dashboard-settings.json",
		struct{ field, path string }{"access_requests grants file", c.GrantStorePath()},
		struct{ field, path string }{"role sessions file", c.SessionStorePath()},
		// Also while SSH is off: the key must be there when it is turned on again.
		struct{ field, path string }{"ssh_ca key", c.SSHCAKeyPath()})
}

// ValidateMachineStorePath is ValidateGrantStorePath for machines.json.
func (c *Config) ValidateMachineStorePath() error {
	return c.validateOwnFile(c.MachineStorePath(), "machines", "the machines file",
		"set machines.path to a regular file path",
		"set machines.path to a separate file such as %q", "phoenix-machines.json")
}

// ValidateCallerRulesPath is ValidateGrantStorePath for caller-rules.json.
func (c *Config) ValidateCallerRulesPath() error {
	return c.validateOwnFile(c.CallerRulesPath(), "machines", "the caller rules file",
		"put a real file in its place",
		"set machines.path to a file in another folder, such as %q", "phoenix-machines.json",
		struct{ field, path string }{"machines file", c.MachineStorePath()})
}

// validateOwnFile checks that file (a file the server writes by itself) is
// not a symlink and not the same file as another Phoenix file or one of its
// temp files. section and what name it in errors; symlinkHint and
// collideHint (with %q for a suggested name) say how to fix it. extra adds
// more files to protect.
func (c *Config) validateOwnFile(file, section, what, symlinkHint, collideHint, suggested string, extra ...struct{ field, path string }) error {
	// The file itself must not be a symlink: its target could be a
	// protected file's temp name, which no comparison of names would catch.
	if fi, err := os.Lstat(file); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s: %s %q is a symlink; %s", section, what, file, symlinkHint)
	}
	protected := append([]struct{ field, path string }{
		{"acl.path", c.ACL.Path},
		{"audit.path", c.Audit.Path},
		{"store.path", c.Store.Path},
		{"store.master_key", c.Store.MasterKey},
		{"policy.path", c.Policy.Path},
	}, extra...)
	for _, pr := range protected {
		if pr.path == "" {
			continue
		}
		// Two names per file: where it really lives (link target), and the
		// configured name in its resolved directory. Writers derive their
		// temp names ("<name>.tmp", "<name>.tmp-<random>") from the
		// configured name, so a symlinked file's temp sits next to the link.
		for _, p := range []string{fullyResolved(pr.path), parentResolved(pr.path)} {
			if file == p || strings.HasPrefix(file, p+".tmp") || strings.HasPrefix(p, file+".tmp") || sameFile(file, p) {
				return fmt.Errorf("%s: %s %q is the same file as %s %q (or one of its temp files); "+collideHint,
					section, what, file, pr.field, pr.path, filepath.Join(filepath.Dir(p), suggested))
			}
		}
	}
	return nil
}

// rawAbs makes p absolute WITHOUT cleaning it, so ".." after a symlink is
// still there for EvalSymlinks to resolve after following the link.
func rawAbs(p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	wd, err := os.Getwd()
	if err != nil {
		return p
	}
	return wd + string(filepath.Separator) + p
}

// rawDir is the directory part of p as written (everything before the last
// separator), without cleaning.
func rawDir(p string) string {
	p = rawAbs(p)
	i := strings.LastIndex(p, string(filepath.Separator))
	if i <= 0 {
		return string(filepath.Separator)
	}
	return p[:i]
}

// parentResolved returns p with its directory resolved (symlinks and "..",
// kernel order) and the final name kept as written. When the directory does
// not exist yet it falls back to the cleaned absolute path.
//
// It never calls fullyResolved, so the two helpers cannot loop.
func parentResolved(p string) string {
	base := filepath.Base(p)
	if base == "." || base == ".." || base == string(filepath.Separator) ||
		strings.HasSuffix(p, string(filepath.Separator)) {
		// No plain final name to keep: resolve the whole path if it exists,
		// else fall back to the cleaned absolute path.
		if real, err := filepath.EvalSymlinks(rawAbs(p)); err == nil {
			if abs, err := filepath.Abs(real); err == nil {
				return abs
			}
		}
		return filepath.Clean(rawAbs(p))
	}
	if dir, err := filepath.EvalSymlinks(rawDir(p)); err == nil {
		if abs, err := filepath.Abs(dir); err == nil {
			return filepath.Join(abs, base)
		}
	}
	return filepath.Clean(rawAbs(p))
}

// fullyResolved returns the file p really names (final symlink followed
// too). When p does not exist it falls back to parentResolved.
func fullyResolved(p string) string {
	if real, err := filepath.EvalSymlinks(rawAbs(p)); err == nil {
		if abs, err := filepath.Abs(real); err == nil {
			return abs
		}
	}
	return parentResolved(p)
}

// sameFile catches hard links and bind mounts that path comparison misses.
func sameFile(a, b string) bool {
	ia, err := os.Stat(a)
	if err != nil {
		return false
	}
	ib, err := os.Stat(b)
	return err == nil && os.SameFile(ia, ib)
}

// ValidatePathGlob checks a path pattern in the ACL / session namespace
// syntax: "*", "**", "prefix/*", "prefix/**", or an exact path. Wildcards
// anywhere else are rejected.
func ValidatePathGlob(p string) error {
	if strings.TrimSpace(p) == "" {
		return errors.New("empty pattern")
	}
	if p == "*" || p == "**" {
		return nil
	}
	// Strip at most ONE supported suffix; any wildcard left is an error
	// ("infra/*/**" would otherwise pass but match nothing at runtime).
	base := p
	if b, ok := strings.CutSuffix(p, "/**"); ok {
		base = b
	} else if b, ok := strings.CutSuffix(p, "/*"); ok {
		base = b
	}
	if base == "" || strings.HasPrefix(base, "/") || strings.ContainsAny(base, "*?[]{}") {
		return fmt.Errorf("invalid pattern %q (use an exact path, prefix/*, prefix/** or *)", p)
	}
	for _, r := range base {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("invalid pattern %q: control character", p)
		}
	}
	return nil
}
