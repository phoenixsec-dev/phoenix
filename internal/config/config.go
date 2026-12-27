// Package config loads and validates Phoenix server configuration.
package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/phoenixsec/phoenix/internal/removed"
)

// Config is the top-level server configuration.
type Config struct {
	Server        ServerConfig        `json:"server"`
	HTTPSListener HTTPSListenerConfig `json:"https_listener"`
	Store         StoreConfig         `json:"store"`
	Crypto        CryptoConfig        `json:"crypto"`
	Auth          AuthConfig          `json:"auth"`
	ACL           ACLFileConfig       `json:"acl"`
	Audit         AuditConfig         `json:"audit"`
	Policy        PolicyConfig        `json:"policy,omitempty"`
	OnePassword   OPConfig            `json:"onepassword,omitempty"`
	Session       SessionConfig       `json:"session,omitempty"`
	Dashboard     DashboardConfig     `json:"dashboard,omitempty"`
	// AccessRequests is nil when the block is missing, which means the
	// request-use feature is off (safe default for upgraded installs).
	AccessRequests *AccessRequestsConfig `json:"access_requests,omitempty"`
	// SSHCA is nil when the block is missing, which means SSH certificates are off.
	SSHCA *SSHCAConfig `json:"ssh_ca,omitempty"`
	// Machines is about machines that run Phoenix's local service.
	Machines MachinesConfig `json:"machines,omitzero"`
	// PermissionChanges is about agents changing permissions and policy rules
	// while the server runs (permission_changes.go).
	PermissionChanges PermissionChangesConfig `json:"permission_changes,omitzero"`
	// Agents is about what agent identities are handed.
	Agents AgentsConfig `json:"agents,omitzero"`

	// file is the path Load was given, "" if this was not loaded.
	file string
	// keys is what the file sets (keys.go).
	keys map[string]keyInfo
	raw  []byte // the file as read

	// removed lists the removed settings Load found in the file (removed.go);
	// Validate refuses to start while any are left.
	removed []string
}

// AgentsConfig is the "agents" block.
type AgentsConfig struct {
	// UseWithoutSeeing keeps secret values from being shown to agents: they use
	// them through phoenix exec, or ask a person for a one-time look. Off by
	// default, and then the Settings page can switch it on and off; --init
	// switches it on there. True here can't be switched off on that page.
	UseWithoutSeeing bool `json:"use_without_seeing,omitempty"`
}

// AuthConfig controls authentication methods. Bearer tokens are the only
// way to log in (sessions are minted with one), so bearer must stay on.
type AuthConfig struct {
	Bearer BearerAuthConfig `json:"bearer"`
}

// BearerAuthConfig controls bearer token authentication.
type BearerAuthConfig struct {
	Enabled bool `json:"enabled"`
}

// HTTPSListenerConfig is the one way to serve HTTPS. It adds an HTTPS
// endpoint next to the plain HTTP one at server.listen, which should stay on
// loopback. Cert and Key are the server certificate (--init writes one,
// signed by the internal CA). CACert and CAKey are that CA; only
// --reissue-cert uses them, to sign a new server certificate.
type HTTPSListenerConfig struct {
	Enabled bool   `json:"enabled"`
	Listen  string `json:"listen,omitempty"`
	Cert    string `json:"cert,omitempty"`
	Key     string `json:"key,omitempty"`
	CACert  string `json:"ca_cert,omitempty"`
	CAKey   string `json:"ca_key,omitempty"`
}

// Validate is called from Config.Validate, so a blank address or missing
// certificate path stops startup like any other config error. Only runtime
// failures (bind, serve) are contained so the primary keeps running.
func (c HTTPSListenerConfig) Validate() error {
	if !c.Enabled {
		return nil
	}
	if c.Listen == "" {
		return errors.New("https_listener.listen is required")
	}
	if c.Cert == "" || c.Key == "" {
		return errors.New("https_listener.cert and https_listener.key are required")
	}
	return nil
}

// CryptoConfig controls the key management provider.
type CryptoConfig struct {
	Provider string `json:"provider"` // "file" (default, only option in Phase 2 spike)
}

// ServerConfig controls the HTTP server.
type ServerConfig struct {
	Listen string `json:"listen"` // e.g., "127.0.0.1:9090" (loopback, default) or "0.0.0.0:9090" (all interfaces)
}

// StoreConfig controls the secret store.
type StoreConfig struct {
	Backend   string `json:"backend,omitempty"` // "file" (default), "1password"
	Path      string `json:"path"`              // Path to encrypted store file
	MasterKey string `json:"master_key"`        // Path to master key file
}

// ACLFileConfig points to the ACL definition file.
type ACLFileConfig struct {
	Path string `json:"path"` // Path to ACL JSON file
}

// AuditConfig controls audit logging.
type AuditConfig struct {
	Path string `json:"path"` // Path to audit log file
	// RotateMB: when the log passes this many MB it is renamed to a dated
	// archive next to it and a new file is started. Archives are never
	// deleted. 0 or unset = 50; negative = never rotate.
	RotateMB int `json:"rotate_mb,omitempty"`
}

// DefaultAuditRotateMB is the rotate size when audit.rotate_mb is unset.
const DefaultAuditRotateMB = 50

// AuditRotateBytes is the audit log rotate size in bytes (0 = never).
func (c *Config) AuditRotateBytes() int64 {
	switch {
	case c.Audit.RotateMB < 0:
		return 0
	case c.Audit.RotateMB == 0:
		return DefaultAuditRotateMB << 20
	default:
		return int64(c.Audit.RotateMB) << 20
	}
}

// PolicyConfig controls the optional attestation policy engine.
type PolicyConfig struct {
	Path string `json:"path,omitempty"` // Path to attestation policy JSON file
}

// OPConfig controls the optional 1Password backend (store.backend
// "1password"); it is used only when that backend is selected.
type OPConfig struct {
	Vault                  string `json:"vault,omitempty"`                     // 1Password vault name
	ServiceAccountTokenEnv string `json:"service_account_token_env,omitempty"` // env var name (default: OP_SERVICE_ACCOUNT_TOKEN)
	CacheTTL               string `json:"cache_ttl,omitempty"`                 // duration string, e.g. "60s" (default)
}

// SessionConfig controls the v1 session identity system.
type SessionConfig struct {
	Enabled bool                  `json:"enabled"`
	TTL     string                `json:"ttl,omitempty"` // default "1h"
	Roles   map[string]RoleConfig `json:"roles,omitempty"`
}

// sessionsFileName is the role sessions file, kept next to the ACL file.
const sessionsFileName = "role-sessions.json"

// SessionStorePath is where the server saves role sessions so they survive a
// restart: role-sessions.json in the same directory as the ACL file. The file
// holds session records only, never a token or key.
func (c *Config) SessionStorePath() string {
	return parentResolved(rawDir(c.ACL.Path) + "/" + sessionsFileName)
}

// MachinesConfig says where the machine records are kept.
type MachinesConfig struct {
	Path string `json:"path,omitempty"` // default: machines.json next to the ACL file
}

// machinesFileName is the machine records file.
const machinesFileName = "machines.json"

// MachineStorePath is where the machine records live: machines.path, or
// machines.json in the same directory as the ACL file. It holds hashes of
// machine keys, never a key.
func (c *Config) MachineStorePath() string {
	if c.Machines.Path != "" {
		return parentResolved(c.Machines.Path)
	}
	return parentResolved(rawDir(c.ACL.Path) + "/" + machinesFileName)
}

// callerRulesFileName is the file of the rules that recognize a caller by its
// program. It is always next to the machine records it belongs to.
const callerRulesFileName = "caller-rules.json"

// CallerRulesPath is where those rules live.
func (c *Config) CallerRulesPath() string {
	return parentResolved(rawDir(c.MachineStorePath()) + "/" + callerRulesFileName)
}

// RoleFingerprints returns a hash of each role's settings, keyed by role
// name. The session store saves them and, after a restart, drops sessions
// whose role was removed or changed, so a role change still takes effect at
// restart as it did when sessions lived only in memory.
func (c *Config) RoleFingerprints() map[string]string {
	out := make(map[string]string, len(c.Session.Roles))
	for name, role := range c.Session.Roles {
		b, _ := json.Marshal(role) // struct of strings, bools and slices: cannot fail
		h := sha256.Sum256(b)
		out[name] = hex.EncodeToString(h[:])
	}
	return out
}

// RoleConfig defines a named role that agents assume via session tokens.
type RoleConfig struct {
	Namespaces     []string `json:"namespaces"`
	Actions        []string `json:"actions,omitempty"` // default: ["list", "read_value"]
	BootstrapTrust []string `json:"bootstrap_trust"`   // allowed auth methods: "bearer", "local"
	RequireSealKey bool     `json:"require_seal_key"`  // must present seal pubkey at mint
	MaxTTL         string   `json:"max_ttl,omitempty"` // per-role session TTL override
}

// DashboardConfig controls the optional operator dashboard web UI.
type DashboardConfig struct {
	Enabled      bool   `json:"enabled"`
	PasswordHash string `json:"password_hash,omitempty"` // bcrypt hash (generate with: phoenix-server --hash-password)
	SessionTTL   string `json:"session_ttl,omitempty"`   // default "4h"
	// Reveal lets the dashboard show and copy secret values. Off until the
	// owner turns it on here: with it on, the password opens the store.
	Reveal bool `json:"reveal"`
	// WebPush allows explicit device enrollment. False stops all dispatch.
	WebPush *bool `json:"web_push,omitempty"`
	// NotifyOnReveal pings the owner when a value is shown or copied.
	// Default true.
	NotifyOnReveal *bool `json:"notify_on_reveal,omitempty"`
	// TrustedProxies are the reverse proxies (IPs or CIDRs) whose
	// X-Forwarded-For the dashboard believes. Unset = nobody: the address
	// shown is the one the connection comes from.
	TrustedProxies []string `json:"trusted_proxies,omitempty"`
	// SettingsPath is where the Settings page saves what it switched off.
	// Empty = dashboard-settings.json next to the ACL file.
	SettingsPath string `json:"settings_path,omitempty"`
	// PasskeyOrigin is the exact address people open the dashboard at, such
	// as "https://phoenix.example.com". Passkeys work only there: WebAuthn
	// ties each one to that host name. Empty = no passkeys (docs/passkeys.md).
	PasskeyOrigin string `json:"passkey_origin,omitempty"`
	// PasskeyPasswordFallback lets the password stand in for a passkey tap,
	// logged and pinged each time. Default true; the Settings page can switch
	// it off, never on past this.
	PasskeyPasswordFallback *bool `json:"passkey_password_fallback,omitempty"`
}

// PasskeyFallbackAllowed reports whether the config lets the password stand in
// for a passkey tap. On unless "passkey_password_fallback": false.
func (d DashboardConfig) PasskeyFallbackAllowed() bool {
	return d.PasskeyPasswordFallback == nil || *d.PasskeyPasswordFallback
}

// hexNumber is a host name part a browser reads as a number ("0x7f000001").
var hexNumber = regexp.MustCompile(`^0x[0-9a-f]*$`)

// passkeyHost is a host name as browsers write it in an origin.
var passkeyHost = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

// PasskeyOriginParts checks passkey_origin and returns it written the way a
// browser writes an origin, and the host name passkeys are tied to (the
// WebAuthn "relying party ID"). Both are "" when it is not set. Only https
// with a host name works, or plain http on localhost for trying it out:
// browsers refuse passkeys anywhere else.
func (d DashboardConfig) PasskeyOriginParts() (origin, host string, err error) {
	if d.PasskeyOrigin == "" {
		return "", "", nil
	}
	bad := func(why string) error {
		return fmt.Errorf("dashboard.passkey_origin: %s; it should look like https://phoenix.example.com", why)
	}
	u, perr := url.Parse(d.PasskeyOrigin)
	if perr != nil || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || u.ForceQuery {
		return "", "", bad("not an address of the form scheme://host[:port]")
	}
	host = strings.ToLower(u.Hostname())
	if strings.Contains(host, ":") { // "host:443:8443"; IPv6 is refused below anyway
		return "", "", bad("not an address of the form scheme://host[:port]")
	}
	port := u.Port()
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", "", bad("the port is not a number from 1 to 65535")
		}
		// Browsers leave the default port out of an origin, so must we.
		if (u.Scheme == "https" && n == 443) || (u.Scheme == "http" && n == 80) {
			port = ""
		} else {
			port = strconv.Itoa(n)
		}
	}
	// A browser writes a host name in plain ASCII and reads all-number
	// names ("127.1") as IP addresses, so only those spellings can match.
	labels := strings.Split(host, ".")
	switch {
	case net.ParseIP(host) != nil || strings.Trim(labels[len(labels)-1], "0123456789") == "" || hexNumber.MatchString(labels[len(labels)-1]):
		return "", "", bad("passkeys need a host name, not an IP address")
	case !passkeyHost.MatchString(host):
		return "", "", bad("the host name may have only a-z, 0-9, dots and dashes; write an international name in its xn-- form")
	case u.Scheme == "http" && host != "localhost":
		return "", "", bad("passkeys need https (plain http only on localhost)")
	case u.Scheme != "https" && u.Scheme != "http":
		return "", "", bad("passkeys need https")
	}
	origin = u.Scheme + "://" + host
	if port != "" {
		origin += ":" + port
	}
	return origin, host, nil
}

// NotifyOnRevealEnabled reports whether showing or copying a value pings the
// owner. On unless "notify_on_reveal": false.
func (d DashboardConfig) NotifyOnRevealEnabled() bool {
	return d.NotifyOnReveal == nil || *d.NotifyOnReveal
}

// TrustedProxyPrefixes parses trusted_proxies. It refuses "everyone" (/0),
// which would let any visitor choose the address Phoenix records for them.
func (c DashboardConfig) TrustedProxyPrefixes() ([]netip.Prefix, error) {
	var out []netip.Prefix
	for i, s := range c.TrustedProxies {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			var a netip.Addr
			if a, err = netip.ParseAddr(s); err == nil {
				a = a.Unmap().WithZone("")
				p = netip.PrefixFrom(a, a.BitLen())
			}
		}
		switch {
		case err != nil:
			// Not quoted: something pasted here by mistake must not reach the log.
			return nil, fmt.Errorf("dashboard.trusted_proxies: entry %d is not an IP address or CIDR", i+1)
		case p.Bits() == 0:
			return nil, fmt.Errorf("dashboard.trusted_proxies: %q trusts everyone; list your proxy's own address", s)
		case p.Addr().Is4In6():
			return nil, fmt.Errorf("dashboard.trusted_proxies: write %q as an IPv4 CIDR", s)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// validBootstrapMethods lists the allowed values for RoleConfig.BootstrapTrust.
var validBootstrapMethods = map[string]bool{
	"bearer": true,
	"local":  true,
}

// validSessionActions lists the allowed values for RoleConfig.Actions.
var validSessionActions = map[string]bool{
	"list":       true,
	"read_value": true,
	"write":      true,
	"delete":     true,
	"admin":      true,
}

// DefaultConfig returns a config with sensible defaults for /data volume mount.
func DefaultConfig() *Config {
	return &Config{
		Server: ServerConfig{
			Listen: "127.0.0.1:9090",
		},
		Store: StoreConfig{
			Path:      "/data/store.json",
			MasterKey: "/data/master.key",
		},
		Crypto: CryptoConfig{
			Provider: "file",
		},
		Auth: AuthConfig{
			Bearer: BearerAuthConfig{Enabled: true},
		},
		ACL: ACLFileConfig{
			Path: "/data/acl.json",
		},
		Audit: AuditConfig{
			Path: "/data/audit.log",
		},
		OnePassword: OPConfig{
			ServiceAccountTokenEnv: "OP_SERVICE_ACCOUNT_TOKEN",
		},
	}
}

// ExampleConfig returns a fuller reference config for config.example.json and
// other human-facing examples. Unlike DefaultConfig, it includes optional
// sections in disabled/sample form so operators can see the current surface
// area without having to cross-reference multiple docs.
func ExampleConfig() *Config {
	cfg := DefaultConfig()
	cfg.HTTPSListener = HTTPSListenerConfig{
		Listen: "127.0.0.1:9443",
		Cert:   "/data/server.crt",
		Key:    "/data/server.key",
		CACert: "/data/ca.crt",
		CAKey:  "/data/ca.key",
	}
	// Loopback plaintext is the supported default: loopback traffic never
	// reaches a NIC. Anything that crosses a wire uses https_listener; the
	// server starts either way, but warns loudly when server.listen is not
	// loopback, since bearer tokens and secret values would cross the
	// network in cleartext.
	cfg.Server.Listen = "127.0.0.1:9090"
	cfg.Store.Backend = "file"
	cfg.OnePassword.Vault = "Engineering"
	cfg.OnePassword.CacheTTL = "60s"
	cfg.Session = SessionConfig{
		Enabled: false,
		TTL:     "1h",
		Roles: map[string]RoleConfig{
			"dev": {
				Namespaces:     []string{"dev/*", "staging/*"},
				Actions:        []string{"list", "read_value"},
				BootstrapTrust: []string{"bearer"},
			},
			"deploy": {
				Namespaces:     []string{"prod/*"},
				Actions:        []string{"list", "read_value"},
				BootstrapTrust: []string{"bearer"},
				RequireSealKey: true,
			},
		},
	}
	pingOn := true
	cfg.Dashboard = DashboardConfig{
		Enabled:        false,
		SessionTTL:     "4h",
		NotifyOnReveal: &pingOn,
	}
	cfg.AccessRequests = NewInstallAccessRequests()
	return cfg
}

// Load reads a config file from disk. Missing file returns defaults.
func Load(path string) (*Config, error) {
	cfg, err := LoadExisting(path)
	if errors.Is(err, os.ErrNotExist) {
		cfg = DefaultConfig()
		cfg.file = path // also when missing: nothing else may be written there
		return cfg, nil
	}
	return cfg, err
}

// LoadExisting is Load, but a file that does not exist is an error
// (os.ErrNotExist).
func LoadExisting(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading config: %w", err)
	}
	return Parse(data, path)
}

// Parse is LoadExisting for a config already read from path: the Settings page
// tries a change on a copy of the file before it suggests it.
func Parse(data []byte, path string) (*Config, error) {
	cfg := DefaultConfig()
	cfg.file = path
	if err := json.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parsing config: %w", err)
	}
	cfg.keys = indexKeys(data)
	cfg.raw = data
	cfg.removed = removed.Find(data, removedSettings)
	return cfg, nil
}

// File is the path the config was loaded from.
func (c *Config) File() string { return c.file }

// Raw is the config file as it was read, nil when there was none.
func (c *Config) Raw() []byte { return c.raw }

// settingsFileName is the settings file, kept next to the ACL file.
const settingsFileName = "dashboard-settings.json"

// passkeysFileName holds the dashboard's passkeys (public keys only).
const passkeysFileName = "dashboard-passkeys.json"

// passkeyCodeFileName holds the one-time code for adding a passkey.
const passkeyCodeFileName = "dashboard-passkey-code.json"

// PushStorePath reserves private notification state on either backend.
func (c *Config) PushStorePath() string {
	return parentResolved(rawDir(c.ACL.Path) + "/dashboard-push.json")
}

// WebPushAllowed is the operator ceiling for all device operations.
func (c *Config) WebPushAllowed() bool {
	return c.Dashboard.Enabled && (c.Dashboard.WebPush == nil || *c.Dashboard.WebPush)
}

// PasskeyStorePath is the passkey file, next to the ACL file. Named even
// while passkeys are off, so no other file may take its place: it may still
// hold passkeys for when they are turned on again.
func (c *Config) PasskeyStorePath() string {
	return parentResolved(rawDir(c.ACL.Path) + "/" + passkeysFileName)
}

// PasskeyCodePath is where phoenix-server --passkey-code leaves the one-time
// code for adding a passkey, next to the ACL file: only root and the server's
// own account can write there.
func (c *Config) PasskeyCodePath() string {
	return parentResolved(rawDir(c.ACL.Path) + "/" + passkeyCodeFileName)
}

// SettingsStorePath is where the Settings page saves what it switched off:
// dashboard.settings_path, or dashboard-settings.json next to the ACL file.
func (c *Config) SettingsStorePath() string {
	if c.Dashboard.SettingsPath != "" {
		return parentResolved(c.Dashboard.SettingsPath)
	}
	return parentResolved(rawDir(c.ACL.Path) + "/" + settingsFileName)
}

// Backend returns the effective backend name, defaulting to "file".
func (c *Config) Backend() string {
	if c.Store.Backend == "" {
		return "file"
	}
	return c.Store.Backend
}

// Validate checks that all required fields are set and that the file used
// no removed settings.
func (c *Config) Validate() error {
	if err := removed.Error("config", c.removed); err != nil {
		return err
	}
	if c.Server.Listen == "" {
		return errors.New("server.listen is required")
	}

	// Validate backend selection
	switch c.Backend() {
	case "file":
		if c.Store.Path == "" {
			return errors.New("store.path is required for file backend")
		}
		if c.Store.MasterKey == "" {
			return errors.New("store.master_key is required for file backend")
		}
	case "1password":
		if c.OnePassword.Vault == "" {
			return errors.New("onepassword.vault is required when store.backend is \"1password\"")
		}
		if c.OnePassword.CacheTTL != "" {
			if _, err := time.ParseDuration(c.OnePassword.CacheTTL); err != nil {
				return fmt.Errorf("onepassword.cache_ttl: invalid duration %q: %w", c.OnePassword.CacheTTL, err)
			}
		}
	default:
		return fmt.Errorf("store.backend: unknown backend %q (supported: file, 1password)", c.Store.Backend)
	}

	if c.ACL.Path == "" {
		return errors.New("acl.path is required")
	}
	if err := c.PermissionChanges.validate(); err != nil {
		return err
	}
	if c.Audit.Path == "" {
		return errors.New("audit.path is required")
	}
	if !c.Auth.Bearer.Enabled {
		return errors.New("auth.bearer.enabled must be true: bearer tokens are the only way to log in")
	}
	if err := c.HTTPSListener.Validate(); err != nil {
		return err
	}
	// Validate attestation duration strings

	// Validate dashboard config
	if c.Dashboard.Enabled {
		if c.Dashboard.PasswordHash == "" {
			return errors.New("dashboard: password_hash is required when dashboard is enabled (generate with: phoenix-server --hash-password)")
		}
		if c.Dashboard.PasswordHash != "" {
			if !strings.HasPrefix(c.Dashboard.PasswordHash, "$2") {
				return errors.New("dashboard.password_hash: must be a bcrypt hash (generate with: phoenix-server --hash-password)")
			}
			// Verify it's a parseable bcrypt hash, not just a $2 prefix
			if len(c.Dashboard.PasswordHash) < 59 {
				return errors.New("dashboard.password_hash: truncated bcrypt hash (expected ~60 characters)")
			}
		}
		if c.Dashboard.SessionTTL != "" {
			if _, err := time.ParseDuration(c.Dashboard.SessionTTL); err != nil {
				return fmt.Errorf("dashboard.session_ttl: invalid duration %q: %w", c.Dashboard.SessionTTL, err)
			}
		}
	}

	if _, err := c.Dashboard.TrustedProxyPrefixes(); err != nil {
		return err
	}
	if _, _, err := c.Dashboard.PasskeyOriginParts(); err != nil {
		return err
	}

	// Validate session config
	if c.Session.Enabled {
		if c.Session.TTL != "" {
			if _, err := time.ParseDuration(c.Session.TTL); err != nil {
				return fmt.Errorf("session.ttl: invalid duration %q: %w", c.Session.TTL, err)
			}
		}
		if len(c.Session.Roles) == 0 {
			return errors.New("session.roles: at least one role must be defined when sessions are enabled")
		}
		if err := c.ValidateSessionStorePath(); err != nil {
			return err
		}
		for name, role := range c.Session.Roles {
			if len(role.Namespaces) == 0 {
				return fmt.Errorf("session.roles.%s: at least one namespace is required", name)
			}
			if len(role.BootstrapTrust) == 0 {
				return fmt.Errorf("session.roles.%s: at least one bootstrap_trust method is required", name)
			}
			for _, method := range role.BootstrapTrust {
				if !validBootstrapMethods[method] {
					return fmt.Errorf("session.roles.%s: unknown bootstrap_trust method %q (valid: bearer, local)", name, method)
				}
			}
			for _, action := range role.Actions {
				if !validSessionActions[action] {
					return fmt.Errorf("session.roles.%s: unknown action %q (valid: list, read_value, write, delete, admin)", name, action)
				}
			}
			if role.MaxTTL != "" {
				if _, err := time.ParseDuration(role.MaxTTL); err != nil {
					return fmt.Errorf("session.roles.%s.max_ttl: invalid duration %q: %w", name, role.MaxTTL, err)
				}
			}
		}
	}

	if err := c.validateAccessRequests(); err != nil {
		return err
	}
	if err := c.validateSSHCA(); err != nil {
		return err
	}
	// Always, even without an access_requests block: the store always opens.
	if err := c.ValidateMachineStorePath(); err != nil {
		return err
	}
	if err := c.ValidateGrantStorePath(); err != nil {
		return err
	}
	if err := c.ValidateSettingsStorePath(); err != nil {
		return err
	}
	return c.validateDataPaths()
}

// SaveExample writes a default config to disk as a reference.
func SaveExample(path string) error {
	cfg := ExampleConfig()
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0644)
}
