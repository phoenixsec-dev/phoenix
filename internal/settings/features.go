package settings

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/phoenixsec/phoenix/internal/config"
	"github.com/phoenixsec/phoenix/internal/session"
	"github.com/phoenixsec/phoenix/internal/transport"
)

// The list of features behind the Settings page and phoenix status. It is
// worked out from the loaded config and the switches each time it is asked for,
// so it never says anything but what is in force. A config value that could
// work like a password (notify_url, password_hash) is never in it.

// Where a feature's state comes from.
const (
	FromConfig  = "config file"
	FromDefault = "default"
	FromPage    = "Settings page"
	FromBuiltIn = "built in"
)

// Feature is one line of the list.
type Feature struct {
	Name  string `json:"name"`
	What  string `json:"what"` // one line on what it does
	On    bool   `json:"on"`   // whether it really works now
	Value string `json:"value,omitempty"`
	// Why says what else is missing, or what to know about its state.
	Why  string `json:"why,omitempty"`
	From string `json:"from"`
	Key  string `json:"key,omitempty"` // the config setting

	// Switch is set when the Settings page can switch it now: the config allows
	// it. SwitchOn is where that switch stands.
	Switch   Switch `json:"switch,omitempty"`
	SwitchOn bool   `json:"switch_on"`
	// How and Line are the change to the config file that does it otherwise.
	How  string `json:"how,omitempty"`
	Line string `json:"line,omitempty"`

	// PerBrowser: only the browser knows whether it is on, so On says nothing;
	// the page's script fills it in.
	PerBrowser bool `json:"per_browser,omitempty"`
}

// MarshalJSON leaves "on" out where only a browser knows it.
func (f Feature) MarshalJSON() ([]byte, error) {
	type plain Feature
	out := struct {
		plain
		On *bool `json:"on,omitempty"`
	}{plain: plain(f)}
	if !f.PerBrowser {
		out.On = &f.On
	}
	return json.Marshal(out)
}

// Group is one heading with its features.
type Group struct {
	Name     string    `json:"name"`
	Features []Feature `json:"features"`
}

// List is everything the page and phoenix status show.
type List struct {
	Config  string  `json:"config"`            // the config file
	File    string  `json:"file"`              // where the page saves
	Check   string  `json:"check"`             // the command that checks the config file
	Problem string  `json:"problem,omitempty"` // why the settings file could not be read
	Groups  []Group `json:"groups"`
}

// Find returns the feature sw switches.
func (l List) Find(sw Switch) (Feature, bool) {
	for _, g := range l.Groups {
		for _, f := range g.Features {
			if sw != "" && f.Switch == sw {
				return f, true
			}
		}
	}
	return Feature{}, false
}

// lister builds a List.
type lister struct {
	cfg *config.Config
	st  *Store
}

// Features builds the list. configPath is how pages name the config file.
func Features(cfg *config.Config, st *Store, configPath string) List {
	b := lister{cfg, st}
	return List{
		Config:  configPath,
		File:    st.Path(),
		Check:   checkCommand(configPath),
		Problem: st.Problem(),
		Groups: []Group{
			{"Secrets", b.secrets()},
			{"Requests", b.requests()},
			{"Alerts", b.alerts()},
			{"Machines and SSH", b.machines()},
			{"Network", b.network()},
			{"Log", b.log()},
		},
	}
}

// checkCommand checks the config file at path, quoted for a shell.
func checkCommand(path string) string {
	cmd := "phoenix-server --check-config"
	if path == "" {
		return cmd
	}
	if regexp.MustCompile(`^[A-Za-z0-9_./-]+$`).MatchString(path) {
		return cmd + " --config " + path
	}
	return cmd + " --config '" + strings.ReplaceAll(path, "'", `'\''`) + "'"
}

// need is what a setting does not work without, in the same block, and whether
// the config has nothing usable there.
type need struct {
	name, json string
	missing    bool
}

// config fills in where f's setting is, and how to make it want. What it needs
// comes along when the block does not have it yet.
func (b lister) config(f Feature, key string, want any, needs ...need) Feature {
	block, name, _ := strings.Cut(key, ".")
	v, _ := json.Marshal(want) // plain values: cannot fail
	line := fmt.Sprintf("%q: %s", name, v)
	replaces := false // something unusable is in the place of what it needs
	for _, n := range needs {
		if n.missing {
			line += fmt.Sprintf(", %q: %s", n.name, n.json)
			replaces = replaces || b.cfg.IsSet(block+"."+n.name)
		}
	}
	f.Key, f.From = key, FromDefault
	if b.cfg.IsSet(key) {
		f.From = FromConfig
	}
	switch {
	case replaces:
		f.How, f.Line = fmt.Sprintf("Inside %q, set these, replacing what is there:", block), line
	case b.cfg.IsSet(key):
		f.How, f.Line = fmt.Sprintf("Inside %q, change %q to:", block, name), line
	case b.cfg.HasKeys(block):
		f.How, f.Line = fmt.Sprintf("Put this right after \"%s\": {", block), line+","
	case b.cfg.IsNull(block):
		f.How, f.Line = fmt.Sprintf("Change \"%s\": null to:", block), fmt.Sprintf("%q: {%s}", block, line)
	case b.cfg.IsSet(block):
		f.How, f.Line = fmt.Sprintf("Put this inside %q, which is empty now:", block), line
	case !b.cfg.IsSet("") || b.cfg.IsNull(""):
		f.How, f.Line = "Put this in the file, which is empty now:", fmt.Sprintf("{%q: {%s}}", block, line)
	default:
		f.How, f.Line = "Put this right after the first { in the file:", fmt.Sprintf("%q: {%s}", block, line)
		if b.cfg.HasKeys("") {
			f.Line += ","
		}
	}
	return f
}

// alsoNeeds adds to f.Why what the server would refuse about the config once
// turnOn was done to it: a need the line can't bring along. A need that is
// missing altogether is in the line, so then there is nothing to add.
func (b lister) alsoNeeds(f Feature, turnOn func(*config.Config), needs ...need) Feature {
	for _, n := range needs {
		if n.missing {
			return f
		}
	}
	c := *b.cfg
	turnOn(&c)
	if err := c.Validate(); err != nil && !f.On {
		f.Why = strings.TrimSpace(f.Why + " Turning it on also needs this fixed: " + err.Error() + ".")
	}
	return f
}

// onlyIf is needs when turning something on.
func onlyIf(on bool, needs ...need) []need {
	if on {
		return needs
	}
	return nil
}

// page adds the page's switch to f, whose On is what the config says. allowed
// is whether the page may switch it.
func (b lister) page(f Feature, sw Switch, allowed bool) Feature {
	off := b.st.Off(sw)
	if off {
		f.From, f.Why = FromPage, "Switched off on the Settings page."
		if b.st.Problem() != "" {
			f.Why = "The settings file can't be read, so this is off to be safe."
		}
	}
	f.On = f.On && !off
	if allowed {
		f.Switch, f.SwitchOn = sw, !off
		f.How, f.Line = "", ""
	}
	return f
}

// builtIn is a feature nothing changes.
func builtIn(name, what string) Feature {
	return Feature{Name: name, What: what, On: true, From: FromBuiltIn, Why: "Always on."}
}

// missing notes what else f needs to work.
func missing(f Feature, why string) Feature {
	f.On = false
	f.Why = strings.TrimSpace(f.Why + " " + why)
	return f
}

func (b lister) secrets() []Feature {
	d := b.cfg.Dashboard
	readOnly := b.cfg.Backend() != "file"
	var out []Feature

	find := builtIn("Find, add and edit secrets", "Search by name, add new ones and change details in the dashboard.")
	if readOnly {
		find.What, find.Why = "Search by name in the dashboard.", "1Password holds the secrets, so they can be found here but not changed."
	}
	if !d.Enabled {
		find = missing(Feature{Name: find.Name, What: find.What, From: FromBuiltIn}, "The dashboard is off.")
	}
	out = append(out, find)

	show := b.config(Feature{Name: "Show and copy secrets", What: "Whoever knows the dashboard password can read every secret that no rule blocks.", On: d.Reveal}, "dashboard.reveal", !d.Reveal)
	if !d.Reveal {
		show.Why = "Only the config file can allow it, so a stolen password can't."
	}
	show = b.page(show, Reveal, d.Reveal)
	if !d.Enabled {
		show = missing(show, "The dashboard is off.")
	}
	out = append(out, show)

	rules := b.config(Feature{Name: "Rules for secrets", What: "Limits a secret to certain machines, or to sealed (encrypted) delivery.", On: b.cfg.Policy.Path != ""}, "policy.path", "/path/to/policy.json")
	if rules.On {
		rules.How, rules.Line = "The rules are in "+b.cfg.Policy.Path+". To stop using them, inside \"policy\", change \"path\" to:", `"path": ""`
	} else {
		rules.Why = "No policy file is set. Put in your own file's path."
	}
	out = append(out, rules)

	backend := b.config(Feature{Name: "1Password", What: "Reads secrets from a 1Password vault instead of Phoenix's own file.", On: readOnly}, "store.backend", "1password")
	if readOnly {
		backend.How, backend.Line = `Inside "store", change "backend" to:`, `"backend": "file"`
	} else {
		backend.Why = "Phoenix keeps the secrets in its own encrypted file."
		backend = b.alsoNeeds(backend, func(c *config.Config) { c.Store.Backend = "1password" })
	}
	out = append(out, backend)
	if readOnly {
		ttl := b.cfg.OnePassword.CacheTTL
		if ttl == "" {
			ttl = "60s"
		}
		d, err := time.ParseDuration(ttl)
		cache := b.config(Feature{Name: "1Password cache", What: "Keeps what was read from 1Password in memory for this long.", On: err == nil && d > 0, Value: ttl}, "onepassword.cache_ttl", "0s")
		if !cache.On {
			cache.Line = strings.Replace(cache.Line, `"0s"`, `"60s"`, 1)
		}
		out = append(out, cache)
	}
	return out
}

func (b lister) requests() []Feature {
	s := b.cfg.AccessRequestsSettings()
	var out []Feature

	on := b.config(Feature{Name: "Access requests", What: "Agents may ask you for a secret or an SSH login. Off: no new requests, no approvals, and access you approved for a time stops working. Always keeps working.", On: s.Enabled}, "access_requests.enabled", !s.Enabled)
	on = b.page(on, Requests, s.Enabled)
	out = append(out, on)
	working := on.On
	needs := func(f Feature) Feature {
		if !working {
			f = missing(f, "Access requests are off.")
		}
		return f
	}

	always := Feature{Name: "Always as an answer", What: "Lets you answer a request with access that has no end. Off: the button goes away; what is already on Always stays until you remove it on the Requests page.", On: s.Enabled, From: FromDefault}
	always = needs(b.page(always, Always, s.Enabled))
	if !s.Enabled {
		always.How = "Turn on access requests first."
	}
	if s.Enabled && !b.cfg.Dashboard.Enabled {
		always = missing(always, "Only the dashboard can answer Always, and it is off.")
	}
	out = append(out, always)

	out = append(out,
		needs(b.config(Feature{Name: "Sealed delivery only", What: "Once and timed answers hand a secret over encrypted to the agent's own key.", On: s.RequireSealed}, "access_requests.require_sealed", !s.RequireSealed)),
		needs(b.config(Feature{Name: "Same machine only", What: "Once and timed answers work only from the address that asked.", On: s.BindSourceIP}, "access_requests.bind_source_ip", !s.BindSourceIP)),
		needs(b.config(Feature{Name: "How long a request waits", What: "After that it ends unanswered.", On: true, Value: short(s.RequestTTL)}, "access_requests.request_ttl", short(s.RequestTTL))),
		needs(b.config(Feature{Name: "Usual length of access", What: "When the agent doesn't say how long it needs.", On: true, Value: short(s.DefaultGrantTTL)}, "access_requests.default_grant_ttl", short(s.DefaultGrantTTL))),
		needs(b.config(Feature{Name: "Longest access", What: "No timed answer lasts longer.", On: true, Value: short(s.MaxGrantTTL)}, "access_requests.max_grant_ttl", short(s.MaxGrantTTL))))

	never := b.config(Feature{Name: "Secrets nobody may ask for", What: "Requests for these are refused without asking you.", On: len(s.DenyPaths) > 0}, "access_requests.deny_paths", []string{"private/**"})
	if never.On {
		never.Value, never.Line = count(len(s.DenyPaths), "pattern"), strings.Replace(never.Line, `["private/**"]`, `[]`, 1)
	} else {
		never.Why = "None are listed."
	}
	out = append(out, needs(never))

	approvers := b.config(Feature{Name: "Answering from the command line", What: "Lets the listed agents answer requests with phoenix approve.", On: len(s.Approvers) > 0}, "access_requests.approvers", []string{"agent-name"})
	if approvers.On {
		approvers.Value, approvers.Line = count(len(s.Approvers), "agent"), strings.Replace(approvers.Line, `["agent-name"]`, `[]`, 1)
	} else {
		approvers.Why = "Nobody is listed, so only the dashboard answers."
	}
	return append(out, needs(approvers))
}

func (b lister) alerts() []Feature {
	s := b.cfg.AccessRequestsSettings()
	send := s.NotifyURL != ""
	const noURL = "No notify_url is set, so there is nowhere to send it."
	// The address line for whatever needs one.
	urlLine := func(f Feature) Feature {
		f = b.config(f, "access_requests.notify_url", "https://ntfy.example.net/your-topic")
		f.How = strings.TrimSuffix(f.How, ":") + " (with your own address):"
		return f
	}
	var out []Feature

	rq := b.config(Feature{Name: "Request alerts", What: "A message to your phone for each new request.", On: send}, "access_requests.notify_url", "")
	if !send {
		rq = urlLine(missing(rq, noURL))
	}
	rq = b.page(rq, RequestAlerts, send)
	if rq.On && (!s.Enabled || b.st.Off(Requests)) {
		rq.Why = "Nothing to report while access requests are off."
	}
	out = append(out, rq)

	pings := b.cfg.Dashboard.NotifyOnRevealEnabled()
	look := b.config(Feature{Name: "Look alerts", What: "A message to your phone when a secret is shown or copied in the dashboard.", On: pings && send}, "dashboard.notify_on_reveal", !pings)
	if pings && !send {
		look = urlLine(missing(look, noURL))
	}
	look = b.page(look, RevealAlerts, pings && send)
	if look.On && (!b.cfg.Dashboard.Enabled || !b.cfg.Dashboard.Reveal || b.st.Off(Reveal)) {
		look.Why = "Nothing to report while showing secrets is off."
	}
	out = append(out, look)

	changes := b.config(Feature{Name: "Settings alerts", What: "A message to your phone when a switch on this page is changed.", On: send}, "access_requests.notify_url", "")
	if send {
		changes.Why = "Always on while there is somewhere to send it."
		changes.How, changes.Line = "", ""
	} else {
		changes = urlLine(missing(changes, noURL))
	}
	out = append(out, changes)

	needs := func(f Feature) Feature {
		if !send {
			f = missing(f, noURL)
		}
		return f
	}
	out = append(out, needs(b.config(Feature{Name: "Secret names in request alerts", What: "Adds the names the agent asked for. Look alerts always name the secret.", On: s.NotifyIncludePaths}, "access_requests.notify_include_paths", !s.NotifyIncludePaths)))

	link := b.config(Feature{Name: "Link in alerts", What: "Tapping an alert opens the dashboard.", On: s.NotifyDashboardURL != ""}, "access_requests.notify_dashboard_url", "https://phoenix.example.net")
	if link.On {
		link.Line = strings.Replace(link.Line, `"https://phoenix.example.net"`, `""`, 1)
	} else {
		link.Why = "No notify_dashboard_url is set."
		link.How = strings.TrimSuffix(link.How, ":") + " (with your own address):"
	}
	out = append(out, needs(link))

	token := b.config(Feature{Name: "Password for the alert service", What: "Sends a token kept in Phoenix along with each alert.", On: s.NotifyTokenRef != ""}, "access_requests.notify_token_ref", "phoenix://phoenix/ntfy-token")
	if token.On {
		token.Line = strings.Replace(token.Line, `"phoenix://phoenix/ntfy-token"`, `""`, 1)
	} else {
		token.Why = "No notify_token_ref is set. Needed only if your alert service asks for one."
	}
	out = append(out, needs(token))

	browser := Feature{Name: "Browser notifications", What: "A browser tells you about new requests while the dashboard is open in it.", From: "each browser", PerBrowser: true,
		Why: "Only the browser knows. It allows them only over HTTPS.", How: "Turned on in each browser, with the button on the Requests page."}
	return append(out, browser)
}

func (b lister) machines() []Feature {
	on := b.cfg.SSHCAEnabled()
	hosts := need{"hosts", `{"my-server": {"address": "192.0.2.20"}}`, b.cfg.SSHCA == nil || len(b.cfg.SSHCA.Hosts) == 0}
	ssh := b.config(Feature{Name: "SSH logins", What: "An agent may ask for a login on a listed machine. It ends by itself.", On: on}, "ssh_ca.enabled", !on, onlyIf(!on, hosts)...)
	switch {
	case on && b.st.Off(Requests):
		ssh = missing(ssh, "Access requests are off.")
	case on:
		ssh.Value = count(len(b.cfg.SSHCA.Hosts), "machine")
	default:
		ssh.Why = "Needs at least one machine under ssh_ca.hosts."
		ssh = b.alsoNeeds(ssh, func(c *config.Config) {
			ca := config.SSHCAConfig{Hosts: map[string]config.SSHHost{"my-server": {Address: "192.0.2.20"}}}
			if !hosts.missing {
				ca = *c.SSHCA
			}
			ca.Enabled, c.SSHCA = true, &ca
		})
	}

	needRoles := need{"roles", `{"dev": {"namespaces": ["dev/**"], "bootstrap_trust": ["bearer"]}}`, len(b.cfg.Session.Roles) == 0}
	roles := b.config(Feature{Name: "Agent sessions and roles", What: "Agents sign in for a short time with a role instead of using their token for everything.", On: b.cfg.Session.Enabled}, "session.enabled", !b.cfg.Session.Enabled, onlyIf(!b.cfg.Session.Enabled, needRoles)...)
	if roles.On {
		roles.Value = count(len(b.cfg.Session.Roles), "role")
		roles.Why = "Each role's limits are under session.roles, and on the Roles page."
	} else {
		roles.Why = "Needs at least one role under session.roles."
		roles = b.alsoNeeds(roles, func(c *config.Config) { c.Session.Enabled = true }, needRoles)
	}
	ttl := b.cfg.Session.TTL
	if d, err := time.ParseDuration(ttl); err != nil || d <= 0 {
		ttl = short(session.DefaultTTL) // as the session store does
	}
	length := b.config(Feature{Name: "Agent session lasts", What: "Unless its role sets its own time (max_ttl). Then the agent signs in again by itself.", On: b.cfg.Session.Enabled, Value: ttl}, "session.ttl", ttl)
	if !length.On {
		length = missing(length, "Agent sessions are off.")
	}
	return []Feature{
		builtIn("Agent tokens", "Every agent proves who it is with its own token."),
		roles, length, ssh,
	}
}

func (b lister) network() []Feature {
	d := b.cfg.Dashboard
	hash := need{"password_hash", `"<from phoenix-server --hash-password>"`, d.PasswordHash == ""}
	dash := b.config(Feature{Name: "Dashboard", What: "These pages.", On: d.Enabled}, "dashboard.enabled", !d.Enabled, onlyIf(!d.Enabled, hash)...)
	if !d.Enabled {
		dash.Why = "Needs a password: phoenix-server --hash-password."
		dash = b.alsoNeeds(dash, func(c *config.Config) { c.Dashboard.Enabled = true }, hash)
	}

	ttl := d.SessionTTL
	if ttl == "" {
		ttl = "4h"
	}
	signIn := b.config(Feature{Name: "Dashboard sign-in lasts", What: "Then this browser has to sign in again.", On: d.Enabled, Value: ttl}, "dashboard.session_ttl", ttl)
	if !d.Enabled {
		signIn = missing(signIn, "The dashboard is off.")
	}

	https := b.config(Feature{Name: "HTTPS", What: "Encrypted connections from other machines.", On: b.cfg.HTTPSListener.Enabled}, "https_listener.enabled", !b.cfg.HTTPSListener.Enabled, onlyIf(!b.cfg.HTTPSListener.Enabled,
		need{"listen", `"0.0.0.0:9443"`, b.cfg.HTTPSListener.Listen == ""},
		need{"cert", `"/path/to/server.crt"`, b.cfg.HTTPSListener.Cert == ""},
		need{"key", `"/path/to/server.key"`, b.cfg.HTTPSListener.Key == ""})...)
	if https.On {
		https.Value = b.cfg.HTTPSListener.Listen
		https.Why = "As the config says; the server log tells if that address could not be opened."
	} else {
		https.Why = "Needs a certificate; phoenix-server --init makes one. A reverse proxy can do HTTPS instead."
	}

	listen, loopback := "127.0.0.1:9090", transport.IsLoopbackListen(b.cfg.Server.Listen)
	if loopback {
		listen = b.cfg.Server.Listen
	}
	plain := b.config(Feature{Name: "Plain HTTP", What: "Unencrypted connections, for tools on this machine.", On: true, Value: b.cfg.Server.Listen}, "server.listen", listen)
	if loopback {
		plain.Why = "Only this machine can use it."
	} else {
		plain.Why = "Other machines can reach it, and nothing sent over it is encrypted."
	}

	proxies := b.config(Feature{Name: "Reverse proxies", What: "Believes these proxies about where a visitor comes from.", On: len(d.TrustedProxies) > 0}, "dashboard.trusted_proxies", []string{"127.0.0.1"})
	if proxies.On {
		proxies.Value, proxies.Line = count(len(d.TrustedProxies), "address"), strings.Replace(proxies.Line, `["127.0.0.1"]`, `[]`, 1)
	} else {
		proxies.Why = "None are listed. Needed only behind a reverse proxy."
	}
	return []Feature{dash, signIn, https, plain, proxies}
}

func (b lister) log() []Feature {
	audit := builtIn("Audit log", "Writes down who used what, and when, every change on this page included.")
	audit.Why = "Always on. It has no switch."
	rotate := b.config(Feature{Name: "New log file when it gets big", What: "Starts a new file at this size. Old ones are kept.", On: b.cfg.AuditRotateBytes() > 0}, "audit.rotate_mb", -1)
	if rotate.On {
		rotate.Value = fmt.Sprintf("%d MB", b.cfg.AuditRotateBytes()>>20)
	} else {
		rotate.Line = strings.Replace(rotate.Line, "-1", fmt.Sprint(config.DefaultAuditRotateMB), 1)
	}
	return []Feature{audit, rotate}
}

// count is "1 role", "2 roles", "2 addresses".
func count(n int, noun string) string {
	switch {
	case n == 1:
	case strings.HasSuffix(noun, "s"):
		noun += "es"
	default:
		noun += "s"
	}
	return fmt.Sprintf("%d %s", n, noun)
}

// short prints a duration the way the config writes it: 15m, 8h.
func short(d time.Duration) string {
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}
