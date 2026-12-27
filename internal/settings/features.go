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
	requestPush, securityPush bool
	cfg                       *config.Config
	st                        *Store
}

// Features builds the list. configPath is how pages name the config file.
func Features(cfg *config.Config, st *Store, configPath string) List {
	return FeaturesWithPush(cfg, st, configPath, false, false)
}

// FeaturesWithPush separates active device preferences from webhook options.
func FeaturesWithPush(cfg *config.Config, st *Store, configPath string, requests, security bool) List {
	b := lister{cfg: cfg, st: st, requestPush: requests, securityPush: security}
	l := List{
		Config:  configPath,
		File:    st.Path(),
		Check:   checkCommand(configPath),
		Problem: st.Problem(),
		Groups: []Group{
			{"Secrets", b.secrets()},
			{"Passkeys", b.passkeys()},
			{"Requests", b.requests()},
			{"Permission changes", b.changes()},
			{"Alerts", b.alerts()},
			{"Machines and SSH", b.machines()},
			{"Network", b.network()},
			{"Log", b.log()},
		},
	}
	checkEdits(cfg, l.Groups)
	return l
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

// onlyIf is needs when turning something on.
func onlyIf(on bool, needs ...need) []need {
	if on {
		return needs
	}
	return nil
}

// page adds the page's switch to f, whose On is what the config says. allowed
// is whether the page may switch it now. An off switch can turn off what the
// config has on; an on switch can turn on a protection the config leaves off.
func (b lister) page(f Feature, sw Switch, allowed bool) Feature {
	moved, why := b.st.Moved(sw), "Switched off on the Settings page."
	if SafeOn(sw) {
		why = "Switched on on the Settings page."
	}
	if b.st.Problem() != "" {
		why = "The settings file can't be read, so this is on its safe side."
	}
	switch {
	case moved && SafeOn(sw) && !f.On:
		f.On, f.From, f.Why = true, FromPage, why
	case moved && !SafeOn(sw) && f.On:
		f.On, f.From, f.Why = false, FromPage, why
	}
	if allowed {
		f.Switch, f.SwitchOn = sw, f.On
		f.How, f.Line = "", ""
	}
	return f
}

// noSwitch says why a feature has none.
func noSwitch(f Feature, why string) Feature {
	f.Why = strings.TrimSpace(f.Why + " No switch: " + why)
	return f
}

// builtIn is a feature nothing changes.
func builtIn(name, what string) Feature {
	return Feature{Name: name, What: what, On: true, From: FromBuiltIn}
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
	needs := func(f Feature) Feature {
		if !d.Enabled {
			f = missing(f, "The dashboard is off.")
		}
		return f
	}

	find := b.page(needs(builtIn("Find secrets", "Search them by name, description, tag or username in the dashboard.")), FindSecrets, d.Enabled)
	change := b.page(needs(builtIn("Add and change secrets", "Add secrets and change their value or details in the dashboard.")), ChangeSecrets, d.Enabled && !readOnly)
	if readOnly {
		change = missing(change, "1Password holds the secrets, so they can't be changed here.")
	}

	show := b.config(Feature{Name: "Show and copy secrets", What: "Whoever knows the dashboard password can read every secret that no rule blocks.", On: d.Reveal}, "dashboard.reveal", !d.Reveal)
	if !d.Reveal {
		show.Why = "Only the config file can allow it, so a stolen password can't."
	}
	show = needs(b.page(show, Reveal, d.Reveal && d.Enabled))

	rules := b.config(Feature{Name: "Rules for secrets", What: "Limits a secret to certain machines, or to sealed (encrypted) delivery.", On: b.cfg.Policy.Path != ""}, "policy.path", "/path/to/policy.json")
	if rules.On {
		rules.Value = b.cfg.Policy.Path
		rules.How, rules.Line = `To stop using them, inside "policy", change "path" to:`, `"path": ""`
	} else {
		rules.Why = "No policy file is set. Put in your own file's path."
	}
	if rules.On {
		rules.Why = "Admins and agents with the right change them live: phoenix policy set."
	}
	rules = noSwitch(rules, "only the config file says which file holds them.")

	unseen := b.config(Feature{Name: "Agents use secrets without seeing them", What: "An agent that asks for a value is told to use it with phoenix exec, or to ask you for a one-time look. Replacing a secret with phoenix set also requires --overwrite. These checks prevent accidents. They cannot stop a hostile agent.", On: b.cfg.Agents.UseWithoutSeeing}, "agents.use_without_seeing", !b.cfg.Agents.UseWithoutSeeing)
	if b.cfg.Agents.UseWithoutSeeing {
		unseen.Why = "The config file asks for it."
	}
	unseen = b.page(unseen, UseWithoutSeeing, !b.cfg.Agents.UseWithoutSeeing)
	// Said whether it is on or off: the identities it covers are the surprise.
	unseen.Why = strings.TrimSpace(unseen.Why + " Every identity counts as an agent unless its kind is person or service (phoenix agent set <name> --kind person).")
	if !unseen.On {
		unseen.Why += " To see who this would affect: phoenix audit --would-refuse."
	}

	backend := b.config(Feature{Name: "1Password", What: "Reads secrets from a 1Password vault instead of Phoenix's own file.", On: readOnly}, "store.backend", "1password")
	if readOnly {
		ttl := b.cfg.OnePassword.CacheTTL
		if ttl == "" {
			ttl = "60s"
		}
		backend.Value = "kept in memory for " + ttl + " (onepassword.cache_ttl)"
		backend.How, backend.Line = `Inside "store", change "backend" to:`, `"backend": "file"`
	} else {
		backend.Why = "Phoenix keeps the secrets in its own encrypted file. 1Password also needs onepassword.vault."
	}
	backend = noSwitch(backend, "it says where the secrets are.")
	// The secrets pages closed, nothing can be changed, shown or copied there.
	if !find.On && d.Enabled {
		change, show = missing(change, "Find secrets is off."), missing(show, "Find secrets is off.")
	}
	return []Feature{find, change, show, unseen, rules, backend}
}

// passkeys is signing in and unlocking with a fingerprint, face or PIN
// (docs/passkeys.md).
func (b lister) passkeys() []Feature {
	d := b.cfg.Dashboard
	origin, _, _ := d.PasskeyOriginParts() // Validate refused a bad one
	keys := b.config(Feature{Name: "Passkeys", What: "Sign in, and open, change or approve, with a fingerprint, face or phone PIN instead of the password.", On: origin != "" && d.Enabled}, "dashboard.passkey_origin", "https://phoenix.example.com")
	if origin != "" {
		keys.Value = origin
		keys.Why = "Add them on the Passkeys page (More). They work only at this address."
		keys.Line = strings.Replace(keys.Line, `"https://phoenix.example.com"`, `""`, 1)
		keys.How = strings.Replace(keys.How, "change", "to stop offering them, change", 1)
	} else {
		keys.Why = "Needs the https address with a host name you open the dashboard at; an IP address never works."
		keys.How = strings.TrimSuffix(keys.How, ":") + " (with your own address):"
	}
	if !d.Enabled {
		keys = missing(keys, "The dashboard is off.")
	}
	keys = noSwitch(keys, "only the config file says which address they belong to.")

	allowed := d.PasskeyFallbackAllowed()
	fallback := b.config(Feature{Name: "Password instead of a passkey", What: "Once you have a passkey, the password can still do what a tap does. Each time is logged and pings you. Off: only a passkey does.", On: allowed}, "dashboard.passkey_password_fallback", !allowed)
	if !allowed {
		fallback.Why = "Only the config file can allow it, so a stolen password can't."
	}
	fallback = b.page(fallback, PasskeyFallback, allowed && d.Enabled)
	if !d.Enabled {
		fallback = missing(fallback, "The dashboard is off.")
	}
	return []Feature{keys, fallback}
}

func (b lister) requests() []Feature {
	s := b.cfg.AccessRequestsSettings()
	on := b.config(Feature{Name: "Access requests", What: "Agents may ask you for a secret or an SSH login. Off: no new requests, no approvals, and access you approved for a time stops working. Always keeps working.", On: s.Enabled,
		Value: fmt.Sprintf("a request waits %s; access lasts %s unless asked, at most %s", short(s.RequestTTL), short(s.DefaultGrantTTL), short(s.MaxGrantTTL))}, "access_requests.enabled", !s.Enabled)
	on.Why = "The times are request_ttl, default_grant_ttl and max_grant_ttl in \"access_requests\"."
	on = b.page(on, Requests, s.Enabled)
	working := on.On
	needs := func(f Feature) Feature {
		if !working {
			f = missing(f, "Access requests are off.")
		}
		return f
	}

	always := needs(b.page(Feature{Name: "Always as an answer", What: "Lets you answer a request with access that has no end. Off: the button goes away; what is already on Always stays until you remove it on the Requests page.", On: s.Enabled, From: FromDefault}, Always, s.Enabled))
	if s.Enabled && !b.cfg.Dashboard.Enabled {
		always = missing(always, "Only the dashboard can answer Always, and it is off.")
	}

	// Protections: the config can ask for them; the page can add them.
	protect := func(name, what, key string, cfgOn bool, sw Switch) Feature {
		f := b.config(Feature{Name: name, What: what, On: cfgOn}, key, !cfgOn)
		if cfgOn {
			f.Why = "The config file asks for it."
		}
		return needs(b.page(f, sw, s.Enabled && !cfgOn))
	}
	sealed := protect("Sealed delivery only", "Once and timed answers hand a secret over encrypted to the agent's own key. For answers from now on.", "access_requests.require_sealed", s.RequireSealed, SealedOnly)
	same := protect("Same machine only", "Once and timed answers work only from the address that asked. For answers from now on.", "access_requests.bind_source_ip", s.BindSourceIP, SameMachine)

	never := b.config(Feature{Name: "Secrets nobody may ask for", What: "Requests for these are refused without asking you.", On: len(s.DenyPaths) > 0}, "access_requests.deny_paths", []string{"private/**"})
	if never.On {
		never.Value, never.Line = count(len(s.DenyPaths), "pattern"), strings.Replace(never.Line, `["private/**"]`, `[]`, 1)
	} else {
		never.Why = "None are listed."
	}
	never = needs(noSwitch(never, "the list is in the config file."))

	approvers := b.config(Feature{Name: "Answering from the command line", What: "Lets the listed agents answer requests with phoenix approve.", On: len(s.Approvers) > 0}, "access_requests.approvers", []string{"agent-name"})
	if approvers.On {
		approvers.Value, approvers.Line = count(len(s.Approvers), "agent"), strings.Replace(approvers.Line, `["agent-name"]`, `[]`, 1)
	} else {
		approvers.Why = "Nobody is listed, so only the dashboard answers."
	}
	// Approvers can also say no, look at and revoke others' grants while access
	// requests are off, so their switch does not depend on those.
	approvers = b.page(approvers, CLIApprovers, len(s.Approvers) > 0)
	if approvers.On && !working {
		approvers.Why = strings.TrimSpace(approvers.Why + " While access requests are off they can still say no, see requests and revoke grants.")
	}
	return []Feature{on, always, sealed, same, never, approvers}
}

func (b lister) alerts() []Feature {
	s := b.cfg.AccessRequestsSettings()
	webhook := s.NotifyURL != ""
	send := webhook || b.requestPush
	noURL := "No notify_url is set. You can also enable the corresponding notifications on a device."
	// The address line for whatever needs one.
	urlLine := func(f Feature) Feature {
		f = b.config(f, "access_requests.notify_url", "https://ntfy.example.net/your-topic")
		f.How = strings.TrimSuffix(f.How, ":") + " (with your own address):"
		return f
	}
	needs := func(f Feature) Feature {
		if !send {
			f = urlLine(missing(f, noURL))
		}
		return f
	}

	rq := b.page(needs(b.config(Feature{Name: "Request alerts", What: "A message to your phone for each new request.", On: send}, "access_requests.notify_url", "")), RequestAlerts, send)
	if !webhook && b.requestPush {
		rq.Key = ""
		rq.From = "device notifications"
	}
	if rq.On && (!s.Enabled || b.st.Off(Requests)) {
		rq.Why = "Access requests are off. Permission change requests can still arrive."
	}

	send = webhook || b.securityPush
	pings := b.cfg.Dashboard.NotifyOnRevealEnabled()
	look := b.config(Feature{Name: "Look alerts", What: "A message to your phone when a secret is shown or copied in the dashboard.", On: pings && send}, "dashboard.notify_on_reveal", !pings)
	if pings {
		look = needs(look)
	}
	look = b.page(look, RevealAlerts, pings && send)
	if look.On && (!b.cfg.Dashboard.Enabled || !b.cfg.Dashboard.Reveal || b.st.Off(Reveal) || b.st.Off(FindSecrets)) {
		look.Why = "Nothing to report while showing secrets is off."
	}

	perm := b.page(needs(Feature{Name: "Permission change alerts", What: "A message to your phone for each change to an agent's permissions or a rule for secrets.", From: FromDefault}), PermissionAlerts, send)

	changes := b.page(needs(Feature{Name: "Settings alerts", What: "A message to your phone for each change on this page. Turning it off sends one last one.", On: send, From: FromDefault}), ChangeAlerts, send)

	// These three options apply only to the webhook.
	send = webhook
	noURL = "This setting applies only to a webhook. No notify_url is set."
	names := b.config(Feature{Name: "Secret names in request alerts", What: "Webhook only. Adds the names the agent asked for. Webhook look alerts always name the secret.", On: s.NotifyIncludePaths}, "access_requests.notify_include_paths", !s.NotifyIncludePaths)
	names = needs(b.page(names, AlertNames, send && s.NotifyIncludePaths))

	link := b.config(Feature{Name: "Link in alerts", What: "Tapping a webhook alert opens the dashboard.", On: s.NotifyDashboardURL != ""}, "access_requests.notify_dashboard_url", "https://phoenix.example.net")
	if link.On {
		link.Line = strings.Replace(link.Line, `"https://phoenix.example.net"`, `""`, 1)
	} else {
		link.Why = "No notify_dashboard_url is set."
		link.How = strings.TrimSuffix(link.How, ":") + " (with your own address):"
	}
	link = needs(b.page(link, AlertLink, send && s.NotifyDashboardURL != ""))

	token := b.config(Feature{Name: "Password for the alert service", What: "Sends a token kept in Phoenix along with each alert.", On: s.NotifyTokenRef != ""}, "access_requests.notify_token_ref", "phoenix://phoenix/ntfy-token")
	if token.On {
		token.Line = strings.Replace(token.Line, `"phoenix://phoenix/ntfy-token"`, `""`, 1)
	} else {
		token.Why = "No notify_token_ref is set. Needed only if your alert service asks for one."
	}
	token = needs(noSwitch(token, "the alert service needs it, and alerts without it could go to anyone."))

	browser := Feature{Name: "Browser notifications", What: "A browser tells you about new requests while the dashboard is open in it.", From: "each browser", PerBrowser: true,
		Why: "Only the browser knows. It allows them only over HTTPS.", How: "Turned on in each browser, with the button on the Requests page."}
	return []Feature{rq, look, perm, changes, names, link, token, browser}
}

// changes is how agents change permissions and policy rules while the server
// runs (docs/permission-changes.md).
func (b lister) changes() []Feature {
	live := b.page(builtIn("Changes by agents apply at once", "Agents with admin on \"agents\" or \"policy\" change permissions and rules without a restart. Off: each change waits for you on the Requests page."), LiveChanges, true)
	live.Why = "Agents with ask instead of admin always wait for you."

	p := b.cfg.PermissionChanges
	selfOn := p.SelfWidenLive()
	want := SelfWidenText(!selfOn)
	self := b.config(Feature{Name: "Agents give themselves more at once", What: "An agent that changes permissions at once may also widen its own. Off: you approve that on the Requests page.", On: selfOn}, "permission_changes.self_widen", want)
	if !selfOn {
		self.Why = "Only the config file can allow it, so a stolen password can't."
	}
	self = b.page(self, SelfWidenLive, selfOn)
	if !live.On {
		self = missing(self, "Every change waits for you now.")
	}
	return []Feature{live, self}
}

// SelfWidenText is the config value for self_widen.
func SelfWidenText(live bool) string {
	if live {
		return config.SelfWidenLive
	}
	return config.SelfWidenAsk
}

func (b lister) machines() []Feature {
	tokens := noSwitch(builtIn("Agent tokens", "Every agent and admin proves who it is with its own token."), "switching it off would lock everybody out.")

	needRoles := need{"roles", `{"dev": {"namespaces": ["dev/**"], "bootstrap_trust": ["bearer"]}}`, len(b.cfg.Session.Roles) == 0}
	roles := b.config(Feature{Name: "Agent sessions and roles", What: "Agents sign in for a short time with a role instead of using their token for everything. Off: session tokens stop working.", On: b.cfg.Session.Enabled}, "session.enabled", !b.cfg.Session.Enabled, onlyIf(!b.cfg.Session.Enabled, needRoles)...)
	if roles.On {
		ttl := b.cfg.Session.TTL
		if d, err := time.ParseDuration(ttl); err != nil || d <= 0 {
			ttl = short(session.DefaultTTL) // as the session store does
		}
		roles.Value = count(len(b.cfg.Session.Roles), "role") + ", " + ttl + " each unless its role says (max_ttl)"
		roles.Why = "The roles are under session.roles, and on the Roles page."
	} else {
		roles.Why = "Needs at least one role under session.roles."
	}
	roles = b.page(roles, Sessions, b.cfg.Session.Enabled)

	on := b.cfg.SSHCAEnabled()
	hosts := need{"hosts", `{"my-server": {"address": "192.0.2.20"}}`, b.cfg.SSHCA == nil || len(b.cfg.SSHCA.Hosts) == 0}
	ssh := b.config(Feature{Name: "SSH logins", What: "An agent may ask for a login on a listed machine. It ends by itself.", On: on}, "ssh_ca.enabled", !on, onlyIf(!on, hosts)...)
	if on {
		ssh.Value = count(len(b.cfg.SSHCA.Hosts), "machine")
	} else {
		ssh.Why = "Needs access requests, and at least one machine under ssh_ca.hosts."
	}
	ssh = b.page(ssh, SSHLogins, on)
	if !b.cfg.AccessRequestsSettings().Enabled || b.st.Off(Requests) {
		ssh = missing(ssh, "Access requests are off.")
	}

	local := b.page(builtIn("Local service", "Machines that run phoenix-local hand secrets to their containers without a token. Off: those machines get nothing."), LocalService, true)
	local.How = "Machines are added with phoenix machine add."
	return []Feature{tokens, roles, ssh, local}
}

func (b lister) network() []Feature {
	d := b.cfg.Dashboard
	hash := need{"password_hash", `"<from phoenix-server --hash-password>"`, d.PasswordHash == ""}
	dash := b.config(Feature{Name: "Dashboard", What: "These pages.", On: d.Enabled}, "dashboard.enabled", !d.Enabled, onlyIf(!d.Enabled, hash)...)
	if d.Enabled {
		ttl := d.SessionTTL
		if ttl == "" {
			ttl = "4h"
		}
		dash.Value = "a sign-in lasts " + ttl + " (dashboard.session_ttl)"
	} else {
		dash.Why = "Needs a password: phoenix-server --hash-password."
	}
	dash = noSwitch(dash, "switching it off here would lock this page out.")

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
	https = noSwitch(https, "switching it off here could lock this page out.")

	listen, loopback := "127.0.0.1:9090", transport.IsLoopbackListen(b.cfg.Server.Listen)
	if loopback {
		listen = b.cfg.Server.Listen
	}
	plain := b.config(Feature{Name: "Plain HTTP", What: "Unencrypted connections, for tools on this machine.", On: true, Value: b.cfg.Server.Listen}, "server.listen", listen)
	if loopback {
		plain.Why = "Only this machine can use it."
		plain.How, plain.Line = "", "" // already the safe setting: nothing to change
	} else {
		plain.Why = "Other machines can reach it, and nothing sent over it is encrypted."
	}
	plain = noSwitch(plain, "the server's own tools and health check use it.")

	proxies := b.config(Feature{Name: "Reverse proxies", What: "Believes these proxies about where a visitor comes from. Off: every visitor counts as the proxy's address.", On: len(d.TrustedProxies) > 0}, "dashboard.trusted_proxies", []string{"127.0.0.1"})
	if proxies.On {
		proxies.Value, proxies.Line = count(len(d.TrustedProxies), "address"), strings.Replace(proxies.Line, `["127.0.0.1"]`, `[]`, 1)
	} else {
		proxies.Why = "None are listed. Needed only behind a reverse proxy."
	}
	proxies = b.page(proxies, TrustProxies, len(d.TrustedProxies) > 0)
	return []Feature{dash, https, plain, proxies}
}

func (b lister) log() []Feature {
	audit := builtIn("Audit log", "Writes down who used what, and when, every change on this page included.")
	if mb := b.cfg.AuditRotateBytes(); mb > 0 {
		audit.Value = fmt.Sprintf("a new file at %d MB (audit.rotate_mb); old ones are kept", mb>>20)
	} else {
		audit.Value = "one file that is never rotated (audit.rotate_mb)"
	}
	return []Feature{noSwitch(audit, "it is always written.")}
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
