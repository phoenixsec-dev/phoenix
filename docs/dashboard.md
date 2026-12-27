# Phoenix — Operator Dashboard

The operator dashboard is a browser-based web UI for finding and using
secrets, and for managing approvals, sessions, audit, and roles. It is designed
for human operators — not agents — and for a phone first.

All HTML, CSS, JS, and SVG are embedded in the binary via `go:embed`. There
are no external dependencies, no CDN loads, and no build step.

## When to use it

- Finding a login by what it is for, and copying its password, from a phone
- Approving or denying access requests from a phone or browser instead of CLI
- Reviewing active sessions and revoking compromised ones
- Tailing the audit log without SSH access to the server
- Inspecting role configuration at a glance

The dashboard is optional. New installs have it on; an existing install has it off until it
has a password. Everything it does can also be done via the CLI
(`phoenix approve`, `phoenix sessions list`, etc.) or the API.

## Install it as an app

Open the dashboard over HTTPS with a certificate the device trusts, then use
the browser's *Install app* or *Add to Home Screen*. It opens on the secrets
list. The app's offline cache holds only its own files (styles, scripts, icons, a "can't reach
Phoenix" page). The browser also remembers the IDs of requests it has already
shown. No page, answer or secret is ever stored offline.

Once you add or use a [passkey](passkeys.md#phones-and-browsers) here,
the installed app tries it automatically when you open or return to a locked
dashboard, or when your session ends during use. If you cancel or your phone
needs a tap, press **Unlock** or **Use the password instead**. Phoenix waits
for a visible, focused app window. This applies to an icon launch, return
from recent apps and a notification tap. Phoenix prefers a responding
installed window for an alert. The browser decides where to open a new
window and may open an ordinary tab, where sign-in stays manual.

After sign-in, Phoenix loads the page again. It can remember the dashboard
section and scroll position for this return. Secret details and edits return
to the Secrets list. Search terms and unfinished forms are left behind.
A request notification goes straight to that request or shows how it ended.
Unlocking never answers it. Each approval still takes its own confirmation.

To get requests after closing the app, set up [device notifications](web-push.md)
in Settings. They continue after sign-out. Remove a lost device separately
from ending its login. Web Push also supports permission change links with a
`chr_` ID. The browser remembers whether to suppress polling notifications.

## Security model

The dashboard is a **separate auth surface** from the Phoenix API. It does
not use bearer tokens or session tokens. Instead:

- **Cookie auth**: HMAC-signed JSON payload with expiry, CSRF token, and
  session nonce. `HttpOnly`, `SameSite=Strict`, and `Secure` (when HTTPS detected).
- **Password**: stored as a bcrypt hash in config; the plaintext never
  appears there.
- **Several logins, each listed**: up to 5 browsers can be signed in at
  once (a desktop and a phone, say). The Sessions page lists each one and
  can sign it out. A 6th login signs out the one used least recently, so
  the password holder is never locked out. Logins live in server memory:
  logout and sign-out end them on the server, and a restart ends them all.
- **Rate limiting**: Exponential backoff per source IP after 5 failed
  attempts (1s base, 60s cap). Rate-limited and failed attempts are
  logged to the audit trail.
- **CSRF**: Every mutation (approve, deny, revoke, logout) requires a
  token from the signed cookie. Validated with `hmac.Equal`. A POST a browser
  marks as coming from another site (`Sec-Fetch-Site`, or `Origin` in older
  browsers) is refused before that.
- **Recent password, or a passkey tap**: showing, copying, adding or changing a
  secret needs the password to have been typed in this browser in the last 5
  minutes. A login counts; after that the page asks again. Once you added a
  [passkey](passkeys.md), each of these, every approval and every Settings
  switch takes one passkey tap instead (or the password, logged and pinged). The window does not grow with use.
  Typing it again moves the login to a new cookie, so a copied old cookie stops
  working. Wrong passwords count in the same rate limit as logins, per address
  and per login, and parallel guesses count one by one.
- **Values**: a value leaves the server only as the answer to a POST that passed
  the cookie, CSRF token, same-origin and recent-password checks and the path's
  policy rule, and only after its audit line was written. It is never in a page's
  HTML and never cached. On screen it hides after 20 seconds and when you leave
  the page or switch apps.
- **Showing is off until its owner turns it on**, for new installs and upgrades
  alike, and only the config file can allow it. The Settings page can switch
  it off and on again within that, so a stolen dashboard password cannot go past
  it. See [Showing and copying secrets](#showing-and-copying-secrets).
- **Ping**: every secret shown or copied pings the owner (one ping per secret and
  login per 5 minutes).
- **Headers**: every response forbids framing, runs only the dashboard's own
  script files (Content-Security-Policy) and, except for static files, is
  `no-store`.
- **No API proxy**: The dashboard reads stores directly via a `Deps`
  struct. It never calls the `/v1/` API endpoints, so API auth
  (bearer tokens) is not involved.

### What the dashboard can do

| Action | Risk level | Notes |
|--------|-----------|-------|
| Find secrets | Medium | Every name, description, tag, username and link |
| Show or copy a secret value | **High** | Off until `dashboard.reveal` is `true`. Recent password, policy rule and audit line needed; pings the owner |
| Add a secret, set a new value | **High** | Recent password; a new value needs a confirm, the old one is gone |
| Edit description, tags, username, link | Medium | Recent password; the value is not touched |
| View agent names | Low | Names only, no tokens |
| View active sessions | Medium | Exposes agent names, roles, IPs |
| Revoke sessions | Medium | Immediate effect, audited |
| View pending access requests | Medium | Exposes agent names, paths, IPs, reasons |
| Approve access requests | **High** | Grants an agent temporary use of exact secret paths |
| Deny access requests | Medium | Starts a 10-minute cooldown on those paths |
| Revoke grants | Medium | Immediate effect; does not recall values already used |
| View audit log | Medium | Full access to audit trail |
| View role config | Low | Read-only |
| Switch features on the Settings page | **High** | Only what the config file allows. Recent password, audit line first, and an alert |

Values and approvals are the highest-risk actions. Access-request approval goes through the API server's shared approval
function (`ApproveAccessRequestAs`), so it applies exactly the API's
re-checks against the current config. Deny and revoke call the grant store,
as the API does. This is the one place the dashboard reaches into the API
server rather than a store, and it is deliberate: one copy of the checks.

### What the dashboard cannot do

- Delete secrets
- Create or modify agents
- Change the config file, or go past it (see [Settings](#settings-dashboardsettings))
- Modify ACLs or policies

## Transport security

The dashboard session cookie carries admin-equivalent access to session
and access-request management. Protecting it in transit is critical.

### Default: loopback only

If `server.listen` is `127.0.0.1:9090` (the default), the dashboard is
only reachable from the server host itself. This is safe for local-only
operator access — plain HTTP on loopback never touches the network. Use
SSH port forwarding for remote browser access:

```bash
ssh -L 9090:127.0.0.1:9090 user@phoenix-host
# Then open http://127.0.0.1:9090/dashboard/ in your browser
```

### Network access: native HTTPS

If other machines need to reach the dashboard, turn on the server's HTTPS
endpoint (`--init` already wrote the rest of the block):

```json
{ "https_listener": { "enabled": true } }
```

It uses the `--init` server certificate (import `ca.crt` into the browser's
trust store or accept the certificate), and the cookie gets `Secure`
automatically via `r.TLS != nil`. Browse to `https://<host>:9443/dashboard/`.

### Network access: TLS reverse proxy

Alternatively, deploy behind a TLS-terminating reverse proxy
(Nginx, Caddy, NPM, Traefik):

```
Browser --[HTTPS]--> Reverse Proxy --[HTTP]--> Phoenix (127.0.0.1:9090)
```

List the proxy's address, as Phoenix sees it, in `dashboard.trusted_proxies`,
and have the proxy set two headers (nginx shown; most proxies send both by
default):

```json
{ "dashboard": { "trusted_proxies": ["127.0.0.1"] } }
```

```nginx
proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
proxy_set_header X-Forwarded-Proto $scheme;
```

Entries are IP addresses or CIDRs (host names and `0.0.0.0/0` are refused).
Use `127.0.0.1` (and `::1`) for a proxy on the same host and the proxy's own
address for one on another host. With two proxies in a row, list both. Phoenix
reads `X-Forwarded-For` only from a listed address, and takes the right-most
address in it that is not itself listed, so a visitor cannot choose it. Restart
after changing it.

**List only addresses that nobody but your proxy can connect from.** Whoever
connects from a listed address can name any address for themselves. In Docker,
give the proxy a fixed address on a network it shares with Phoenix and list
that one address, not the whole network: other containers are on it too. Do not
list a Docker gateway such as `172.17.0.1` if the port is also published to
visitors directly, because they appear under the same address.

**Without this setting everything still works**, but Phoenix cannot tell
visitors apart: logins and approvals show the proxy's address, and everyone
behind the proxy shares one login lockout, so one person's wrong passwords can
make the others wait (up to 60 seconds since the last wrong password;
signed-in browsers are not affected). The server log says
`Dashboard: ignored X-Forwarded-For from <address>` for the first ten peers that
send the header: if that is your proxy, that is the address to list.

`X-Forwarded-Proto: https` is believed whoever sends it: it sets the cookie's
`Secure` flag, refuses posts from an `http://` page when the browser sends only
`Origin`, and leaves out the plain-HTTP warning on secret pages. It only affects the sender's own requests,
so there is nothing to gain from a lie.

The server itself binds to loopback. The API never reads these headers.

### Not acceptable

Do not expose the dashboard over plain HTTP on a network you do not
fully control. The session cookie would be transmitted in cleartext,
making session hijacking trivial. If the dashboard is enabled on a
non-loopback plain HTTP bind, the server logs a prominent
`INSECURE TRANSPORT` startup warning that names the dashboard cookie
exposure — it warns and continues; fixing the config is on you.

## Configuration

New installs have the dashboard on: `phoenix-server --init` asks for its
password (or generates one and shows it once) and writes only the bcrypt hash.
To turn it on for an older install, or to change the password, generate a hash
(yourself, not through an agent):

```bash
phoenix-server --hash-password
# Enter dashboard password: ****
# Confirm dashboard password: ****
# $2a$10$...
```

Add the hash to your server config:

```json
{
  "dashboard": {
    "enabled": true,
    "password_hash": "$2a$10$...",
    "session_ttl": "4h",
    "reveal": false,
    "notify_on_reveal": true
  }
}
```

| Field | Type | Description |
|-------|------|-------------|
| `enabled` | `bool` | Enable the dashboard at `/dashboard/` |
| `password_hash` | `string` | bcrypt hash of operator password |
| `session_ttl` | `string` | Browser session lifetime (default `4h`) |
| `trusted_proxies` | `[]string` | Reverse proxies (IPs or CIDRs) whose `X-Forwarded-For` is believed. Unset: nobody. See [TLS reverse proxy](#network-access-tls-reverse-proxy) |
| `reveal` | `bool` | Show and copy secret values (default `false`) |
| `notify_on_reveal` | `bool` | Ping the owner when a value is shown or copied (default `true`) |
| `settings_path` | `string` | Where the Settings page saves what it switched off (default: `dashboard-settings.json` next to the ACL file) |
| `passkey_origin` | `string` | The exact https address the dashboard is opened at, such as `https://phoenix.example.com`. Turns on passkeys; see [passkeys.md](passkeys.md) |
| `passkey_password_fallback` | `bool` | Let the password do what a passkey tap does, logged and pinged each time (default `true`). The Settings page can switch it off within this; see [passkeys.md](passkeys.md#the-password-fallback) |

`password_hash` is required (generate it with `phoenix-server
--hash-password`). The old `pin` field was removed: it stored a short
plaintext secret in config, and a config that still sets it will not start.

Up to 5 dashboard logins can be active at once; see
[Sessions](#sessions-dashboardsessions). `session_ttl` is how long each
login lasts from when it signed in. The old `allow_multi_login` setting
and the Force Login button are gone (several logins are always allowed);
a config that still has `allow_multi_login` refuses to start until the
line is deleted.

### Showing and copying secrets

Off by default. Finding, adding and editing work without it; where **Show** and
**Copy** would be, the page says it is off and which line to put in which file.

With it on, the dashboard password opens every secret that no policy rule
withholds. Decide that knowing who and what can read the password. To turn it on:

1. Make sure only you know the dashboard password. If it was shared, or an agent
   can read it, change it first: put the output of `phoenix-server
   --hash-password` in the config as `dashboard.password_hash`.
2. In the config file, change `"reveal": false` inside `"dashboard"` to
   `"reveal": true`. If there is no `"reveal"` line, put `"reveal": true,` right after `"dashboard": {`.
3. Set up [notifications](access-requests.md#notifications) if you have none, so
   you are pinged.
4. Restart the server. The log says `Dashboard: showing secrets is ON` and
   whether a ping goes out. The **Secrets** page now has Show and Copy.

`phoenix-server --init` asks once when run at a terminal (default no). Without a
terminal it stays off. A secret whose rule blocks the dashboard (`require_sealed`,
`source_ip`) stays blocked when showing is on.

**The webhook ping** says which secret was shown or copied, and the device, address and
login that did it. Never the value. One ping covers the same secret and login for
5 minutes, so showing and then copying it is one ping. It goes to
`access_requests.notify_url` (with its token and link settings), also when access
requests are off. `notify_include_paths` does not apply: the secret's name is
always in it, so anyone who can read the notification topic sees the name. Turn
the ping off with `"notify_on_reveal": false` or on the Settings page (Look
alerts); request notifications are not affected. The audit line is always written and has no switch. A ping that fails
never stops anything; the server logs it and the next show or copy tries again.
The page warns when neither a webhook nor a security-alert device is available. Device notifications never include secret names.

The password is stored as a bcrypt hash — the plaintext never appears
in config. Config validation rejects non-bcrypt values in `password_hash`
to prevent accidental plaintext storage. An agent reading the config file
sees only the hash, which cannot be used to authenticate.

### Passkeys

With `passkey_origin` set, you can add passkeys (fingerprint, face or phone
PIN) on the **Passkeys** page, sign in with one, and from then on each show,
copy, change, approval and Settings switch takes one tap. The first one needs a
one-time code from `phoenix-server --passkey-code`. Everything about them,
the password fallback and what an operator needs: [passkeys.md](passkeys.md).

## Pages

On a desktop every page is in the sidebar. On a phone the bar at the bottom
has Home, Secrets, Approvals and **More** (`/dashboard/more`), which lists the
other pages and Sign out.

### Overview (`/dashboard/`)

A search box for secrets, then status cards showing secrets count, agent count and active sessions. Server uptime and session-enabled status. Table of
the 10 most recent audit entries.

Also an **Access Requests** card with the pending count, and a red banner
when the grants file or grant audit events are degraded.

### Secrets (`/dashboard/secrets`)

The list filters as you type, over name, description, tags and username; every
word must match. Open a secret to see its description, tags, username, link,
who set the value and when, and who may read it (agents by permission, agents
with temporary access, and the path's policy rule). "Hidden from agents" marks a
secret that a [rule](policy-and-attestation.md#hidden-secrets) leaves out of
agents' lists; here you always see it.

- With showing off (the default) the page says so in place of the next two.
- **Show** puts the value on screen for 20 seconds. **Copy** copies it without
  showing it. **Copy password and open the page** does both steps of a login;
  the site it opens is named under the button. Nothing ties the password to that
  site: look at the name before you paste. What you copied stays on the
  device's clipboard.
- If the page says a rule stops it, the path's policy needs sealed delivery or
  another machine. Rules hold here for showing, copying and setting a value,
  not for finding a secret or editing its details. `source_ip` is checked
  against the network connection, so behind a reverse proxy that is the
  proxy's address.
- **Add secret**: paste, type or generate a value. Names are a folder, a slash
  and a name. Adding never overwrites.
- **Edit details** changes description, tags, username and link only.
- **New value** replaces the value after a confirm. The old one is gone.

With the 1Password backend, secrets can be found and shown but not changed.
Finding them reads the vault's items into the server's memory, as listing does.

### Requests (`/dashboard/requests`)

Everything about access requests on one live page: what is waiting (answer
with **No**, **Once**, **15 minutes** or **Always**; an agent that wants to
see a value, not only use it, gets just the first two), what is open now with
**Revoke**, what is on Always with **Remove**, what expired unanswered, and
history. Details in [Access requests](access-requests.md#in-the-dashboard). A card
says when the request brings the agent's first key, which any yes registers.

New requests show up within about two seconds on every open dashboard page: in
the list here, as a popup elsewhere. The script polls
`/dashboard/requests/feed`; nothing needs changing in a reverse proxy. Polling
does not count as using the dashboard, so an open tab does not keep its login
from being the least recently used one.

A notification (for example through ntfy) links to
`/dashboard/requests/<req_id>`. If you are not logged in, the login page brings
you back to that request. For a webhook, set `access_requests.notify_url` and
`notify_dashboard_url` (see [Access requests](access-requests.md#notifications)).

`/dashboard/approvals` and `/dashboard/grants`, the two pages this replaced,
redirect here.

Changes to an agent's permissions or to a rule for secrets that wait for a
person show here too, under "Permission changes waiting for you": the change in
words, the rules now and after a yes, and **Approve** or **No**. Approve applies
it at once. See [Permission changes](permission-changes.md#approving).

### Sessions (`/dashboard/sessions`)

**Dashboard logins** at the top: one row per signed-in browser with its
device (for example "Chrome on Android", from the User-Agent; hover for
the full string), the IP of its last request, when it signed in, when it
was last used and how long until it expires. Your own browser is marked
"this device". **Sign out** ends that login at once; signing out your
own works like Logout. At most 5 logins exist; a new one past that signs
out the least recently used.

**Agent sessions** below: table of active role sessions: ID (truncated), role, agent, source IP,
bootstrap method, created time, TTL remaining (color-coded), and a
Revoke button.

Filter bar: role dropdown and agent text search. Filters are query
params handled server-side.

### Audit (`/dashboard/audit`)

Table of audit entries: timestamp, agent, who, host, authority, attested,
action, path, status (green/red dot), IP, session ID, reason. Filters for
agent, who, host, authority, status (allowed/denied), and result limit
(50/100/500). Filters match whole values. The agent filter also finds lines
under the identity's former names and says so.

`no (declared)` under Attested means an admin gave the identity that who or
authority and nothing checked it; a `-` means the line has no such field, as
in lines from before v0.25.0. See
[Who, authority and kind](authentication.md#who-authority-and-kind).
 Secret paths are always shown in full and
wrap on narrow screens. Filters run on the server while it reads the
log backwards from the newest entry, so "denied, 50" shows the newest 50
denied entries. The search covers the current file and the newest archive,
up to 64 MB; when that cut it short a note above the table says older
entries were not searched (see
[Audit log rotation](configuration.md#audit-log-rotation)).

A permission or rule change shows what changed, its change id (for
`phoenix changes undo`) and who approved it under the path.

The audit page auto-refreshes every 30 seconds via client-side fetch.

### Roles (`/dashboard/roles`)

Read-only cards for each configured role: name, namespace pills, action
pills, bootstrap trust pills, and flags for seal key, max TTL, and
attestation requirements.

### Settings (`/dashboard/settings`)

Every feature in plain words: whether it is on, what it does, where that comes
from, what else is missing (such as a `notify_url` for alerts), and the exact
config line that changes it. `phoenix status` shows admins the same list.

**The config file allows; the page switches within it.** Every switch moves its
feature to the safe side only: off for something that gives access, on for a
protection the config leaves off. The page can undo its own switch, but a stolen
dashboard password cannot get past what the config allows.

| Switch | There when the config | Switched to the safe side |
|--------|-----------------------|---------------------------|
| Find secrets | has the dashboard on | The secrets pages are closed; nothing is shown or changed there |
| Add and change secrets | has the dashboard on and Phoenix's own file | Read-only |
| Show and copy secrets | has `dashboard.reveal: true` | Nothing is shown or copied |
| Agents use secrets without seeing them | does not set `agents.use_without_seeing: true` | On (as in new installs): agents are told to use a secret or ask for a look. See [Use without seeing](use-without-seeing.md) |
| Access requests | has `access_requests.enabled: true` | No requests or approvals; access approved for a time and open SSH logins stop; Always rules keep working |
| Always as an answer | allows access requests | Only new Always answers stop |
| Sealed delivery only | allows access requests and has `require_sealed: false` | On: answers from now on are sealed |
| Same machine only | allows access requests and has `bind_source_ip: false` | On: answers from now on work only from the asking address |
| Answering from the command line | lists `approvers` | Only the dashboard answers |
| Request, look and settings alerts | has a webhook or a device receiving that category (look alerts: `notify_on_reveal` not `false`) | No message. Turning one off sends a last one first |
| Secret names in request alerts | has `notify_include_paths: true` | The names are left out |
| Link in alerts | has a `notify_dashboard_url` | The link is left out |
| Agent sessions and roles | has `session.enabled: true` | No new sessions; session tokens get `SESSIONS_OFF` until it is on again, also for a read already under way |
| SSH logins | has `ssh_ca.enabled: true` | Nothing is signed; open logins end within about 30 seconds |
| Local service | always | Every machine's local service gets `LOCAL_SERVICE_OFF` (its callers see `NOT_SET_UP`), also for a read already under way |
| Reverse proxies | lists `trusted_proxies` | `X-Forwarded-For` is ignored; every visitor counts as the proxy |

No switch: the audit log (always written), the dashboard and HTTPS (switching
them off here could lock the page out), plain HTTP (the server's own tools use
it), agent tokens (everybody signs in with one), policy rules and the deny list
(only the config file holds them), the alert token (alerts without it could go
to anyone), where the secrets are kept, and browser notifications (each browser
decides). Their rows give the config line instead. Where following that line
would make the server refuse the config, because something else in it is wrong,
the row names what to fix first.

Each change needs the password typed in the last 5 minutes (with
[passkeys](passkeys.md), a tap), is written to the audit log first, and sends an alert wherever `notify_url` points, unless settings
alerts are switched off. Turning an alert off sends that alert before it stops. An alert
that fails does not block the change; the page and the audit log say it failed.
Devices with security alerts also receive settings notices. A queued device alert does not guarantee delivery.

A change takes effect at once, without a restart. A secret being read or a
request being answered at that moment is checked again before anything is handed
over or saved. An open request card gains or loses its Always button within
seconds; tapping an old one is refused. An alert about something that happened
while alerts were on is still sent. The config file is read at start, so a change there needs a
restart.

**Where it is saved:** `dashboard-settings.json` next to the ACL file (mode 0600),
only what was switched. `--init` makes it, with "Agents use secrets without seeing
them" on; an older install has no file until something is switched, so a
read-only config is fine but the data folder must be writable. Deleting the file
and restarting undoes every switch, that one too. A server older than v0.26.0 ignores it, so
after a downgrade everything the config allows is on. If the file cannot be read,
the server starts with every switch on its safe side (alerts and the link in
them stay on), logs a warning, and the page says so; the first change writes a new file.
Don't edit it by hand: any other layout counts as damaged.

## Audit trail

All dashboard actions are logged to the same audit trail as API actions.

| Action | Status | Agent | When |
|--------|--------|-------|------|
| `dashboard.login` | allowed | `dashboard@<ip>` | Successful login. Metadata `dashboard.auth`: `password` or `passkey` |
| `dashboard.login` | denied | `dashboard` | Failed login (invalid credentials) |
| `dashboard.login` | denied | `dashboard` | Rate-limited login attempt |
| `dashboard.login_evicted` | allowed | `dashboard@<ip>` | A new login pushed out the least recently used one (path = its ID, IP = its last IP) |
| `dashboard.login_revoke` | allowed | `dashboard@<ip>` | A login signed out from the Sessions page (path = its ID) |
| `dashboard.reauth` | allowed / denied | `dashboard@<ip>` | Password typed again for secrets: right, wrong, or rate limited |
| `read_value` | allowed / denied | `dashboard@<ip>` | A secret shown or copied, or refused (`attestation`, `reveal_off`, or `signed_out` when the login ended, or its cookie was replaced by typing the password again, during the read). Metadata `dashboard.use`: `show` or `copy` |
| `write` | allowed / denied | `dashboard@<ip>` | A secret added or given a new value, or refused by a policy rule |
| `describe` | allowed | `dashboard@<ip>` | Description, tags, username or link changed (metadata `changed`) |
| `dashboard.logout` | allowed | `dashboard@<ip>` | Explicit logout |
| `dashboard.auth` | denied | `dashboard` | Expired, invalid, or signed-out cookie |
| `dashboard.csrf` | denied | `dashboard` | CSRF token mismatch on a POST action, or a POST from another site (`cross_site_request`) |
| `settings.change.attempt` | allowed | `dashboard@<ip>` | A switch on the Settings page is about to change (path = the switch, metadata `to`) |
| `settings.change` | allowed / denied | `dashboard@<ip>` | It changed, or was refused (`not_allowed_by_config`, `signed_out`, `password_too_old`, `store_write_failed`). Metadata `saved: unconfirmed` when the disk could not confirm it, `replaces_damaged_file` when the old file could not be read |
| `settings.alert` | denied | `dashboard@<ip>` | The alert about a change could not be sent (`alert_failed`) |
| `session.revoke` | allowed | `dashboard@<ip>` | Session revoked |
| `access_request.approved` / `.denied` | allowed | `dashboard@<ip>` | Access request decided (plus an `.attempt` line before it) |
| `access_request.approve` | denied | `dashboard@<ip>` | Approval refused by a re-check (reason = code) |
| `grant.revoked` | allowed | `dashboard@<ip>` | Grant revoked |
| `dashboard.passkey`, `dashboard.passkey_fallback`, `dashboard.passkey_add`, `dashboard.passkey_remove`, `dashboard.passkey_code` | allowed / denied | `dashboard@<ip>` | Passkey taps, the password used instead, passkeys added and removed, one-time codes; see [passkeys.md](passkeys.md#what-is-logged) |

The secrets and settings actions, `dashboard.login` and `dashboard.reauth` carry metadata
`dashboard.login`: the ID of the login that did it, the same on every line. Once
passkeys are in force, a secret or settings line also carries `dashboard.auth`:
`passkey`, or `password_fallback` when the password stood in for a tap. An
approval's tap or fallback is the `dashboard.passkey` or
`dashboard.passkey_fallback` line just before it.

Post-login actions use `dashboard@<client_ip>` for per-operator forensic
distinction. Pre-login events (failures, rate limiting, expired cookies)
use `dashboard` since there is no authenticated identity.

Missing-cookie redirects (e.g., a first visit to `/dashboard/`) are not
logged — they are normal navigation, not security events. Only present-
but-invalid cookies generate `dashboard.auth` denied entries.

## Deployment checklist

Use this checklist when enabling the dashboard on an existing Phoenix server.
(`--init` did steps 2 to 4 on a new one.)

1. Choose transport mode:
   - [ ] Loopback only (`server.listen: "127.0.0.1:..."`, the default), or
   - [ ] Native HTTPS (`"https_listener": {"enabled": true}`), or
   - [ ] TLS reverse proxy in front of a loopback bind

2. Generate password hash: `phoenix-server --hash-password`

3. Add config:
   ```json
   { "dashboard": { "enabled": true, "password_hash": "$2a$10$..." } }
   ```

4. Protect config file: `chmod 600 /data/phoenix/config.json`

5. Restart server, verify log line: `Dashboard: enabled at /dashboard/`

6. Open browser, verify login page loads at `/dashboard/login`

7. Login, verify all pages render (overview, secrets, approvals, grants, sessions, audit, roles, settings), and
   open a secret. With `reveal` on, press Show and check that the ping arrives

8. Test approval flow end-to-end if access requests are on:
   - Have an agent ask (`phoenix request <path> --reason "test"`)
   - Approve from the dashboard
   - Verify the grant appears on the Grants page
   - Verify audit entries for the approval

9. Verify audit trail shows `dashboard@<your-ip>` entries

10. From a different machine, verify the dashboard is **not** reachable
    over plain HTTP (unless you explicitly chose loopback-only)

## Related docs

- [Configuration](configuration.md) — config field reference
- [Access Requests](access-requests.md) — the approval workflow
- [Authentication](authentication.md) — API auth model (separate from dashboard)
- [Threat Model](threat-model.md) — dashboard attack surface
- [LAN Deployment](lan-deployment.md) — multi-host setup
