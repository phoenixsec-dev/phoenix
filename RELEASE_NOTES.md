# Release Notes

## v0.30.0

In short: agents can find out what to ask for. A new agent sees every secret's
name and description and reads no value until you allow it.

**Before upgrading:** `source_ip` and `require_sealed` rules used to keep a name
out of the lists of agents they refuse; from now on they guard only the value. If
you rely on that for some names, hide them as part of the upgrade, so there is no
moment in between:

1. Keep a copy of the policy file and stop the old server.
2. In the policy file, add `"hidden": true` to those rules and leave the rest of
   each as it is: `"infra/*": {"source_ip": ["192.0.2.0/24"], "hidden": true}`.
3. Check it with the new binary, `phoenix-server --check-config --config
   <config>`, then start the new server.

An older server refuses to start on a policy file that uses `hidden`, so to go
back, put the copy back together with the old binary. Nobody's access list
changes.

- **Agents use secrets without seeing them.** With this on, an agent that runs
  `phoenix get`, `resolve` or `export`, or their MCP tools, is told to use the secret
  with `phoenix exec` or to ask a person for one look
  (`phoenix request <path> --look`), so the value stays out of its chat history. It
  prevents accidents; it does not stop a hostile agent.
  See [Use without seeing](docs/use-without-seeing.md).
  **New installs have it on. Upgraded installs have it off and nothing changes** until
  you switch it on the Settings page. `phoenix audit --would-refuse` first shows which
  identities it would affect. Every identity counts as an agent unless its kind is
  `person` or `service`, your own `admin` included.
- The Go, Python and TypeScript SDKs now expose the [reason and next step](docs/integrations.md#handling-sdk-refusals)
  for a refused read, including each failed reference in a batch. Go's `Resolve`
  now includes the code in the error text. Use the `Code` field to handle it.
  Programs that read values themselves need a `service` identity when use without
  seeing is on.
- **A short guide for agents.** The skill (`phoenix-skill/SKILL.md`) now covers only what an
  agent needs: find a secret, use it, ask for access, make one, log in to another machine,
  and what each refusal means. [Teach your agents Phoenix](docs/agents.md) is new: five
  lines to paste into any agent's instructions, how to install the skill, and what an agent
  that manages Phoenix may and may not do, which used to be in the skill. **Replace your
  copy of the skill,** and point an agent that manages Phoenix at that page.
- **Refusals say what to do next in more cases:** a login Phoenix does not accept, no login
  at all, a server that can't be reached, a request that isn't needed, and a path you may
  not write to. The MCP tools name the tool to use next, and their descriptions are shorter.
- With use without seeing on (new installs by default), agent scripts need
  `phoenix set --overwrite` to replace a secret. Upgrades keep the old default
  until you enable the setting. Anyone can use `--new` to create only.
  Imports report an error if a replacement was refused, even if other items succeeded.
- `set`, `generate`, `delete`, imports and MCP generation now present the public
  seal key. **Upgrade clients before the server** if they write through a role
  session bound to a key. Older clients omit the required header. When switching
  tokens, change or unset `PHOENIX_SEAL_KEY` to avoid sending another identity's key.
- `phoenix verify` checks literal `#`, `%`, `?` and quoted spaces in names.
  It fails on references it cannot check instead of accepting a shorter path.
- Release archives include `phoenix-skill/SKILL.md`. Run `phoenix skill` to
  print the guide that matches your installed CLI.
- `phoenix ssh --request-only` returns a request id without waiting for a
  decision. Use `--request-id` after approval to log in under just that approval.
- **`phoenix generate <path>`** makes a random secret and stores it without showing it
  to anyone. MCP: `phoenix_generate`.
- The audit log says how a value was read (`read_as`: `exec`, `verify` or `openclaw`).
- An identity recorded as an agent can no longer change its own kind to `person` or
  `service`.
- **A new agent lists names and descriptions by default.** `phoenix agent create
  <name>` without `--acl` (API: without `permissions`) gives `*:list`: every
  name, description, tag, username and link, never a value. For an agent that
  sees nothing: `--acl none` (API: `"permissions": []` or `null`). An API client
  that left `permissions` out to get an agent without access must now send `[]`.
- **Agents you already have keep exactly what they have.** To give one the same
  view: `phoenix agent permissions <name> add "*:list"`.
- **[Hidden secrets](docs/policy-and-attestation.md#hidden-secrets).** A policy
  rule with `hidden` leaves secrets out of every agent's lists, searches and
  counts: `phoenix policy set <path> --hidden`. `policy set` replaces the whole
  rule on that path, so repeat the limits it has (`--source-ip`,
  `--require-sealed`, `--request-only`). It applies at once, is logged and can be
  undone. An agent that knows the exact path can still request it.
  The dashboard shows it, marked. Off unless you set it.
- **Rules about where or how a value is read no longer hide the name.** An agent
  at the wrong address sees the secret in its list, and the refused read says why.
- **Clearer answers.** Naming a folder without its slash (`GET
  /v1/secrets/app`, `phoenix info app`) says how to list it instead of "access
  denied". A refused read of a secret the agent can see says so. An empty
  `phoenix list` says on stderr what that can mean.
- `phoenix-server --check-config` now rejects a directory at `store.path`,
  just as startup does.
- A missing access list no longer hides a missing machines file when the
  audit history shows machines were in use.
- Offline `phoenix emergency get` now names the missing store file when it
  cannot find `store.json`.
- The file backend now refuses to start with a missing secret store, even
  when the audit log is also gone. `--check-config` reports the same problem.
  New installs still use `--init`. Before upgrading a hand-written setup
  or an unused pre-v0.25.0 installation without a store, follow the
  [steps to start empty](docs/configuration.md#a-missing-store-access-list-or-machines-file).
- [Local service sockets](docs/local-service.md#ask-for-temporary-access) can
  list names and descriptions, inspect metadata, request temporary read
  access and use it with `phoenix exec`. Upgrade the server, service and CLI
  together. After a lost reply the CLI stops even on an ordinary `exec`
  because it cannot know whether a grant use was spent. Sealed
  reads need the identity’s admin-registered key in the workload.
- `phoenix exec` now consistently exits with 69 when its timeout expires
  waiting to connect to the local service.
- **A machine can recognize a coding agent without a token file.** `phoenix machine
  recognize nas --login dev --program claude-code --folder /srv/web --as web` makes Claude
  Code, running as `dev` in that folder, the identity `web`. Codex, Gemini CLI, OpenCode
  and any program you name by its path work too. The names cover the makers' own
  installers, npm, Bun, Homebrew and system packages
  ([the list](docs/local-service.md#where-phoenix-looks-for-the-program)). Where a coding
  agent's sandbox keeps `phoenix` from the socket, it says that instead of reporting the
  service as down, and the guide has [the choices](docs/local-service.md#inside-a-coding-agents-sandbox). On a login that agents share this is a
  name tag, not a wall; a login per agent is the wall.
  [How it works, and who shares an approval](docs/local-service.md#recognize-a-coding-agent).
  It needs Linux 6.5 or later on the machine. Run `install-local.sh` again there: it adds a second, very
  limited process. `phoenix-local doctor` says whether it works. Tokens and sockets
  go on as before.
- **Going back** — new or remapped sockets add `mapping_id` to `machines.json`.
  Older servers reject that field and cannot enforce socket grant isolation.
  Before upgrading, back up the server state securely. A rollback needs a
  compatible, consistent backup. Review removals and revocations before
  allowing clients back in.

## v0.29.0

Enable [device notifications](docs/web-push.md) in Settings over HTTPS to
hear about waiting requests even when the dashboard is closed. Tap an alert
to open the request. Approving it still takes a separate confirmation.

Requests use generic lock screen text by default. Each device can opt in to
security alerts and previews showing the agent and action. Signing out keeps
notifications on. Use **Stop on this device** or remove it from another device
to stop delivery.

Settings shows [delivery timings](docs/web-push.md#check-a-missing-or-late-alert)
and explains when a push provider rejects an expired subscription. Alerts can
appear without fetching an icon from the server. The installed dashboard waits
for the window to have focus before asking for your passkey.

Back up `dashboard-push.json` securely alongside the ACL after setup. Disable
push and webhooks or block outbound traffic before starting a restored copy.

## v0.28.2 (2026-12-18)

- Agent administrators can no longer create, replace, delete or change tokens
  for [configured API approvers](docs/access-requests.md#protecting-api-approvers).
  Check who holds existing tokens and rotate any in doubt through the ACL file.

- The 1Password backend now requires the exact, unique path from `phoenix list --names`
  for reads and approvals. Before upgrading, check rules and references,
  including `access_requests.notify_token_ref`, for alternate spellings.
  Upgrade the MCP client with the server for sealed policy checks.

- The installed dashboard can ask for your passkey when your session ends
  and return you to the request you opened. Approvals still need a separate tap.

## v0.28.1 (2026-12-07)

In short: request-only secrets. A policy rule (`request_only`) makes a secret
readable only through a request a person approves (Once or a time); no standing
permission reads it, admin included, and taking the rule off always needs a
person.

**Before upgrading:** nothing is required; nothing is request-only until you set
it with `phoenix policy set <path> --request-only`. A request-only path may not
also be in `access_requests.deny_paths`: the server refuses that combination at
start and on `--check-config`. A policy file that uses `request_only` makes an
older server refuse to start, so roll the policy file back with the binary.

### New: request-only secrets

Some secrets are too powerful for any agent to hold standing access. A policy
rule with `"request_only": true` makes them readable by agents only through an
access request a person approves, Once or for a time. See
docs/policy-and-attestation.md#request-only-secrets.

- **No standing read:** no identity's own permission reads the value, `*:admin`
  and `*:read_value` included, nor do role sessions, a machine's local service or
  an Always answer. They get the new denial code `REQUEST_ONLY` (`next_step:
  request_use` where the caller can ask), from get, resolve, `phoenix exec`, MCP
  and the SDKs alike. A grant reads it and still passes the path's `source_ip` and
  `require_sealed`.
- **Find and ask:** the name and description still list; a request is filed
  even when the ACL allows the read; the request card says "Request-only" and has
  no Always. Write and delete follow the ACL, and the dashboard opens it as before.
- **Any matching rule counts:** a narrower rule without the flag does not undo it.
  A rule with only `request_only` never hides a wider rule's address or sealing
  limit, and a hand-written one on a pattern that matches nothing fails to load.
- **Taking it off always needs a person:** removing the rule, setting it without
  the flag, undoing the change that added it, or `phoenix reload policy` of a file
  that drops it waits on the Requests page, even for `admin` on `policy` with
  `self_widen: "live"`. Adding it is an ordinary change.
- **No dead ends:** request-only on a path in `access_requests.deny_paths` is
  refused when the rule is set, at reload, at start and by `--check-config`.
- **Shipped on, nothing set:** no secret is request-only until you say so. On a
  running server: `phoenix policy set <path> --request-only --reason "why"`
  (`policy set` replaces the whole rule on that pattern, so repeat its other
  limits). MCP: `phoenix_policy_rule` with `request_only: true`.

## v0.28.0 (2026-12-06)

In short: passkeys on the dashboard. Sign in, show secrets and approve requests
with your fingerprint, face or phone PIN; the password stays a fallback that is
logged and pinged, and Settings can switch it off. A machine rule now wins over a
request, so nobody approves a request that could never work, and denials say
plainly which rule blocked a read and how an admin changes it. New `audit:list`
and `status:list` rights let an agent read the audit log without full admin.

**Before upgrading:** nothing is required. To offer passkeys, set
`dashboard.passkey_origin` to the https host name you open the dashboard at (never
an IP address), restart, and add the first passkey with the one-time code from
`phoenix-server --passkey-code`. A request from an address a `source_ip` rule
blocks is now refused at once (`ADDRESS_NOT_ALLOWED`); to allow a new machine,
change the rule (`phoenix policy add-source-ip`). `phoenix policy show <path>`
now shows the live rule; the old offline mode is `--file`.

### New: passkeys on the dashboard

Sign in, and open, change or approve, with your fingerprint, face or phone PIN
instead of the password. A passkey is a key your phone or computer keeps;
Phoenix stores only its public half. See docs/passkeys.md.

- **Shipped on:** with `dashboard.passkey_origin` set to the https address you
  open the dashboard at (a host name, never an IP address, with a certificate
  your phone trusts), the Passkeys page and the sign-in page offer passkeys.
  Without it, the Passkeys page says what's needed. `phoenix-server --init`
  asks for the address; the single-machine installer's next steps say how.
- **The first passkey needs a one-time code:** `phoenix-server --passkey-code`,
  as root or the account Phoenix runs as (any other login, an agent's included,
  is refused). It works once, for 15 minutes, and is logged and pinged. The same
  code gets you back in after losing every passkey. Adding more takes a tap of
  one you have; the password alone never adds a passkey.
- **One tap per action:** once you have a passkey, showing, copying and changing
  a secret, approving a request or a permission change, and each Settings switch
  take a tap tied to that one action. Saying No never does.
- **The password stays a fallback:** it can still do what a tap does. Each time,
  the audit line says `password_fallback` and you get a ping.
  `dashboard.passkey_password_fallback` (default `true`) allows it; the
  Settings page can switch it off and back within that.
- **Sign in with a passkey** beside the password. In the installed app it comes
  first.
- New audit actions: `dashboard.passkey`, `dashboard.passkey_fallback`,
  `dashboard.passkey_add`, `dashboard.passkey_remove`, `dashboard.passkey_code`.
  `dashboard.login` and the secret and Settings lines carry `dashboard.auth`.
- Before the first passkey nothing changes.

**Downgrading:** a Phoenix before this release ignores the passkey files, so
the dashboard goes back to the password alone.

### Changed: a request can't get around a machine rule

A policy rule with `source_ip` says where a secret may be read from. Before,
an agent on a machine the rule blocked could still ask for the secret, a person
could say yes, and the read failed anyway. Now the rule wins:

- Such a request is refused at once with `ADDRESS_NOT_ALLOWED`, naming the
  agent's own address (never the allowed ones). No card, no ping.
- A denial no longer suggests `phoenix request` for a path the caller's
  address can't read.
- A waiting request the rule now blocks is refused when someone answers it.
- To let a new machine in, change the rule (`phoenix policy add-source-ip`);
  an agent with `policy: ask` sends that to the Requests page.
- `require_sealed` rules don't block requests: they are about how a value is
  delivered, not where, and still apply to every read with a grant.
- A grant made before this that the rule blocks stays until it runs out, but
  every read with it is refused, as before.

### Changed: denials say plainly what blocked a read

- A read refused by a policy rule now says which kind of rule
  (`rule: source_address`, `sealed_only` or `attestation`) and, for an address
  rule, your own address (every policy denial carries `your_address`): "a rule on this path lets only certain machine
  addresses read it, and yours (192.0.2.1) is not one of them". It never lists
  the allowed addresses. The code is still `ATTESTATION_REQUIRED`.
- An identity with `admin` or `ask` on `policy` is also given the exact command:
  `phoenix policy add-source-ip '<pattern>' <your address>`.
- **New:** `phoenix policy add-source-ip <path> <ip,...>` (MCP:
  `phoenix_policy_rule` `op=add_source_ip`) adds addresses to a rule and keeps
  the rest of it, so nobody has to know or retype the list.
- A request refused by `deny_paths` says the path is on the server's never-ask
  list in its config, and that only a person changes that list.
- `phoenix policy show <path>` shows the live rule from the server (needs
  `admin` or `ask` on `policy`), like `phoenix policy rules`. The old file mode
  is `--file <policy.json>`; `PHOENIX_POLICY` is no longer read by `show`, and
  it says so when the variable is set. `phoenix policy test` is unchanged.

### New: a read-only right for the audit log and status

`audit:list` lets an identity read the audit log (`phoenix audit`), and
`status:list` the server status (`phoenix status`), without `*:admin`. Give them
live: `phoenix agent permissions <name> add "audit:list;status:list"`.

- They only read: neither answer holds a secret value, a token or a hash. An
  agent's seal public key in a request line shows as its fingerprint to them.
- Only a rule on exactly `audit` or `status` counts; `*:list` does not open the
  log. `audit:admin`, `status:admin` and `*:admin` work as before.
- Listing or ending other agents' sessions and machine admin still need `admin`
  on `sessions` and `machines`.
- A refusal now says which right is missing instead of "admin required".

## v0.27.1 (2026-11-30)

In short: the dashboard shows every time in your own time zone and says when
each request was asked. Pings about something waiting for you are now high
priority, so your phone can give them their own sound. A request waits an hour
for an answer by default instead of 15 minutes.

**Before upgrading:** nothing is required. A config that sets
`access_requests.request_ttl` keeps its value; remove it, or set `1h` or more,
to get the longer wait. Scripts that read the time column of `phoenix audit`
now get the machine's local time with its zone name instead of UTC.

### Changed: the dashboard shows times in your own time zone

Every time on the dashboard was printed in UTC, so you had to work out when
something happened. Now your browser shows each one in your device's own zone
and its usual 12 or 24 hour clock: "today 2:14 PM", "yesterday 9:02 PM",
"Nov 28, 2:14 PM", with the year only when it is not this year. Tap or hover
over a time to see the full date, time and zone name; tap again to go back.

- **Requests page:** every request says when it was asked. A waiting card shows
  "asked today 2:14 PM" next to the time left; expired, answered and permission
  change rows say both, for example "asked 2:14 PM, nobody answered by 2:29 PM".
- **Audit, Overview and Sessions:** "5m ago" now sits under the clock time
  instead of replacing it.
- **CLI:** `phoenix audit`, `phoenix changes` and `phoenix changes status` print times in
  the machine's own zone, with the zone's name, as `phoenix request` already did.
  Scripts that read the time column of `phoenix audit` get
  `2026-11-29 14:14:05 EST` instead of `2026-11-29T19:14:05Z`.

Nothing to set: the device's zone is the answer. Without JavaScript the
pages still show UTC.

### Changed: pings that wait for you are high priority

A ping about something waiting for a person (a secret request, a root login
request, a permission change an agent asks for) now goes to ntfy with
`Priority: high`. Pings that only report something already done keep the
default. The ntfy Android app gives each priority its own notification channel,
so you can give "an agent is waiting on you" its own sound;
[Access requests](docs/access-requests.md#a-sound-of-its-own-for-an-agent-is-waiting-on-you)
says how. Nothing to set on the server.

### Changed: a request waits an hour for an answer

People missed requests because 15 minutes is short when you are away from your
phone. A request now waits for a person for an hour by default
(`access_requests.request_ttl`, was 15 minutes). A request only asks: nothing is
given until a person says yes, and a yes still lasts only as long as the person
picks. **An existing config that sets `request_ttl` keeps its value;** new
installs and configs without it get `1h`. Agents are told not to sit on the
wait: `phoenix request` returns at once, and a pending status now says to check
again when the user says they answered or every few minutes. `--wait` and
`phoenix ssh` say that stopping the wait leaves the request open. An agent can
still have at most 3 requests waiting at once.

## v0.27.0 (2026-11-29)

In short: change agents' permissions and the policy rules live, without a
restart. Each agent either applies its changes at once or asks a person on the
Requests page, and every change is logged and can be undone. Also a recommended
install for running Phoenix on the same machine as your agents (a hardened
systemd service under its own login), leftover temp files removed at start, and
security fixes, among them one token that could log in as two identities.

**Before upgrading:** run the new `phoenix-server --check-config` on your config.
It now refuses a config that names a file like one of the server's temp files.
**The server refuses to start if two identities in `acl.json` share a token.**
That only happens through a hand edit; [Authentication](docs/authentication.md)
says how to fix such a file. `phoenix agent create --force` can no longer take
away the last admin's own right; it still drops Always rules, and now logs that.
Scripts that read `phoenix set`'s `Received ...` line get a fingerprint instead
of characters of the value. Two servers can no longer share one policy file.
Update the server first, then the CLI wherever agents run. **Going back to
v0.26.0:** it runs on the new files. Permission changes already made stay in
effect; the change history and the ask right are ignored.

### New: change permissions and rules without a restart

An agent's permissions and the rules for secrets now change while Phoenix runs,
through the API, the CLI and MCP. No token of the agent, no file edit, no
restart. See [Permission changes](docs/permission-changes.md).

- `phoenix agent permissions <name> [add|remove|set ...]`, `phoenix policy
  rules|set|remove`, `phoenix changes [status|undo]`, `phoenix reload
  <acl|policy>`; MCP tools `phoenix_permissions`, `phoenix_policy_rule`,
  `phoenix_changes`, `phoenix_reload`.
- **Live or ask, per agent.** `admin` on `agents` / `policy` in the ACL applies
  a change at once (existing admins keep working). The new action `ask` there
  files it for a person: it shows on the Requests page with what changes, and
  Approve or No.
- **An agent giving itself more asks a person** unless
  `permission_changes.self_widen` is `"live"` (default `"ask"`). The Settings
  page can switch that back to asking, and can send every agent's change to a
  person ("Changes by agents apply at once").
- **Every change is logged**, one audit line with who, from where, before and
  after (never a token) and the request id when a person approved it.
  `phoenix audit` and the Audit page show it in words.
- **Undo:** `phoenix changes undo chg_...` reverses one change unless something
  changed the same thing since, and says what did.
- **Guardrails:** each change passes the start-up check, can't leave nobody able
  to change permissions, never overwrites a hand edit (it says to run
  `phoenix reload`), and a failed save never gives access.
- **Hand edits load live:** `phoenix reload acl` / `phoenix reload policy`.
- **Alerts:** "Permission change alerts" on the Settings page pings
  `notify_url` for each applied change. Off by default.
- **Behaviour change:** `phoenix agent create --force` on an existing agent
  changes its rules only as a live change would, and records it for undo. It
  is refused (403) where the change would need a person, or would leave nobody
  able to change permissions: the last admin can no longer `--force` its own
  `*: admin` away. It still drops rules from Always answers, now logged.
- **Behaviour change:** `phoenix-server --init` writes an empty `policy.json`
  into the data directory and sets `policy.path` to it, so rules can change
  live from the first start. A script that writes its own `policy.json` there
  before the first start now has it loaded at once; give it another name.
- **The policy file is now locked like the other data files**, because the
  server writes it: two servers can no longer share one policy file. Give each
  its own copy.
- No write to `acl.json` (a new agent, an Always answer, a retry) goes over a
  hand edit Phoenix has not loaded; it says to run `phoenix reload acl`.

**Switch it on, existing install:** nothing to do for admins with `*: admin`
or `agents: admin`. Give an agent the live right with
`phoenix agent permissions <name> add "agents:admin;policy:admin"`, or the ask
right with `"agents:ask;policy:ask"`. Rule changes need a policy file: if
`policy.path` is not set, set it to a file holding `{"attestation": {}}` and
restart once. New installs (`--init`) get a policy file, `self_widen: "ask"`,
and these defaults.

**Files:** `changes.json` next to `acl.json` keeps waiting requests and what can
be undone. An older Phoenix ignores it, the `ask` action (it allows nothing) and
the new Settings switches, and runs on the files as they are.

### New: the recommended install on the same machine as your agents

Agents run as your login, so whatever your login owns, they can read. On the
machine they run on, Phoenix can only protect itself if its files belong to a
login they can't become. `scripts/install-server.sh` does that:

```bash
sudo curl -fsSLo /root/install-server.sh https://raw.githubusercontent.com/phoenixsec-dev/phoenix/main/scripts/install-server.sh
sudo bash /root/install-server.sh
```

- It creates a `phoenix` system login, keeps the config in `/etc/phoenix` (root's,
  readable by `phoenix`) and the data in `/var/lib/phoenix` (`phoenix` only),
  installs checksum-verified release programs, and runs `--init` as `phoenix`.
  You type the dashboard password; the admin token is shown once on your
  terminal, and Phoenix writes it to no file, log or journal. The guide has you
  use it from a root shell (`sudo -i`), where agents running as your login can't
  read it.
- A hardened `phoenix.service` (no capabilities, read-only system, writes only
  its data folder; `systemd-analyze security`: 1.1, "OK") is started and checked.
- Running it again upgrades: the new version's `--check-config` runs first while
  the old server keeps going, the old server stops before the new one opens the
  files, and the old programs and unit are put back if the new one doesn't
  start. Two runs at once are refused.
  `--uninstall` keeps the data; `--purge` deletes it after you type
  `delete everything`.
- It says plainly when your login can become `phoenix` without a password
  (passwordless sudo, the `docker` group): that is a label, not a wall, and what
  to change. It doesn't refuse. `--check <login>` checks your agents' login.
- Linux release archives include the script. `scripts/install.sh` stays the
  plain binary installer (no service); where the `phoenix` service runs, it
  updates only the `phoenix` CLI and leaves the server to `install-server.sh`.
  macOS has no such installer yet.

The README's Quick Start now starts with which setup to pick, and the new guide
[Single machine](docs/single-machine.md) covers install, wall or label, upgrade,
uninstall, your agents' tokens and troubleshooting. The threat model has a table
of setups and what each makes a wall or a label. The `phoenix` skill tells agents
asked to set Phoenix up what they do, what they hand to the person, and what they
must never do.

Docker on a separate machine is still a good setup. On the agents' own machine it
is not a wall: whoever can use Docker can become root.

**Existing installs:** nothing changes. To move a `~/.phoenix` install under the
`phoenix` login, see [Single machine](docs/single-machine.md); the installer
does not move existing data for you.

### `phoenix-server --init <dir> --config <path>`

With `--init`, `--config` says where the new config goes (default
`<dir>/config.json`); `--init` refuses if a file is already there. The installer
uses it to keep the config apart from the data.

### `phoenix-server --print-listen`

Prints `server.listen` as the server reads it, then exits. `install-server.sh`
now uses it to find the server's address instead of its own pattern match,
which missed a key written with JSON escapes and then checked port 9090
instead. For an older release (`PHOENIX_VERSION` before v0.27.0), which has no
such flag, the installer still reads the address the old way.

### Leftover temp files are removed at start

A server killed mid-write left
`<file>.tmp-<number>` next to the store, ACL, grants, sessions, machines or
settings file, and those ended up in backups. The server now removes them at
start, once it holds each file's lock, with one log line per file. Ones next to
the master key may hold a key, so they stay and get a `WARNING` instead. If
the server cannot check a file the config names (a folder on its way it may
not read), it removes nothing and the log says which. A
config that names a file like a temp file of one the server writes
(`store.json.tmp-7`) is now refused by the config check; run the new
`phoenix-server --check-config` on your config before upgrading. See "One server per set of files" in
`docs/configuration.md`.

### Changed: `phoenix set` no longer shows any of the value

When you type or paste a value at the prompt, `phoenix set` used to answer
`Received 32 chars: sk-l…WXYZ`, the first and last 4 characters. When an agent
runs it, those 8 characters landed in its transcript. It now answers
`Received 32 chars, sha256 9f86d081…`: the length and the first 8 hex digits of
the value's SHA-256, which you can compare with `sha256sum` of a known copy.
Values under 20 characters still show only their length. Scripts that read
this line need updating.

### Fixed: one token could log in as two identities

`agent create` and `agent create --force` gave a token to an identity even
when another identity already had it; that token then logged in as whichever
of the two the server found first. Both are now refused (409), as `agent
set-token` already was. An `acl.json` that gives two identities one token no
longer loads: the server refuses to start and `phoenix reload acl` refuses it,
naming the identities. To fix such a file, retire the shared token on every
one of them (`"token_hash": ""`), giving a manager a fresh token first if none
would be left; [Authentication](docs/authentication.md#one-token-per-identity-fixing-a-file-that-shares-one)
has the steps. Then give the others new tokens with `phoenix agent set-token`.

### Fixed: a misspelled field in `POST /v1/agents` was ignored

A body with `"permisions"` (or any field Phoenix does not know) made the
identity with no rules and answered as if it worked. It is now refused with
400 with the fields it takes (without repeating what was sent), as the newer routes do. The `phoenix` CLI sends
only known fields, so it is not affected.

### Fixed: an approval could land just after the token that asked was replaced

Approving an access request checks that the agent still has the token that
asked. If `agent set-token` or `agent create --force` replaced that token in
the moment between that check and the approval being saved, the approval still
went in. The grant matched no token, so nobody could use it, but it should not
exist: the check is now made again as the approval is saved, and such an
approval answers that the agent has to ask again.

### Fixed: a refused access-list change could wait 30 s on disk

When saving `acl.json` half-failed (the new file was in place but the disk did
not confirm it) Phoenix refused the change and wrote the old list back. If that
write failed too, the refused change stayed in the file until the next retry,
30 seconds later, and a restart in that time loaded it. Phoenix now tries again
at once and then every second until the old list is back.

### Fixed: MCP cut long rule paths

`phoenix_permissions` and `phoenix_policy_rule` (list) cut a rule's path after
512 characters, so two long rules that differed only at the end looked the
same. Paths are now shown whole, and one with invisible characters is shown
quoted, as `phoenix_list` already does.

### Fixed: a configured path like `link/../store.json` saved through the wrong folder

When a file's configured path went through a symlinked folder and then `..`,
Phoenix made its temporary file in the folder the path looks like, while the
rename and the lock went to the folder the system actually reaches. On another
disk the save failed; otherwise the directory sync and the temp file were in
the wrong folder. The real folder is now worked out once and used for all
three.

### Smaller things

- `GET /v1/changes` and the dashboard filter change requests before copying
  them, and stop at the number asked for.
- `cmd/phoenix-server`'s tests compile again on systems without named pipes in
  Go's `syscall` package (Solaris, Windows).

### Tests

End-to-end scenario 31 runs the installer as root on a throwaway machine: the
previous release installed from a local release folder, an ordinary login kept
out, restart, crash and HTTPS, an upgrade refused by `--check-config`, the
wall-or-label check, the upgrade to this build, uninstall and purge. CI runs it
in the new `e2e-install` job.

## v0.26.0 (2026-11-29)

In short: a Settings page that switches each feature within what the config
file allows, an agent's first request that brings its own seal key, and a
per-machine service (`phoenix-local`, Linux) that hands secrets to containers
and services without a token or a `.env` file. Also fixes, one of which stops a
mistyped `--config` from starting an empty server.

**Before upgrading:** run the new `phoenix-server --check-config` on your config.
**A Docker container that ran without a config file now stops:** add the file
(`{}` keeps the defaults), or run `--init /data` for a new install. Two servers
whose ACL files share a folder each need their own `dashboard.settings_path`.
As with v0.25.0, stop the old server before you start the new one on its files.
Update the server first, then the CLI wherever agents run. **Going back to
v0.25.0:** every Settings switch is back to what the config allows, machine keys
are refused, and agents whose seal key came with a request can't make sealed
requests until an admin gives them a key.

### New: a Settings page

The dashboard has a Settings page (`/dashboard/settings`): every feature in plain
words, on or off, what it does, what else is missing, and a switch or the exact
config line that changes it. `phoenix status` shows admins the same list. Nothing
to configure, and nothing changes until somebody switches something.

- **The config file allows; the page switches within it.** Every feature has a
  switch, except a few the page can't safely switch (the audit log, the dashboard
  itself, HTTPS, tokens, rule lists); their rows say why and give the config
  line. A switch only moves its feature to the safe side, and back.
- Changes take effect at once, for requests under way too. Each needs a recent
  password and an audit line, and sends an alert to `notify_url` unless settings
  alerts are switched off. Turning any alert off sends its last alert first.
- **New file:** `dashboard-settings.json` next to the ACL file, made when something
  is first switched (and `dashboard-settings.json.lock` at start). Older servers
  ignore it, so a downgrade turns everything the config allows back on. If it can't
  be read, every switch is on its safe side until set again (alerts stay on).
- **Two servers with their ACL files in one folder:** give each its own
  `dashboard.settings_path`, or the second one refuses to start.

Details: [Dashboard](docs/dashboard.md#settings-dashboardsettings).


### An agent's first request brings its key

On a fresh install an agent could not ask for anything until an admin had made
it a seal key. Now it needs only its token.

- `phoenix request` and MCP `phoenix_request_use` make the agent's seal key on
  its machine, keep the private half in `~/.config/phoenix/keys/` (mode 0600) and
  send the public half. `PHOENIX_KEY_DIR` moves the folder for hosts whose home
  folder is read-only. With `PHOENIX_SEAL_KEY` set, that key is used as before.
- The card says **Brings a new key** on its own line. Once, 15 minutes or Always
  approves and registers it in one tap, and `phoenix exec` uses it by itself.
- The key belongs to the token that asked. A No, an expiry or a new token leaves
  none behind. A request never replaces a key (`SEAL_KEY_EXISTS`): that stays
  `phoenix keypair generate <agent> --force`. A second key while one waits is
  refused (`SEAL_KEY_CONFLICT`), and Phoenix tries to note that on the waiting card.
- `phoenix approve` shows the key and confirms it; an older CLI gets
  `SEAL_KEY_NOT_SHOWN` for such a request. `phoenix whoami` prints the
  fingerprint of the registered key.
- Seal keys that protect nothing (low-order points) are refused.

**Upgrading:** nothing to change; it is on wherever access requests are. Agents
with a key keep it. Update the CLI where agents run. **Going back:** an older
server opens the files and works, but knows no key that came with a request: it
refuses those agents' sealed requests until it is updated again or an admin makes
them a key. Details in
[docs/access-requests.md](docs/access-requests.md#the-grants-file-and-older-servers).
### Machines and identities without a token

A small per-machine service that hands secrets to containers and services
without a token or a `.env` file.

- **`phoenix-local`,** the service (Linux with systemd). It holds one key for the
  machine, makes a socket per workload in a folder of its own, and passes two
  read-only requests on, saying which socket they came in on. Installed by
  `scripts/install-local.sh`; `phoenix-local enroll`, `status` and `doctor` are
  for root; the service runs under its own login with no special permissions.
- **Machines.** `phoenix machine add`, `confirm`, `list`, `allow`, `disallow`,
  `addresses`, `remove`. A machine enrols with a one-time code and counts only
  once an admin confirmed what its own screen shows. Its key works over HTTPS
  only, from the address it enrolled from (shared behind NAT or a proxy), and only to resolve references and ask who it is:
  no session, no write, no list, no grant. Needs `admin` on `machines` and on
  `agents`.
- **Audit lines of such reads** have the machine as `host`, the socket in the
  metadata and `attested: true`; `phoenix audit` shows them. Refused machine keys are `machine.auth` lines.
- **`phoenix` without a token.** With no token and no role set it uses the socket
  at `/run/phoenix/phoenix.sock` if there is one. `PHOENIX_AUTH` (`socket` or
  `token`) says which, `PHOENIX_SOCKET` where, `PHOENIX_SOCKET_WAIT` how long to
  wait. `exec`, `resolve`, `verify`, `whoami` and `openclaw-exec-provider` work over
  it; other commands that ask the server exit 2 before anything is sent. With a token nothing changes,
  except that `PHOENIX_CA_CERT` is read, and a note about removed client
  certificates printed, by the first request and not before.
- **Guide:** `docs/local-service.md`. Linux release archives hold `phoenix-local`
  and `scripts/install-local.sh`.
- **An identity can exist without a token:** `phoenix agent create --no-token`.
  `phoenix agent remove-token` takes one away (its sessions, approvals and SSH
  logins end, requests still running with it are refused; its access list and
  anything answered with Always stay), `phoenix agent set-token` gives one.
  `GET /v1/agents` gains `has_token`, `phoenix agent list` shows `(no token)`.
- **A token taken away or replaced while its request is reading a secret** gets
  nothing: the login is checked again after the read.
- **What v0.25.0 does on a full disk goes for all of this too.** A machine's
  socket goes on serving; `machine` and `agent set-token` changes that cannot be
  saved give nobody anything. A lost `machines.json` is refused at the start like
  a lost store: where the audit log says there were machines, the server says so
  and stops, and `--check-config` fails. **The dashboard lists an identity without
  a token as a reader** if a confirmed machine has a socket for it.

**Upgrading:** nothing to change and nothing to switch on, unless
`--check-config` finds an audit archive that cannot be read: then make
`machines.json` with `{"machines":{}}` in it. `--init` makes that file; an older
install gets it next to the ACL file when the first machine is added
(`machines.path` moves it). **Going back:** an older server ignores it and refuses machine keys;
it never logs anyone in as an identity without a token.

### Fixed: `import --skip-existing` could overwrite

The 1Password import read each secret to see if it was there. A caller who may
write but not read got a denial, taken for "not there", and the secret was
replaced. It now uses a create-only write, `POST /v1/secrets/{path}`, which
answers 409 if the secret exists. That needs the new server; against an older
one `--skip-existing` stops and says so. The `.env` import has neither
`--skip-existing` nor `--dry-run` and silently ignored both; it now refuses them.

### Fixed: a session token was accepted as an agent's token

`agent create` took a token starting with `phxs_`. With session roles set up, such
an agent could never log in (`SESSION_INVALID`). Without them it could, so a
session token kept by somebody worked again and no longer expired. The server
now refuses it. An agent that has one already is left alone: replace its token
with `agent create --force`.

### Fixed: `phoenix verify` sent no seal key

It reported a secret that is only served sealed as denied, though `phoenix exec`
gets it, and under `PHOENIX_ROLE` it failed altogether. Both modes now send the
seal key. A full verify also opens the answer without printing it, and a
reference the server gave no value for, or another one's, now fails.

### Fixed: a mistyped `--config` started a fresh-looking server

A config file that did not exist meant the defaults. Now a file named with
`--config` or `PHOENIX_CONFIG` must exist, or the server (and `--reissue-cert`
and `--protect-key`) stops and says so. So does an empty `--config`, as an unset
variable gives. With neither, a missing
`/data/config.json` still means the defaults. The Docker image names
`/data/config.json`, so **a container that ran without a config file now stops:**
run `--init /data` for a new install, or add the file to an old one (`{}` keeps
the defaults).

### Fixed: asking again from another address returned the first request

A waiting request was matched by agent, paths and action. The same question from
another address got the first one back, so its yes was bound to the first
address (`bind_source_ip`) and did not work where it was needed. Each address
now has its own request, and the human sees both.

### Fixed: an interrupted `--reissue-cert` stopped HTTPS

The certificate and its key are two files, written one after the other, so that
who may read them stays as it is. A crash or a full disk in between left a pair
that did not match, and the server did not start with it. The new pair is now
first added at the end of the key file, and cut off again once both files are
written. After an interruption the server uses it and logs a warning; running
`--reissue-cert` again repairs the files. Two runs at once (where
file locking works) and files that cannot be opened for writing are refused before
the pair is changed.

### Fixed: a revoked session looked merely invalid after `rotate-master`

Rotating the master key changes the key that signs sessions, so after the next
restart every old token got `SESSION_INVALID`, which clients answer by minting a
new session. A revoked one now keeps getting `SESSION_REVOKED` ("ask a human").
The same goes for every restart with the 1Password backend.

### Smaller things

- **Errors from the 1Password CLI no longer repeat what `op` printed,** which can
  hold a value and went into the server's log. They still say not found, no
  permission, timed out, or the exit code; run `op` yourself for the rest.
- **`phoenix export` refuses names a `.env` file cannot hold** (`=`, a leading
  `#`, spaces or line breaks), before it reads any value. They were read back as
  another name, or as a comment. `-f json` takes them. Two names that become one
  (`db-key` and `db_key`) are refused in both formats.
- **The examples no longer need Go.** Without it they use the installed
  `phoenix` and `phoenix-server`.

## v0.25.0 (2026-11-24)

In short: find and use secrets from a phone, answer agents' requests on one live
page, see who, host and authority in the audit log, and a store that survives
crashes, full disks and mistakes. Also five security fixes.

**Before upgrading:** run the new `phoenix-server --check-config` on your config,
since it now refuses settings that name one file twice. If the dashboard is behind
a reverse proxy, set `dashboard.trusted_proxies`. The server needs to write small
`.lock` files next to its data files and the master key. **Stop the old server
before you start the new one on its files,** and the new one before you go back to
an older one: servers before v0.25.0 don't see these locks, so nothing stops both
from running and undoing each other's writes. Update the server first, then every
CLI. Scripts that run `phoenix export app` must say `phoenix export app/`: without
the slash it is now refused (it exported nothing and looked like a success). Showing secret values in the dashboard is off until you turn it on.

### Security: a request already running could use a replacement token's permissions

A request logs in with its bearer token, then looks up permissions by agent
name. If the token was replaced (or the agent deleted and made again) between
those two steps, the request used the new token's permissions. The window is
normally microseconds, but a `POST /v1/resolve` that sends its body slowly
could hold it open for up to 15 seconds. Now every permission check, admin
and approver checks included, also requires that the token the request logged
in with is still the agent's. So does everything looked up by agent name
("your" sessions, requests and grants). Requests that send a body are checked
again after it arrived, so one kept waiting with an old token can no longer
write a secret, make an agent or approve anything once that token is replaced.
Such a request is refused, normally with `401 unauthorized` and audit reason
`token_replaced`. Replaced at the very last moment it can also be a 403 (a few
admin endpoints, a grant with a use limit), a 409 (a new access request) or a
per-ref error in a batch resolve. Writing the same
token again with `--force` is not a replacement. Nothing to configure.

### Security: a revoked session could be quietly replaced after a role change

At start the server drops sessions whose role was removed or changed. It
dropped revoked ones too, so a revoked token then answered `SESSION_INVALID`
("mint a new one") instead of `SESSION_REVOKED` ("ask a human"), and the CLI
minted a fresh session on its own. Revoked sessions are now kept until they
expire, whatever happened to their role.

### Security: replacing an agent's token now ends its SSH logins

A grant is bound to the token that asked, so replacing the token stopped new
reads and new SSH certificates. An SSH login already signed carried on until
the grant ended. The machine's own check (`/v1/ssh/window`) now also says no
once the token was replaced or the agent deleted: a kept certificate stops
working at once and an open session ends within about 30 seconds. Nothing to
change on the machines.

### Security: the dashboard believed X-Forwarded-For from anyone

Any visitor could send their own `X-Forwarded-For`, use a new one for each
guess to dodge the login lockout, and choose the address shown beside a login
or an approval. The dashboard now uses the address the connection comes from.
The API always did. `X-Forwarded-Proto: https` is still believed from anyone,
on purpose: it gives the sender's own login cookie its `Secure` flag, can refuse
posts from an `http://` page and leaves out the plain-HTTP warning, all for the
sender alone, so a lie gains nothing, and no install behind a proxy loses that
flag.

**Action needed only if your dashboard is behind a reverse proxy:** add the
proxy's address to the new `dashboard.trusted_proxies` and restart, for example
`"trusted_proxies": ["127.0.0.1"]` for a proxy on the same host. Until you do,
the dashboard works (as after any restart, sign in again once), but logins and
approvals show the proxy's address, and everyone behind the proxy shares one
login lockout (a wait of up to 60 seconds after repeated wrong passwords). The
log names the address to add, for the first ten peers that send the header:
`Dashboard: ignored X-Forwarded-For from <address>`. A config with the
setting still loads on older versions, which ignore it. Details:
[Dashboard](docs/dashboard.md#network-access-tls-reverse-proxy).

### Security: an unusable PHOENIX_CA_CERT was only a warning

If `PHOENIX_CA_CERT` named a file that was missing or held no certificate, the
CLI and `phoenix mcp-server` warned and then trusted every public CA for that
request, the token included. HTTPS requests now fail and say why. Plain HTTP,
where the certificate is not used, works as before. **If your server's
certificate is from a public CA and you have a stale `PHOENIX_CA_CERT`, unset
it.**

### Store safety: ways a data file could be lost

Every place the server writes a file was checked for what a failed or cut-off
write, a full disk, a wrong path, a symlink, a second server or a key rotation
that dies halfway can do to it. Nothing to configure; what changed:
- **A key rotation cut off by a crash could end in losing every secret.** The
  server started on a store its key could not open, and trying `rotate-master`
  again overwrote `<store>.pre-rotate`, the one good copy. Now the rotation
  reads everything with the current key before it touches that backup, and the
  server refuses to start when the key opens nothing in the store, naming the
  backup if it works. If only some namespaces are unreadable it starts and logs
  them. If the new key is saved but the disk could not confirm it would survive
  a power cut, the backup is kept.
- **A data file that was a symlink was replaced by a plain file** on its first
  save (store, ACL, master key, audit rotation), so new content landed next to
  the link instead of on the disk the owner pointed it at, for example inside a
  container that is later thrown away. Writes now go to the file the link
  points at and the link stays.
- **Two servers on the same files silently undid each other's writes.** Each
  keeps the store, ACL, grants and sessions in memory and rewrites them whole,
  and even a second start that then failed on the port had already rewritten
  the sessions file. The server now holds a lock on each file it rewrites (an
  empty `<file>.lock` next to it, safe to leave there, gone with the process)
  and refuses to start while another one holds it. Two servers may share an
  audit log only if neither rotates it. Two servers with their own stores may
  share a master key, but then neither can rotate it (409) until the other has
  its own copy. Where locking does
  not work the server starts and logs a `WARNING`. This protects only servers
  that lock, v0.25.0 and newer: an older one neither makes nor checks a lock, so
  stop it before an upgrade, and stop the new one before a rollback.
- **`--protect-key` and `rotate-master` could overwrite each other's key
  file.** Adding a passphrase and then rotating without a restart saved the new
  key with no passphrase again; rotating while `--protect-key` waited for a
  passphrase put the old key back over the new one, leaving a store no key on
  disk opened. Both now check that the file is still the one they read:
  `rotate-master` answers 409 and asks for a restart, `--protect-key` stops.
- **A failed rotation no longer replaces `master.key.prev`**: the old key waits
  in `master.key.prev.new` and takes that name once the new key is saved.
  `rotate-master` on an empty store keeps the key and says so.
- **A damaged namespace key or protected master key crashed the server** (a
  wrong-length nonce). It is now an ordinary error for that namespace or file.
- **A grants file that was really another version 1 Phoenix file** was replaced
  by the next save. It is now set aside like a damaged one.
- **`store.path` pointing at another JSON file** (the ACL, the config, a
  passphrase-protected key, or a store of a newer format) loaded as an empty
  store, and the first secret written replaced that file. The server now
  refuses to start on anything that is not a version 1 store file.
- **A write or delete that failed (full disk) could still happen later.** The
  caller got an error, but the server kept the change in memory, served it and
  saved it with the next write that worked. It is now undone.
- **Two settings naming one file** (for example `audit.path` and
  `store.master_key`, or `store.path` and the SSH key) could destroy it. Only
  the grants and sessions files were checked, and not against the config file,
  TLS keys, the SSH key or the names of audit archives. The server now refuses
  to start, and `--check-config` fails, when a file it writes is also another of
  its files.
- **`--init` in a directory without `master.key`** (the key kept elsewhere, or
  lost) replaced `config.json` and the CA and server keys there. It now refuses
  if any file it would write, or `store.json`, is already there, or if another
  `--init` is running there.
- **`--reissue-cert` rewrote the CA certificate in place,** so a full disk or a
  crash could leave it empty, and it cannot be made again. It is now left alone
  and only ever replaced in one step, like the CA key. (The server certificate
  and key are still written in place, so that whoever you let read them still
  can; if that is cut off, run `--reissue-cert` again.) `--reissue-cert` also
  refuses a config that would make it write over the CA key or any other Phoenix
  file. The SSH signing key appears whole or not at all: one cut off half way
  used to stop the server from starting.
- **Replaced files keep their owner** when Phoenix runs as root, so
  `--protect-key` run with sudo no longer leaves a key the server cannot read.
- **An audit line cut off by a full disk or a power cut swallowed the next
  one:** that entry was written and reported as written, but no search could
  read it. It now starts on its own line.
- **An access change that failed to save could still give access.** A new agent,
  a seal key, or `agent create --force` with wider permissions or a new token was
  kept in memory, and the next save kept it for good, although the caller was told it
  failed. Now a change answered with an error may take access away but never gives
  any, at once or later. If replacing a token can't be saved, the old token stays
  dead and its sessions end, and the new one isn't in force: free the disk and run
  it again (a restart before that may bring the old token back). Replacing your own
  token is undone instead, or nobody could run it again: the answer says the old
  token still works. Access that was taken away
  but not saved, such as a removed Always, is saved by itself once the disk works.
- **A missing `store.json` or `acl.json` looked like a healthy start** with no
  secrets or no agents, and the next write made an empty file in its place. The server
  (and `--check-config`) now refuses, names the file and says what to do. `--init`
  makes both. An older install that never held a secret has no `store.json` and
  still starts: its audit log has no line about a secret that was written or handed
  over. If it shares its log with another server, make an empty store first; the
  message says how.
- **The server did not start on a full disk** (since v0.23.0), because it rewrote
  `role-sessions.json` at every start. It now writes only what changed, and starts
  with a `WARNING` if that fails: ended sessions stay ended, and the save is
  retried. A missing audit log or SSH signing key that can't be made on a full disk
  is also only a warning. Reads, the dashboard login and role sessions work on a
  full disk: minting and renewing a session no longer fails, it goes on from memory
  until it can be saved (a restart before that only means minting another).

### One live Requests page: No, Once, 15 minutes or Always

Approvals and Grants were two pages for one thing, neither updated by itself,
and a request could expire while you looked at the page.

- **Requests** (`/dashboard/requests`) replaces both. A card asks "May courier
  use infra/b2/app-key?" with four buttons: **No**, **Once**, **15 minutes**,
  **Always**. Below: open access with Revoke, what is on Always with Remove,
  requests that expired unanswered, and history. The old addresses redirect.
- **Live.** A new request appears within about two seconds on any open
  dashboard page, as a popup when you are on another page, with a countdown.
  Optional browser notification. A choice you are making is never wiped, and
  an expired request stays, marked expired.
- **Once** and "N uses or M minutes": grants can have a use limit, counted per
  secret. Counting is exact and survives a restart; only a value the server sends
  costs a use (also if the connection drops right then), with one exception: if
  saving the use fails and so does undoing that save, nothing is sent but the use
  may count as spent after a restart. `phoenix approve --uses N` for CLI approvers.
- **Always** puts `read_value` on exactly that path on the agent's own access
  list, marked with the request, removable on the page at once. Never a
  wildcard, never for SSH logins, only from the dashboard.
- **Notifications link to the request** (`/dashboard/requests/<req_id>`), also
  through the login page.
- A request whose agent got a new token since asking can no longer be approved
  (`CREDENTIAL_CHANGED`). Before, the approval looked fine and did nothing.
- `phoenix request`, `phoenix request status`, `phoenix whoami` and the MCP
  request tools say what was granted: `one use left`, `until 14:32`, `always`.
  MCP requests run as the agent itself also under `PHOENIX_ROLE`.
- `phoenix exec` uses approvals also under `PHOENIX_ROLE`, resolves all or
  nothing, and checks that the command exists before it resolves.

**Upgrading:** nothing to change. On an install without an `access_requests`
block the feature is still off; see
[Turning it on](docs/access-requests.md#turning-it-on). **Going back:** an
older server opens the new files and works; it ignores grants with a use limit
and keeps Always rules as ordinary ones. Details in
[docs/access-requests.md](docs/access-requests.md#the-grants-file-and-older-servers).
Links in notifications sent before the upgrade still work.

### Who, host and authority as fields of their own

An identity's name often mashes together who uses it and what role it has.
Both can now be recorded next to the name, and the audit log shows them as
separate columns. The words are yours; Phoenix has no list of allowed values,
and they decide nothing about access.

- An identity can have `who`, `authority`, `kind` and `formerly` (older names).
  Set them with `phoenix agent set <name> --who ... --authority ... --kind ...
  --formerly old1,old2`: the token stays and no session ends. `phoenix agent
  show [name]` prints them, `phoenix agent create` takes the same options, and
  `phoenix whoami` and MCP `phoenix_whoami` show the caller's own. API:
  `PATCH /v1/agents/{name}/identity`, and `identities` in `GET /v1/agents`.
  A change is audited as `set-identity`, also when the caller may not make it.
- Audit lines gain `who`, `host`, `authority` and `attested`. No field was
  renamed or removed. They come from the identity's record, never from a
  caller. A line about a refused credential, the dashboard or Phoenix itself
  has an empty `who` and `authority`. Grant events keep the actor's labels in
  `grants.json` until their line is written, so a delayed line stays right.
- `attested` is `false` on every line for now: a token doesn't prove who holds
  it. The dashboard calls such a `who` "declared". `host` is recorded only when
  Phoenix has established it, so it is empty until the per-machine service
  exists.
- The dashboard Audit page has the four columns and filters by who, host and
  authority. `phoenix audit` takes `--who`, `--host` and `--authority`, and adds
  the fields at the end of a line. Searching for an identity by name also finds
  its former names.
- Each identity gets a hidden `serial` in `acl.json`. Unlike `credential_id` (one
  per token), it stays when the token is replaced and is new when the identity
  is deleted and made again. Nothing uses it yet.

**Upgrading:** update the server first: the new CLI options say so when the
server is too old. Otherwise nothing to change. `acl.json` and old audit lines load as they
are; a missing field shows as `-`. Existing identities have no labels until you
run `phoenix agent set`, and get their serial at the next change to any agent.

**Going back:** an older server reads the new `acl.json` and works, but the
first agent change it saves drops the new fields. Old audit readers skip the
new keys.

### A fresh install can approve

`phoenix-server --init` used to turn on access requests with nobody able to
answer them: no dashboard, no approvers. Now it also turns on the dashboard. It
asks for the password (12 characters or more), or makes one up and shows it
once: press Enter, or run it without a terminal (Docker, scripts). Only the
bcrypt hash is stored.

- `--init --https` writes the config with HTTPS (`0.0.0.0:9443`) already on.
  The Docker quickstart and `docker-compose.yml` use it and publish 9443 to the
  host's loopback, so the dashboard works without editing a file. The image now
  also lists port 9443.
- `--hash-password` says so when a password is over bcrypt's 72 bytes.

**Upgrading:** existing installs do not change. To get the dashboard on one, run
`phoenix-server --hash-password`, put the result in the config as
`"dashboard": {"enabled": true, "password_hash": "..."}` and restart. Scripts that
run `--init` at a terminal now get a question; give it `</dev/null` to have the
password generated and printed. `docker-compose.yml` now publishes
`127.0.0.1:9443`; remove that line if the port is taken.

### Fixed: the CLI ignored proxies when it used Phoenix's own CA

With `PHOENIX_CA_CERT` set, `phoenix` (and `phoenix mcp-server`) ignored
`HTTPS_PROXY` and dialed the server directly, so HTTPS failed on machines that
only get out through a proxy, such as hosted agents on userspace Tailscale. It
now uses it for `https://` servers, like it already did without a CA. Plain
`http://` servers are still reached directly when the CA file loads. Connecting now times out after 30
seconds instead of the system's limit (requests themselves have no new limit).

**Upgrading:** if a machine sets `HTTPS_PROXY` but reaches Phoenix directly, add
the Phoenix host to `NO_PROXY`. If the proxy's own address is `https://`, add its
CA to the `PHOENIX_CA_CERT` file, but only if you trust that CA to vouch for the
Phoenix server itself: both connections are checked against the same file.

### Fixed: `phoenix export` wrote empty values when a seal key was set

With `PHOENIX_SEAL_KEY` (or `PHOENIX_ROLE`, which has its own seal key) the
server answers sealed. `export` sent the key but looked for a plain value, so it
printed `NAME=` for every secret and exited 0. It now opens sealed answers. If
one can't be opened, or an answer holds no value, it stops with an error that
names the secret and a non-zero exit. The same now goes for output that could not
be written (a full disk), an unknown format, and a single secret's name instead
of a folder (`export` takes `app/`, with the slash): each gave an empty or cut
file and exit 0. `-f json` is now always valid JSON, one object per line. **A
backup made with `export` while a seal key was set is empty: make it again.**

### Fixed: a name with `?`, `#` or `%` reached another secret

The CLI and MCP put names into web addresses as they were, so
`phoenix set 'app/key?v2'` wrote `app/key`, `phoenix delete 'app/key#old'`
deleted `app/key`, and `phoenix agent delete 'bob?x'` deleted the agent `bob`.
`get`, `list`, `export`, `import`, `keypair show`, `sessions info`, `sessions
revoke`, `phoenix_get`, `phoenix_list` and `phoenix_session_revoke` had the same
fault. Every command now acts on exactly the name it was given, and secrets whose
names already hold these characters can be read, listed, changed and deleted. To
list a folder with `?` or `[` in its name, end it with `/`.
`phoenix_unseal` now asks the server about the sealed secret's own name, and
refuses an answer about another one.

The server refuses a new secret name that is not valid UTF-8: after a restart it
could have become another name.

**Upgrading:** update the CLI wherever it is installed. Only `keypair show` for an
agent with `/` in its name needs the new server too. If something stored secrets under names with these characters, look at
the names without them too: they may have been overwritten. Names the server
redirected, such as `/app/key` or `app//key`, are now refused. `set` and
`delete` used to print ok for them and do nothing, and `get` read `app/key`.

### Smaller things

- `phoenix agent create` asks for the token at a terminal (hidden, twice), or
  reads it with `--token-stdin`. `-t <token>` still works, but is no longer taught:
  it puts the token in shell history and the process list.
- The end-to-end scenarios run in CI on every pull request (into any branch), with two new ones:
  upgrade from the previous release and back on the same files, and a fresh
  install that approves a request.
- Docs say which systems are supported (Linux and macOS; no Windows build).
- The agent skill no longer offers `phoenix keypair generate`, which needs admin.
- The runnable examples use the `go` on `PATH`.

### Find and use a secret from your phone

Getting one password used to take a terminal, the exact name, and a guess at
the username. The dashboard now has a **Secrets** page: search by name,
description, tag or username, open one and copy the username. With showing turned
on you can show or copy the password, or copy it and open the page in one tap. You can add a secret (paste,
type or generate), give one a new value, and edit its description, tags,
username and link. The dashboard is laid out for a phone first, with one
navigation, and can be installed as an app. Its offline cache (the
service worker's) holds only static files. The browser also remembers the IDs of
requests it has already shown, so it does not announce them twice.

**Showing and copying secrets is off until you turn it on**, after an upgrade and
on a new install. The dashboard password could only approve access until now; with
showing on, anyone who knows it can read every value that no policy rule
withholds. So it is set in the config file only, never from the dashboard:

1. If the password was shared, or an agent can read it, change it first: put the
   output of `phoenix-server --hash-password` in the config as
   `dashboard.password_hash`.
2. In the server's config file, change `"reveal": false` inside `"dashboard"` to
   `"reveal": true`. If there is no `"reveal"` line (an older config), put `"reveal": true,`
   right after `"dashboard": {`. Restart: the log says `showing secrets is ON`.

`phoenix-server --init` asks once at a terminal (default no). While it is off,
the page says so where Show and Copy would be, with that line and the name of the
file. Finding, adding and editing work without it. A secret whose rule blocks the
dashboard stays blocked when showing is on.

**Every secret shown or copied pings you**, if notifications are set up
(`access_requests.notify_url`, also with access requests off): which secret, and
the login, device and address that did it, never the value. One ping per secret
and login per 5 minutes. `"dashboard": {"notify_on_reveal": false}` turns it off
without touching request notifications; the audit line has no switch. A ping that
fails never stops anything and is logged. Without `notify_url` the page says once
that nobody is pinged. The ping names the secret whatever `notify_include_paths`
says, so check who can read that topic.

How it is protected ([threat model](docs/threat-model.md#threats-specific-to-the-dashboard)):
showing, copying or changing needs the password typed within the last 5
minutes; every show and copy is audited (`read_value`, with the address and the
login's ID) before the value is sent; policy rules (`source_ip`,
`require_sealed`) hold for values in the dashboard too; values are never in a page's HTML
and never cached; no page can be framed or run foreign script.

Dashboard responses now carry a Content-Security-Policy: scripts must be files
on the dashboard's own address, never inline. Every dashboard POST refuses
requests from other sites. Wrong passwords sent in parallel now count one by
one, at login too.

### A secret can carry its username and link

- `phoenix set` takes `--username` and `--url`. `phoenix info`, MCP
  `phoenix_list`, `GET /v1/metadata` and the dashboard show them to callers with
  `list` on the path. They are never in a value read.
- `phoenix describe <path> [-d ...] [--tags ...] [--username ...] [--url ...]`
  (`PATCH /v1/metadata/{path}`) changes them without reading or writing the
  value. Needs `write` on the path; audited as `describe`; who wrote the value
  and when stays as it was.
- A save that fails now leaves the old value in use. Before, the server kept
  serving the new value from memory although it reported an error.

**Upgrading:** nothing to do. Store files load unchanged and the new fields
appear only on secrets that have them. Going back: v0.24 opens a file with
usernames and links and keeps every value, but drops those two fields the next
time it writes. Update the server before the CLI: an older server cannot store
them, and the CLI says so.

## v0.24.0 (2026-11-24)

### Agents can find out they may log in to another machine

An agent can now ask Phoenix which machines it may log in to, and whether it
already has an approval.

- `GET /v1/ssh/machines` lists the machines this server can sign logins for,
  to any signed-in caller: names only, never addresses or users. Each shows
  `approved_until` where the caller's own approval is active. With `ssh_ca`
  off it answers 200 with an empty list, `enabled: false` and a note. Audited
  as `ssh.list`.
- `phoenix ssh --list` prints that list. Plain `phoenix ssh` prints the list
  and the usage line.
- `phoenix-skill/SKILL.md` now has frontmatter (`name: phoenix` and a
  trigger description that covers "root or an SSH login on another machine")
  and a short "Root on another machine" section. The MCP `phoenix_whoami`
  description points at `phoenix ssh --list` too.

### A clearer error when `phoenix ssh` has no approval

- An approval belongs to one agent, token and IP, so a login with another token
  or from another IP is refused even after a human approved it. The error now
  says to check `PHOENIX_TOKEN` and where the command runs from and, when the
  server is v0.24.0 or newer, names the agent the CLI ran as. Before, it only
  said to run again with `--reason`.
- It says so plainly when the approval has ended.
- When `PHOENIX_TOKEN` holds the agent's own token, `phoenix ssh --list` uses it
  even with `PHOENIX_ROLE` set, so it shows the approvals a login would use.
- The usage line shows `--reason` as optional. Inside an active approval it was
  never required.

**Upgrading:** update the server first. An older server has no
`/v1/ssh/machines` and answers 404; `phoenix ssh --list` then says the server
is too old. Logging in with `phoenix ssh <machine>` still works on servers that
have SSH logins (v0.20.0 and newer).

## v0.23.1 (2026-11-24)

### Security: replacing an agent's token did not end its role sessions

A role session (`phxs_`) named its agent but was not tied to the token that
minted it. So when an agent was deleted, or its token replaced because it had
leaked, sessions already made with the old token kept logging in and could be
renewed without limit. While the agent did not exist they could not read
secrets (but see below for v0.13.5 to v0.20.0). Once an agent with the same
name existed again, or if its token was replaced with `--force`, they could
read whatever that agent and the session's role allow. **Replacing a leaked
token did not cut off someone holding a session made with it.**

**Who is affected:** servers with `session.enabled`, on every release that has
role sessions: v0.13.3 (2026-03-20) to v0.23.0. Up to v0.22.0 a server restart
ended such sessions; on v0.23.0 sessions survive restarts (except with the
1Password backend), so they did not end on their own as long as they were
renewed. On v0.13.5 to v0.20.0, a session
approved for an `elevates_acl` role skipped the ACL, so it could still read
secrets after its agent was deleted, until it expired.

**What to do:** update. If you replaced an agent's token or deleted an agent on
one of these versions because the token may have leaked, updating ends every
session saved by the old version; check the audit log for that agent's reads
after the replacement. If you cannot update yet, after replacing a token or
deleting an agent, list that agent's sessions and revoke each one, as an admin:

```bash
phoenix sessions list --agent <name>
phoenix sessions revoke <session-id>
```

Do it after the replacement, not before: the old token could mint more until
then. If any role has `local` in `bootstrap_trust`, that is not enough, because
there a session could mint another one while you work. To be sure, end every
agent's sessions after the replacement: on v0.22.0 and older restart the server;
on v0.23.0 stop it, delete `role-sessions.json` (next to the ACL file) and start
it. Other agents' clients mint new sessions (CLIs older than v0.23.0 need
`~/.phoenix/token-cache.json` cleared).

**Now:**

- Each session is bound to a fingerprint of the bearer token that minted it
  (never the token), and works only while that is still its agent's token.
  Every use and renewal checks this, on every endpoint.
- Deleting an agent or replacing its token ends the old token's sessions at
  once and for good, and writes one `session.ended` audit line per session.
  `--force` with the same token keeps them.
- A session can no longer mint another session (a role trusting `local` let it,
  although the docs said not). The new one did not keep its scope or seal key.
- Each token the server issues gets a random `credential_id` in `acl.json`
  (written by the server; nothing to set). A token taken away and given out again
  does not bring its old sessions back.
- The ACL file is synced to disk before a change is reported done.
- An ended session gets `401 SESSION_INVALID`, which the CLI and
  `phoenix mcp-server` (v0.23.0 and newer) recover from by minting once with
  their current `PHOENIX_TOKEN`.

**Upgrading:** nothing to configure. The first start ends the sessions saved by
v0.23.0, which have no fingerprint, and logs how many. CLIs and MCP servers from
v0.23.0 or newer mint new ones by themselves; older CLIs need
`~/.phoenix/token-cache.json` cleared once. See
[Session identity](docs/session-identity.md#ended-with-the-agents-token).

## v0.23.0 (2026-11-24)

### Fixed: a server restart broke every role session

Every restart made a new random session signing key and forgot all session
records, so every cached role session failed with `401 SESSION_INVALID`
until someone cleared `~/.phoenix/token-cache.json` by hand. Now:

- The signing key is derived from the master key, and session records are
  saved to `role-sessions.json` next to the ACL file (no tokens or keys in
  it). Sessions and revocations survive a restart. Sessions of a role that
  was removed or changed are still ended at restart, so role edits take
  effect as before.
- The CLI and `phoenix mcp-server` replace a session that gets
  `SESSION_INVALID` or `SESSION_EXPIRED` once and retry the request once.
- Revoked sessions keep answering `SESSION_REVOKED` until they expire, before
  and after a restart.

**Upgrading:** nothing to configure. The server needs write access to the
ACL file's directory (it already writes `grants.json` there). The first
restart onto this version still ends old sessions (they were signed with the
old random key); clients on this CLI re-mint by themselves, older CLIs need
the cache cleared once more.

### `phoenix list` shows descriptions; new `phoenix info`

Most secrets have a description, but nothing showed it: the only route that
returned one also returned the value. Now:

- `phoenix list` prints each path with its description (and tags) under it,
  or `(no description)`. `--names` prints bare paths exactly as before, for
  scripts. `--tag <tag>` lists only secrets with that tag.
- `phoenix info <path>` shows description, tags, created and updated times,
  and who created and last changed the secret. Never the value.
- MCP `phoenix_list` returns `path — description [tags]` lines and takes an
  optional `tag`.
- `phoenix set` without a description that leaves the secret with none
  prints a one-line nudge. It never fails.
- New route `GET /v1/metadata/...`: needs only `list` permission, audited as
  `list`, never returns the value (see the API reference). `PUT
  /v1/secrets/...` now also returns `has_description` to callers who may list
  the path.
- The store keeps the original `created_by` on updates and records the last
  writer in a new `updated_by`. Older versions overwrote `created_by`, so on
  existing secrets it shows the last writer until they are next updated.

**Upgrading:** update the server first. A new CLI against an old server
still lists names (with a note) and `phoenix info` says the server is too old.

### Dashboard: several logins at once

Signing in on one device no longer locks every other device out. Up to 5
browsers can be signed in at once. The Sessions page lists each login with
its device, IP, when it signed in and when it was last used, and a
**Sign out** button. A 6th login signs out the one used least recently, so
whoever has the password is never locked out. Logout now ends the login on
the server as well. Password rate limiting and `session_ttl` are unchanged.

**Upgrading:** `dashboard.allow_multi_login` and the Force Login button are
removed. A config that still has `allow_multi_login` (true or false) refuses
to start; delete the line. New audit actions: `dashboard.login_revoke` and
`dashboard.login_evicted`; `dashboard.force_login` is gone.

## v0.22.0 (2026-11-11)

### Fixed: a typo in a command looks like a typo, not a permission wall

`phoenix list --prefix services/browser/` (no such option) used to send
`--prefix` to the server as a secret name; the answer was "read_value is not
allowed ... cannot be fixed by retrying", and an agent believed it for four
days. Now:

- Every command checks its options before contacting the server. An unknown
  option prints `phoenix <command>: no such option: <arg>`, the usage line
  and `Run 'phoenix <command> --help' for more`, and exits 2. `-h` / `--help`
  works on every command. A value after an option that takes one is a value
  (`-d -v` is a description of "-v"), and `--` ends the options, so a path
  that starts with `-` still works (one named exactly like one of the
  command's options is refused). A lone `-` is an unknown option, not a path.
- `phoenix list services/browser`, `services/browser/` and
  `services/browser/*` all list `services/browser/`; any other wildcard is a
  usage error. MCP `phoenix_list` takes the same forms.
- The server answers a single-secret read whose path contains `*` with 400
  "invalid secret path: wildcards are not secret names; to list a folder, end
  the path with /", decided before the ACL and attestation checks so it never
  reads as a permission problem and reveals nothing about what exists.
  Writing a secret whose name contains `*` is refused too (400), since it
  could not be read back. **Before deploying**, check that no stored secret
  name contains `*` (`phoenix list | grep '\*'`); rename any that do first.
- Removed flags (`set -v`, `exec --output-env`, ...) are recognised only
  where they are options: a description of "--value" no longer trips one,
  and `-d -- -v x` no longer slips one past.

### Removed (second cuts): secrets on the command line and in files, PIN login, old formats

The second round of cuts, decided by the owner on 2026-11-09. Ships as its
own version after the first cuts below. Same rule as before: a removed
setting stops the server at startup with a line saying why and what to use
instead, and a removed command or flag prints the same. Check before you
deploy:

```
phoenix-server --check-config --config /data/config.json
```

It now also checks the ACL file, and lists problems from the config, policy
and ACL files in one run instead of stopping at the first.

| Removed | Why | Instead |
|---|---|---|
| `phoenix exec --output-env <file>` | It wrote secret values to a plain-text file that outlives the command and ends up in backups. | Run the command under `phoenix exec --env KEY=phoenix://ns/secret -- <command>`. `examples/02-exec` shows how. |
| `phoenix set -v/--value <value>` | The value lands in shell history and the process list. | `phoenix set <path>` (hidden prompt), `--multiline` for PEM keys, or pipe it in with `--value-stdin`. |
| `phoenix-server --init --passphrase <value>` | Same: visible in the process list and history. | `--passphrase-stdin` or `PHOENIX_MASTER_PASSPHRASE`, which `--init` now honours (before, it ignored both). |
| Dashboard PIN: `dashboard.pin` | Stored in plain text in config.json. | `dashboard.password_hash` (`phoenix-server --hash-password`). |
| ACL action `"read"` | Shorthand for `list` + `read_value` that hid that it let the agent read values. An ACL file using it stops startup, naming each agent and path. | `"list", "read_value"` (or just `"list"`). |
| Policy file `"rules"` list (with `allowed_ips`) | The old format; every rule fits the `"attestation"` map. | `{"attestation": {"<path>": {"source_ip": [...]}}}`. |
| Role `attestation` list (`source_ip`, `require_sealed`) | It duplicated other settings: `source_ip` meant loopback only, and `require_sealed` only worked alongside `require_seal_key`. The `ATTESTATION_FAILED` denial it produced is gone too. | `bootstrap_trust: ["local"]` for loopback only; `require_seal_key: true` for sealed delivery. |
| `phoenix secret-provider openclaw`, `phoenix resolve --stdin-json` | Extra names for the OpenClaw exec provider. | `phoenix openclaw-exec-provider`. |

Kept on purpose: secret tags, `crypto.provider`, `phoenix policy show` /
`test`, `access_requests.grantable_actions` and `phoenix verify`.

### Changed: seal key pairs are made on the client

`phoenix keypair generate <agent>` used to have the server make the pair and
send the private key back. Now the CLI makes it, writes the private key
(mode `0600`), and sends only the public key to `POST /v1/keypair`
(`agent_name` + `seal_public_key`); the server never sees the private half.
Existing registered seal keys keep working unchanged. Upgrade the server and
the CLI together before generating or rotating a key: an older CLI gets a 400
from the new server saying to update, and the new CLI refuses an older
server (which would register a key it made itself) without touching the
existing key file.

## v0.21.0 (2026-11-11)

### Removed: features that checked nothing, dead code, mTLS, MCP over HTTP, step-up

Phoenix is getting ready to be released as open source. Several features
looked like security but believed what the caller said, some were dead, and
some had no users. They are gone, so there is less to read, configure and
trust.

**Upgrading:** a config, policy file or role that still uses a removed
setting now stops the server at startup, with one line per setting saying
why it went and what to use instead. Nothing is silently ignored. Check a
config before you deploy:

```
phoenix-server --check-config --config /data/config.json
```

It checks the config, the policy file it names and the HTTPS certificate,
and exits 0 ("config OK") or 1 with the list. It does not need the master
key or bind a port. Removed API routes answer `410 Gone` with the reason;
removed CLI commands and flags print why they went.

| Removed | Why | Instead |
|---|---|---|
| Process rules: policy `process` (`uid`, `binary_hash`), `require_fresh_attestation`, `credential_ttl` | The server took the process details from whatever an admin caller put in a token request. | `source_ip`. Real caller checks come with the local Phoenix service. |
| Short-lived tokens: `POST /v1/token/mint`, `attestation.token`, bootstrap method `"token"`, `phoenix token mint` | Same: the tokens only carried caller claims. | Session roles (`PHOENIX_ROLE`). Session tokens (`phxs_`) are the one short-lived credential. |
| Tool rules: `allowed_tools`, `deny_tools`, the `X-Phoenix-Tool` header, `PHOENIX_TOOL` | They matched a header the client sets itself. | ACL paths and session roles. |
| Nonce challenges: `POST /v1/challenge`, `attestation.nonce`, `require_nonce`, `nonce_max_age`, `require_signed`, `phoenix resolve --signed` | Only signed resolve with a client certificate could pass; `exec`, MCP and the SDKs never could. `nonce_max_age` was never enforced. `/v1/resolve` now answers 400 if a client sends a nonce or signature. | `source_ip`. |
| `POST /v1/proxy` | Never built; always answered 501. | Nothing. |
| `phoenix init` | It only printed a pointer. | `phoenix-server --init <dir>`. |
| `onepassword.enabled` | Nothing read it. The 1Password connector stays. | The connector is on when `store.backend` is `"1password"`. |
| Policy `time_window` / `time_zone`, `phoenix policy test --time` | Unused. | `source_ip`, or revoke access when it is not needed. |
| Client certificates (mTLS): `auth.mtls`, `phoenix cert issue`, `POST /v1/certs/issue` and `/revoke`, the CRL, policy `require_mtls` / `cert_fingerprint` / `deny_bearer`, bootstrap method `"mtls"`, role attestation `require_mtls` / `cert_fingerprint`, `PHOENIX_CLIENT_CERT` / `PHOENIX_CLIENT_KEY` | Off here, hard to run, unused. HTTPS already protects tokens in transit. With mTLS gone, `deny_bearer` could only lock everyone out. | Bearer tokens over HTTPS. The internal CA, the server certificate, `--reissue-cert`, seal key pairs and the SSH certificate CA all stay. The CLI warns if `PHOENIX_CLIENT_CERT` is still set. |
| MCP over HTTP: `phoenix mcp-server --http`, `PHOENIX_MCP_TOKEN`, `PHOENIX_MCP_TLS_CERT` / `KEY` | Half-built (no sealed mode, no session renewal) and unused. | `phoenix mcp-server` over stdio, started by the agent's harness. |
| Step-up: role `step_up`, `step_up_ttl`, `elevates_acl`, `allowed_agents`, `GET /v1/approvals`, `/v1/approval/...`, `apr_` IDs in `phoenix approve` / `deny` / `pending`, the step-up cards on the Approvals page, codes `APPROVAL_REQUIRED`, `STEP_UP_REAPPROVAL_REQUIRED`, `ROLE_NOT_ALLOWED` | 14 requests ever, mostly upgrade tests, and it overlapped with access requests. | Access requests and grants: the agent runs `phoenix request`, a human approves exact paths for a limited time. Roles and sessions stay. |
| The local agent socket: `internal/agent`, `attestation.local_agent`, `phoenix agent-sock` (all subcommands) | It ran inside phoenix-server, so it only worked on the server's own machine. The planned local Phoenix service runs on every machine as its own process, so the same job does not belong in two places. Its kernel caller check (`internal/agent/peercred_linux.go`, SO_PEERCRED) can be recovered with `git show d9cc1a4:internal/agent/peercred_linux.go` when that service is built. | Nothing yet; delete the block. `phoenix get`, `resolve` and `exec` work as before. |
| The `tls` config block | Three ways to turn on HTTPS (`tls.enabled`, `https_listener`, mTLS implying TLS) became one. | `https_listener`. Keep `server.listen` on `127.0.0.1`. |

Kept on purpose: sessions and roles, access requests and grants, `source_ip` rules,
sealed delivery and its settings, and the audit log format are unchanged.

### HTTPS: one switch

`https_listener` is now the only way to serve HTTPS. It gained optional
`ca_cert` and `ca_key`, which only `--reissue-cert` uses (they used to live
under `auth.mtls`). `--init` writes the block switched off with every path
filled in, so turning HTTPS on is `"enabled": true`. `server.listen` always
serves plain HTTP; the startup warning for a non-loopback `server.listen`
now points at `https_listener`.

### Fixed: `phoenix exec` passed Phoenix credentials to the command it ran

`phoenix exec` stripped seven variables from the child's environment but
passed `PHOENIX_MCP_TOKEN`, `PHOENIX_MASTER_PASSPHRASE`, `PHOENIX_ROLE`
(enough for the child to mint its own session) and
`OP_SERVICE_ACCOUNT_TOKEN` through. It now strips every `PHOENIX_*`
variable and the 1Password service account token (also under the name
`PHOENIX_OP_TOKEN_ENV` points at). Values mapped with `--env` still arrive.
`phoenix ssh` runs `ssh` with the same filtered environment.

## v0.20.0 (2026-11-11)

### SSH Certificates: Temporary Root Login, Approved Like a Grant

`phoenix ssh <machine>` logs an agent in with a human's approval and a certificate
that expires with it. The signing key stays on the server, the agent's key is
thrown away, and revoking blocks new logins at once and ends open sessions within
about 30 seconds. Off unless you add an `ssh_ca` block. See [SSH certificates](docs/ssh-certificates.md).

### Fast Dashboard and Audit Log Rotation

The Overview and Audit pages, `GET /v1/status` and `GET /v1/audit` used to
decode the whole audit log on every request: 7-8 seconds each for a 260 MB log
on one CPU, which also made other tabs lag while it ran. They now read from the
end of the file and stop once they have enough entries: every dashboard page
loads in under 150 ms with the same log.

- The audit log rotates at `audit.rotate_mb` (default 50 MB) into dated
  archives next to it. Archives are never deleted; all but the newest are
  gzipped. `"rotate_mb": -1` turns rotation off. See
  [Audit log rotation](docs/configuration.md#audit-log-rotation).
- Queries search the current file and the newest archive, at most 64 MB.
  The Audit page shows a note when that cut a search short, and
  `GET /v1/audit` returns `"truncated": true`.
- The Audit page's status filter now runs in the search: "denied, 50" shows
  the newest 50 denied entries, not the denied ones among the newest 50.
- `GET /v1/audit` without `limit` (and `phoenix audit` without `--last`)
  returns the newest 10,000 entries instead of the whole log.
- Secret paths are shown in full on every dashboard page (Overview and Audit
  used to cut them at 40 and 30 characters) and wrap on narrow screens.

## v0.19.0 (2026-11-01)

### Request-Use Grants: an Agent Asks, a Human Approves, Access Expires

An agent that is denied a secret can now ask for temporary use of it. A human
approves or denies in the dashboard, and the agent gets a grant: access to
those exact paths for a limited time, which the human can revoke at any time.
There is no new token to steal. The grant is a record that says "agent X,
using its own credential from IP Y, may read paths Z until time T".

- **Off unless you turn it on.** Configs without an `access_requests` block
  behave exactly as before. New installs (`--init`) get it enabled.
- **Agent side:** `phoenix request <path>... --reason "..." [--wait]`,
  `phoenix request status`, `phoenix whoami`, and MCP tools
  `phoenix_request_use`, `phoenix_request_status`, `phoenix_whoami`.
  Up to 10 exact paths per request; no wildcards.
- **Human side:** a "Secret access requests" section on the dashboard
  Approvals page shows who is asking, from where, for which paths, why
  (labelled "not verified"), and what each path requires. The approver can
  untick paths and shorten the time, never widen. A new Grants page lists
  active and recent grants with Revoke. `phoenix pending`, `phoenix approve`,
  `phoenix deny` and `phoenix grants` work for identities listed in
  `access_requests.approvers`; an agent can never approve its own request.
- **Using a grant:** `phoenix exec --redact-output --env NAME=phoenix://<path> -- <command>`.
  Granted values are delivered sealed to the agent's registered key by
  default, and `--redact-output` replaces them with `[REDACTED:NAME]` in the
  command's output, so they do not end up in an agent's chat.
- **Safety limits:** read access only; session tokens can never use or
  request grants; grants never bypass attestation and never unseal through
  `phoenix_unseal`; per-agent and global request limits, a 10-minute
  cooldown after a deny, and a cap on active grants. Grants are saved to
  `grants.json` (next to the ACL file by default) with fsync, and a revoke
  is never reported as done unless it was saved.
- **Notifications:** optional `notify_url` (ntfy works out of the box) pings
  on each new request with the agent, path count and a dashboard link. Paths
  only if you opt in; the agent's reason is never sent.
- **Docs:** [Access requests](docs/access-requests.md) is the full guide.

### Clear Denial Codes and Next Steps

Every access denial now carries a stable `code` and a `next_step`
(`request_use`, `wait`, `use_exec`, `remint_session`, `ask_user`, `none`), so
the CLI, MCP server and plugins can tell an agent what to do instead of
showing "access denied". `/v1/resolve` adds `error_codes` per ref next to
the unchanged `errors`. Clients show their own fixed hint text and clean
server text (control, bidi and zero-width characters dropped, length
capped); they no longer display the server's `remediation` field.
Attestation denials no longer reveal policy rules to the caller; the detail
goes to the audit log. See [Denial codes](docs/denial-codes.md).

### Step-Up Role Binding

- **`allowed_agents`** on a session role limits which agents may mint it,
  have its step-up approved, or renew it (`403 ROLE_NOT_ALLOWED`). Roles
  without the list behave as before, but the server warns at startup about
  step-up roles with no binding. A later release will require it for
  `elevates_acl` roles. See [Session identity](docs/session-identity.md).

**Upgrading:** no action required; nothing changes until you add an
`access_requests` block. Before turning it on, consider setting
`allowed_agents` on your step-up roles. The server refuses to start if the
grants file would be the same file as the ACL, audit log, secrets data file
or master key, or is a symlink; set `access_requests.store_path` to fix that.

## v0.18.0 (2026-10-26)

### Host-Scoped Opt-Out for the Plaintext Client Warning

- **`PHOENIX_ALLOW_PLAINTEXT=<host>[,<host>...]`** silences the CLI and Go
  SDK warning about plain `http://` to a non-loopback server, for the named
  hosts only. It is meant for clients that reach the server over a
  host-local virtual network (containers on one bridge), where the warning
  fired on every CLI command and cluttered scripts. Matching is strict: IP
  addresses compare as addresses with IPv6 zones matched exactly, hostnames
  ignore ASCII case only, and there are no wildcards. Any other server still warns,
  and the warning text now names the variable so it can be found. Server
  and MCP startup warnings are unchanged. See
  [LAN deployment](docs/lan-deployment.md#plaintext-on-a-single-host-opt-out).

**Upgrading:** no action required. Without the variable, behavior is
unchanged.

### Optional HTTPS Listener: Move Clients to HTTPS One at a Time

v0.17.0 made HTTPS a one-line switch, but flipping `tls.enabled` converts the
primary address for every client at once. On a fleet with many HTTP consumers
that is a flag day. v0.18.0 lets a server offer HTTPS on a second address while
the existing HTTP endpoint keeps working, so clients can move over gradually
and nothing breaks for the ones that have not moved yet.

- **New `https_listener` config block**, disabled by default. When enabled it
  serves HTTPS on its own `listen` address with its own `cert`/`key`. Both
  endpoints share one handler, so secrets, ACLs, policies, sessions, the bearer
  rate limiter, and the audit log are the same on either port. Source-IP policy
  uses the direct client address on both. HTTP is not redirected.
- **mTLS carries over.** If `auth.mtls` is enabled, its client-certificate
  verification and CRL revocation checks apply to the HTTPS listener too,
  including `auth.mtls.require`.
- **Misconfiguration is fatal, runtime failures are contained.** A blank
  `listen`, `cert`, or `key`, or a certificate that cannot be loaded, stops
  startup with `invalid config: ...`, the same as every other config error, so
  a bad deploy cannot look healthy. If the HTTPS address cannot be bound or the
  listener fails while running, Phoenix logs it and the primary keeps serving.
  The primary binds first, so an overlapping address cannot take its port.
  HTTPS never falls back to plaintext.
- **`--init` output** now includes `"https_listener": {"enabled": false}` in
  newly written config files.
- **Docs**: new "Optional HTTPS alongside the existing endpoint" section in
  `docs/configuration.md`, linked from `docs/getting-started.md` and
  `docs/lan-deployment.md`. e2e scenario 19 covers the shared state, the fatal
  misconfiguration cases, and bind-failure containment.

**Upgrading:** no action required. Configs without `https_listener` load with
it disabled and behave exactly as before. To use it, see the configuration
docs; monitor the HTTPS port separately, since the existing health check only
checks HTTP.

### Installer and Docker Fixes

- **`scripts/install.sh` works again.** It asked for `phoenix_vX.Y.Z_*`
  archives, but releases ship `phoenix_X.Y.Z_*`, so every install 404'd.
  It now hard-fails when it cannot verify the checksum, honours an explicit
  `INSTALL_DIR`, and accepts `PHOENIX_BASE_URL` for mirrors.
- **Docker first run works.** `--init /data` no longer fails with
  "permission denied"; `/data` is owned by the runtime user. The healthcheck
  follows TLS, `latest` no longer moves on `-rc` tags, and a new
  `.dockerignore` keeps local keys out of the build context.
- **New [Quickstart](docs/quickstart.md)**: binary and Docker paths in about
  two minutes, checked by `scripts/quickstart-smoke.sh`.

### Safer Store and Master Key Writes

- **Power-loss safe writes.** The store file and every master key file are
  now written with fsync before and after the rename, so a crash leaves the
  whole old file or the whole new file, never a truncated one.
- **Key rotation keeps a working backup.** The `.pre-rotate` backup is now
  taken from memory just before rotation, so a failed rotation followed by
  a retry can no longer replace the good backup with an unreadable one.
- **No unprotected emergency key.** When a rotation cannot finish, the
  `<store>.emergency-key` file is written only if the master key is
  passphrase-protected, and it is encrypted with that passphrase. Without a
  passphrase Phoenix no longer writes the new key to disk.
- **Recovery steps** for a failed rotation are in
  [Key management](docs/key-management.md#if-rotation-fails).

**Upgrading:** no action required.

## v0.17.1 (2026-10-25)

### Hidden Prompt for `phoenix set`

Adding a secret by hand no longer means putting it on the command line.

- **`phoenix set <path>` with no value now prompts with input hidden**
  when run in a terminal, like `ssh-keygen` or `sudo`. The value never
  reaches shell history, process listings, or the screen. Surrounding
  whitespace is trimmed (clipboard copies often carry a stray newline),
  and a masked preview (`Received 32 chars: sk-p…WXYZ`) confirms the
  right thing was pasted.
- **`--multiline`** for PEM keys and certs: paste the block with input
  hidden and finish with Ctrl-D. Nothing is written to disk, and Ctrl-C
  cancels cleanly with the terminal restored.
- **Docs** no longer show `echo "secret" | phoenix set ...` or `-v` as the
  way to store a secret; both leave it in shell history.

**Upgrading:** no action required. `-v` and `--value-stdin` behave exactly
as before, and scripts without a terminal still get the usage error rather
than a prompt.

## v0.17.0 (2026-08-20)

### Secure Transport: LAN-Scoped by Design, Loud When It Matters

Phoenix is **LAN-scoped by design**. Use outside a LAN — internet/WAN
exposure, public ingress, hostile-network operation — is out of scope and
unsupported. Being in scope is not the same as being trusted: a LAN
includes containers on shared bridges, IoT devices, and anything that has
compromised one host, so TLS matters whenever a request crosses a wire.

Plaintext on loopback remains the default and is unchanged. Loopback
traffic never reaches a network interface, so TLS adds nothing there.

- **New first-class `tls:` config block**, independent of `mtls:`. TLS
  serving previously existed only inside the mTLS block, so operators had
  to enable client-certificate authentication just to obtain HTTPS.
  `"tls": {"enabled": true}` now works on its own, defaulting to the
  server leaf certificate that `--init` already generates. `mtls:` is now
  purely the client-certificate layer.
- **Loud warning on insecure transport.** Binding a non-loopback address
  without TLS previously produced no signal at all — a one-line config
  change silently moved bearer tokens and secret values onto the wire.
  The server now prints a prominent startup banner naming exactly what is
  exposed and the one-line fix. It warns; it never refuses to start.
- **TLS for the MCP HTTP transport** — `phoenix mcp-server --http` gains
  `--tls-cert`/`--tls-key` (or `PHOENIX_MCP_TLS_CERT`/`PHOENIX_MCP_TLS_KEY`),
  and carries the same warning on plaintext non-loopback binds.
- **Client-side warnings** in the CLI and Go SDK for non-loopback
  `http://` server URLs. Warn and proceed; never fail.
- **Docs**: `docs/threat-model.md` gains a deployment-envelope section and
  its mitigations were re-audited against that envelope;
  `docs/lan-deployment.md` is rewritten onto the `tls:` block with mTLS as
  a separate optional step. No silent non-loopback `http://` examples
  remain anywhere in the docs.
- **New e2e scenario 19** covering transport behavior.

**Upgrading:** no action required. Existing configs behave identically,
including `auth.mtls.enabled: true`, which still implies TLS. If you bind
a non-loopback address without TLS you will now see a startup warning —
that is the point, and the fix is one line.

## v0.16.0 (2026-08-16)

### Hermes Caller Metadata Audit Capture

- Captures the sanitized `X-Hermes-Profile`, `X-Hermes-Session-Id`,
  `X-Hermes-Channel`, `X-Hermes-Tool`, and `X-Hermes-Task-Id` headers as
  audit-only metadata under `hermes.*` keys, for the `hermes-phoenix` plugin.
- Generalized the OpenClaw-specific header table into a single
  platform-neutral caller-metadata allowlist. The OpenClaw family, its
  `openclaw.*` audit keys, the 256-byte cap, and the sanitization rules are
  unchanged.
- The allowlist stays compiled in rather than operator-configurable, so no
  configuration change can route a credential header into the audit log.
- `X-Phoenix-Tool` remains an attestation policy input and is never recorded
  as caller metadata; the audit-only `X-Hermes-Tool` hint cannot satisfy
  `allowed_tools`.
- Added unit coverage for Hermes capture, absent headers, oversize/control
  sanitization, ACL and attestation spoof resistance, both families on one
  request, and an allowlist self-check that rejects credential-bearing or
  `X-Phoenix-*` entries. Added e2e scenario 20.
- `GET /v1/secrets` list responses now return `"paths": []` instead of
  `"paths": null` when no paths are visible.

> `v0.16.0` is the minimum Phoenix version for `hermes-phoenix` first-class
> audit metadata. Older servers ignore the `X-Hermes-*` family entirely.

## v0.15.2 (2026-07-12)

### OpenClaw Exec Provider Merge-Review Fixes

- Session mint with `PHOENIX_ROLE` no longer fails when the home directory
  cannot be determined and no `PHOENIX_SEAL_KEY` is set; the CLI now mints an
  unsealed session, matching the missing-key-file behavior.
- The exec provider short-circuits an empty `ids` list to an empty response
  without calling the resolve API.
- The exec provider rejects trailing non-whitespace data after the stdin JSON
  request object.
- Audit metadata sanitization now strips Unicode format/bidi control
  characters (category Cf, e.g. U+202E) from `X-OpenClaw-*` header values.
- Added tests for the sealed-envelope decrypt branch, non-200 server
  responses in the exec-provider path, missing-HOME session mint, and
  format-control sanitization.
- Documented the three exec-provider auth modes (bootstrap token + role,
  mTLS + role, pre-minted session token) and the invalid combinations,
  added `HOME` to the recommended `passEnv` example, documented the
  audit-only `X-OpenClaw-*` metadata headers, and noted that signed resolve
  is not supported in the exec-provider path. `phoenix openclaw-exec-provider`
  is now documented as the canonical command form.

## v0.15.1 (2026-06-17)

### OpenClaw Audit Metadata

- Captures sanitized allowlisted `X-OpenClaw-*` metadata headers on server audit entries as audit hints only.
- Omits raw `X-OpenClaw-Session-Key` from audit records.
- Added tests proving spoofed OpenClaw headers do not affect Phoenix authorization, attestation policy identity, or sealed-response policy decisions.

## v0.15.0 (2026-04-27)

### OpenClaw SecretRef Exec Provider

- Added `phoenix openclaw-exec-provider` for OpenClaw's built-in exec SecretRef provider protocol.
- Added `phoenix secret-provider openclaw` and `phoenix resolve --stdin-json` aliases for compatibility with OpenClaw exec-provider configuration.
- The provider reads OpenClaw's stdin JSON request, resolves requested ids through Phoenix using the existing auth/session/mTLS/sealed-response paths, and writes OpenClaw-compatible `values`/`errors` JSON to stdout.
- Added tests for request parsing, stdout response shape, id normalization, and partial per-id failures.
- Updated OpenClaw integration docs to distinguish bootstrap/config SecretRefs from runtime `openclaw-phoenix` plugin tools, and to stop claiming plain `phoenix resolve <ref>` is the exec-provider protocol.

## v0.13.5 (2026-04-07)

### Step-Up Authorization Hygiene

- Fixed step-up authorization semantics so approved step-up sessions can
  temporarily grant access beyond the base agent ACL when the role is
  explicitly configured with `elevates_acl: true`.
- Fixed elevated step-up session renewal so temporary ACL elevation cannot be
  extended transparently; elevated sessions now require a fresh mint and human
  approval to continue.
- Preserved path policy, attestation, seal-key binding, expiry, and revocation
  enforcement for elevated step-up sessions.
- Added targeted API/session tests covering elevated access, revocation,
  expiry, non-step-up ACL behavior, policy/seal-key enforcement, and
  reapproval-required renewal behavior.
- Updated session/auth/API docs and SDK approval classification for the new
  `STEP_UP_REAPPROVAL_REQUIRED` denial path.

## v0.13.4 (2026-04-04)

### Stabilization Fixes

- Fixed CLI role-session cache reuse so repeated `PHOENIX_ROLE` invocations
  reuse valid cached sessions and only renew near expiry instead of minting
  fresh sessions unnecessarily.
- Fixed role-bound sealed sessions so requests consistently use the same seal
  key resolution path as session minting, including
  `~/.phoenix/session-seal-<role>.key`.
- Fixed `phoenix list` and adjacent sealed request paths to send
  `X-Phoenix-Seal-Key` when using sealed role sessions.
- Added sealed-success audit metadata so allowed sealed reads and resolves are
  distinguishable from plaintext success paths.
- `phoenix policy show` now displays `require_sealed`.
- Clarified `phoenix keypair generate -o` as a file path, with fast failure for
  directory-style output values.
- Fixed dashboard template rendering so page-specific `content` blocks do not
  collide across pages.

## v0.13.3 (2026-03-20)

### Session Identity

Role-based session tokens replace static bearer tokens for agent access.

- **Named roles** — define namespace scope, allowed actions, bootstrap trust,
  and optional step-up approval per role in server config
- **Session tokens** — short-lived (`phxs_` prefix), scoped credentials with
  auto-renewal and explicit revocation
- **Bootstrap trust** — roles declare which auth methods (bearer, mTLS, local,
  token) can mint sessions
- **Step-up approval** — roles with `step_up: true` require human confirmation
  via `phoenix approve` before the session is granted
- **CLI** — `phoenix sessions list|info|revoke` for session management
- **SDK** — `NewWithRole()`, `MintSession()`, `ListSessions()`, `RevokeSession()`,
  and error classification helpers (`IsSessionExpired`, `IsSessionRevoked`,
  `IsScopeExceeded`, `IsApprovalRequired`, `IsActionDenied`)
- **MCP** — auto-mint via `PHOENIX_ROLE`, background renewal,
  `phoenix_session_list` and `phoenix_session_revoke` tools, agent-friendly
  denial messages with remediation hints
- **Structured denials** — machine-readable denial codes on all session and
  access control failures (SESSION_EXPIRED, SCOPE_EXCEEDED, etc.)
- **Audit** — full session lifecycle audit trail: mint, renew, revoke, auth
  failures with session context, step-up approval workflow events
- **Access isolation** — session tokens can only inspect/revoke their own
  exact session; no ACL escalation from scoped credentials

### MCP Streamable HTTP Transport

The MCP server now supports Streamable HTTP in addition to stdio:

```bash
phoenix mcp-server --http 127.0.0.1:8080 --mcp-token <token>
```

Endpoint: `/mcp`. Auth via `Authorization: Bearer <mcp-token>`. Tool identity
headers carry through for policy evaluation.

### Operator Dashboard

Lightweight browser-based operator UI at `/dashboard/` — no external
dependencies, all assets embedded via `go:embed`.

- **Overview** — secret/agent/session counts, server uptime, recent audit
- **Approvals** — pending step-up approvals as cards with full context;
  approve/deny with shared safety checks (role, bootstrap, attestation, seal key)
- **Sessions** — active sessions table with filters and one-click revoke
- **Audit** — filterable audit log with auto-refresh
- **Roles** — read-only role inspection with namespace/action/trust pills
- **Auth** — cookie-based with HMAC-signed tokens, bcrypt password or PIN,
  CSRF protection on all mutations (including logout), `Secure` cookie
  flag auto-detected from TLS
- **Rate limiting** — exponential backoff per source IP on login
- **Audit** — full lifecycle: login success/failure, logout, expired session
  rejection, CSRF failures, approve/deny/revoke actions; post-login actions
  tagged `dashboard@<ip>` for per-operator distinction
- **Mobile** — responsive layout with bottom nav bar on small screens
- **Design** — dark industrial theme, phoenix red-orange accent gradient

### Infrastructure & Publishing
- Added GitHub Actions repository secrets required for Docker publishing:
  - `DOCKERHUB_USERNAME`
  - `DOCKERHUB_TOKEN`
  - `DOCKERHUB_NAMESPACE`
- Docker Hub org namespace is now `phoenixsecdev` with repository `phoenixsecdev/phoenix`.
- Updated release workflow Docker image target from `phoenixsec/phoenix` to `phoenixsecdev/phoenix`.
- Added `workflow_dispatch` trigger to `release.yml` so releases can be run manually for verification.

### Repository Security
- Enabled branch protection on `main`:
  - Pull request required before merge
  - 1 required approval
  - Dismiss stale reviews on new commits
  - Require conversation resolution
  - Force-push disabled
  - Branch deletion disabled
  - Admins are enforced

### Notes
- Deploy keys are disabled by org/repo policy, so push auth was set up using a personal GitHub SSH key instead.
