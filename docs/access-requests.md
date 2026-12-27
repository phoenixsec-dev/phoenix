# Access Requests (request-use grants)

An agent gets told "no" for a secret. Instead of a human editing the ACL, the
agent asks Phoenix for temporary use of **that exact secret**. A human approves
or denies. An approval becomes a **grant**: this agent, with this credential,
from this IP, may read this path until a clock runs out or its uses are spent,
whichever comes first. A human can revoke it at any time. Every step is in the audit log.

A grant holds no secret and no token. The agent keeps using its own identity
(its bearer token or [local service socket](local-service.md#ask-for-temporary-access)). **Session tokens
(`phxs_`) can never request or use a grant.** No session roles are needed.

Humans decide on the dashboard (`/dashboard/requests`) or, for identities
listed in `approvers`, with `phoenix approve req_...`. Agents ask with
`phoenix request` (or the MCP tool `phoenix_request_use`) and use a grant with
`phoenix exec --redact-output`.

## The flow in one screen

```bash
# Agent: told ACL_DENIED with "next: ... phoenix request infra/b2/app-key ..."
phoenix request infra/b2/app-key --reason "nightly backup fails auth" --ttl 30m

# Human: dashboard -> Requests -> No / Once / 15 minutes / Always
#   (or, as an approver identity:  phoenix approve req_... --ttl 15m --uses 1)

# Agent: use it. The value goes into the child's env, never into the output.
phoenix exec --redact-output --env B2_KEY=phoenix://infra/b2/app-key -- ./backup.sh

# Human: take it back early (dashboard -> Requests -> Revoke, or)
phoenix grants revoke gnt_...
```

## Turning it on

New installs (`phoenix-server --init`, `config.example.json`) have it on.
Upgraded installs have no `access_requests` block, which means **off**.

1. Add the block below to the server config (all defaults shown).
2. Make sure someone can approve: enable the dashboard (`--init` already did on
   a new install), or [set up an API approver](#protecting-api-approvers). The server
   warns at startup if nobody can approve.
3. Restart the server. Settings are read at startup.

With a bearer token, the first request makes and brings a seal key.
See [The agent's key](#the-agents-key). A socket uses the admin-registered key.

Check it with `phoenix whoami` when using a token: the `Requests:` line shows
`enabled=true` and whether the seal key is registered.

## Configuration

```json
"access_requests": {
  "enabled": true,
  "request_ttl": "1h",
  "default_grant_ttl": "1h",
  "max_grant_ttl": "8h",
  "grantable_actions": ["read_value"],
  "require_sealed": true,
  "bind_source_ip": true,
  "approvers": [],
  "deny_paths": [],
  "notify_url": "",
  "notify_token_ref": "",
  "notify_include_paths": false,
  "notify_dashboard_url": "",
  "store_path": ""
}
```

| Key | Meaning |
|---|---|
| `enabled` | Off when the whole block is missing (every upgraded install). `phoenix-server --init` and `config.example.json` turn it on. |
| `request_ttl` | How long a request waits for a decision (default `1h`, min `1m`). A request only asks: nothing is given until a person says yes. |
| `default_grant_ttl` / `max_grant_ttl` | Grant length when the agent does not ask / the ceiling. `1m <= default <= max <= 24h`. |
| `grantable_actions` | Must be `["read_value"]`. `write` is a startup error ("write grants are not supported yet"); `list`, `delete`, `admin` are never grantable. |
| `require_sealed` | Granted values are served only sealed to the agent's **registered** seal key. An agent without one brings it with its first request; a request that brings none gets `SEAL_KEY_NOT_REGISTERED`. |
| `bind_source_ip` | The grant only works from the IP that made the request. |
| `approvers` | ACL agent names allowed to approve over the API. Empty = dashboard only. ACL `admin` alone is **not** enough, and nobody can approve their own request. The name must also still be in the ACL. Unknown names are reserved. When requests are enabled in the config, the server warns about them at startup. |
| `deny_paths` | Globs (`phoenix/**`, `infra/*`, exact paths) that can never be requested. |
| `notify_url` | Where to POST a short message for each new request, e.g. an ntfy topic URL. Empty disables only the webhook. Must be `http://` or `https://`, with no `user:password@`, query or fragment. See [Notifications](#notifications). |
| `notify_token_ref` | A `phoenix://` reference to a token in this Phoenix store. Read at send time and sent as `Authorization: Bearer <token>`. Never write the token itself into the config. |
| `notify_include_paths` | `true` adds the requested paths to the message. Off by default. |
| `notify_dashboard_url` | The address you use to open the dashboard, e.g. `https://phoenix.example.net`. Used only to build the link in the message. Empty = no link. |
| `store_path` | Where grants live. Empty = `grants.json` next to the ACL file (mode `0600`). This path is checked at every start, even without an `access_requests` block: if it (or its temp files) is the same file as the ACL, audit log, secrets data file, master key, policy or CRL file, resolved through relative paths and symlinks, the server refuses to start and touches nothing. The grants file itself must not be a symlink. Set `store_path` to a separate regular file to fix either problem. |

Turning it off (`enabled: false`) stops new requests (`501 REQUESTS_DISABLED`)
**and** all grant-backed access. Records stay on disk; listing and revoking
still work. Turning it back on resumes only grants that have not expired or
been revoked. The dashboard's
[Settings page](dashboard.md#settings-dashboardsettings) can do the same at once,
without a restart, as long as `enabled` is `true` here. It can also switch off
Always and the request alerts.

### Protecting API approvers

A listed name gives approval authority to whoever holds its current bearer
token. Sessions and machine sockets cannot approve. The dashboard uses its own
login and works with an empty list.

Before listing a name, verify who controls its token. On upgrade, or before
adding a name back, rotate the token if a previous administrator might know it.
For a new identity, create it during trusted setup before other administrators
have access, or add it directly to the ACL file. Add the name to
`access_requests.approvers` and restart the server.

While the name is listed, the server refuses API and CLI attempts to create,
replace or delete the identity or to set or remove its token. This includes
`--force`, identities without tokens, and names missing from the ACL. The
protection stays in effect when requests or CLI approvals are off. A refusal
returns 403 and records `protected_approver` in the audit log. Labels and
permissions still follow their usual rules.

If you suspect a token leak and have the dashboard, first switch off
**Answering from the command line** in Settings. This pauses API approval for
all listed names while you rotate the token. The dashboard can still answer.

If startup warns that a listed name is missing from the ACL, the server
operator can add it under `agents` in `acl.json` with a matching `name` and
an empty `permissions` list. To issue or rotate its token, set `token_hash`
to a fresh [unique token hash](authentication.md#one-token-per-identity-fixing-a-file-that-shares-one),
then [reload the ACL](permission-changes.md#loading-a-hand-edited-file) or
restart. Keep the name listed throughout. Removing it from the list and
restarting gives agent administrators control of that identity again.

## Agent flow

1. The agent reads a secret and is denied: `403 ACL_DENIED` with
   `next_step: request_use`. `request_use` is only offered when the feature is
   on, the action is `read_value`, the path is not in `deny_paths`, and no
   [machine rule](#machine-rules-win-over-requests) keeps the path from the
   agent's address. Otherwise the next step is `ask_user`.
2. It asks, with its own identity (not `PHOENIX_ROLE`):
   `phoenix request <path>... --reason "..." [--ttl 30m] [--wait]`.
   Up to 10 exact paths: no wildcards (`* ? [ ] { }`), no control characters,
   and no invisible formatting characters (bidi marks, zero-width spaces, soft
   hyphens), so every path looks exactly like what it is when a human approves
   it. The answer is a `req_...` id.
3. It tells the user in chat what it asked for and why.
4. It waits, without blocking on it: a request waits up to `request_ttl` (an
   hour by default) for a person. `phoenix request status req_...` checks once;
   an agent checks when the user says they answered, or every few minutes.
   `--wait` polls every 5 seconds until the answer, for a script or a person at
   a terminal; stopping it leaves the request open. Each status has a
   `next_step`: `wait` (pending), `use_exec` (approved), `ask_user`
   (denied, expired or revoked) or `request_use` (the grant's time or uses
   ran out). An approval says how far it goes: `one use left`, `until 14:32`
   or `always`. After a no, the agent must not ask again by itself.
5. Approved: it uses the secret through `phoenix exec --redact-output`
   (see [Using a grant](#using-a-grant)).

The agent's CLI commands:

| Command | Does |
|---|---|
| `phoenix request <path>... --reason "..." [--look] [--ttl 30m] [--wait]` | File a request. `--look`: to see the value, not only use it. `--wait` polls every 5s and exits non-zero on deny/expiry |
| `phoenix request status <req_id>` | State plus the exact next command |
| `phoenix whoami` | Identity, ACL rules, active grants, pending requests |
| `phoenix grants` | Your grants |
| `phoenix grants revoke <gnt_id>` | Give up your own grant early |

All of these use the agent's **own** identity (`PHOENIX_TOKEN` bootstrap
token). `PHOENIX_ROLE` is ignored and a `phxs_` session token is
refused before anything is sent. The exception is `phoenix whoami`, which uses
whatever credential you have (session included) so it can show what that
credential can do.

When a read is denied with `next_step: request_use`, the CLI and MCP print
the concrete command, e.g.
`next: request temporary use from a human: phoenix request infra/b2/app-key --reason "why you need it"`.
The path is only pasted in when it is plain path characters
(`A-Z a-z 0-9 . _ / -`); otherwise the hint says `<path>`.

MCP (`phoenix mcp-server`) has `phoenix_request_use`, `phoenix_request_status`
and `phoenix_whoami`. None of them returns a secret value. The first two ask
as the agent itself even when the MCP server runs with `PHOENIX_ROLE`.

## Requests from a socket

The server binds each request and grant to the hidden identity serial, the
active machine enrolment and the exact socket mapping. Replacing any of them
ends access, even if the names stay the same. Approvers see the machine and
socket names. Only read requests are accepted, with Once or timed approval.
For [sealed socket reads](local-service.md#ask-for-temporary-access) the admin
registers the key and the workload sets `PHOENIX_SEAL_KEY`. The automatic
key setup below applies to bearer tokens.

A caller that a machine [recognizes](local-service.md#recognize-a-coding-agent) by its
program has no socket of its own. Its requests and grants belong to the rule, the
login's user number, the machine's enrolment and the identity. Everything that rule
covers shares them, and the card says so. All else is as for a socket.

## The agent's key

Approved values travel sealed to the agent's key (`require_sealed`). Nobody has
to set that up:

1. `phoenix request` (or the MCP tool `phoenix_request_use`) makes the key pair
   on the agent's machine, keeps the private half in a file only that account
   can read, and sends the public half with the request.
2. The card says **Brings a new key**, with the key, on its own line. Once,
   15 minutes, Always or any other yes approves and registers it in one step.
   A No or an expiry registers nothing.
3. From then on `phoenix exec` and the other CLI commands use the key by
   themselves. Until it is registered they do not, so nothing else changes.

### Where the private half is

| The agent runs | Private half |
|---|---|
| CLI (`phoenix request`, `phoenix exec`) | `~/.config/phoenix/keys/<agent>-seal.key`, mode `0600`, in a folder made `0700` |
| MCP server (`phoenix mcp-server`) | The same file, for the account the MCP server runs as. It asks; `phoenix exec` under the same account and token uses the answer. The MCP tools use it only to open an approved look |
| A host whose home folder is read-only or not kept (plugin hosts, services, containers) | `PHOENIX_KEY_DIR=<folder>` moves it. Set it for the part that asks and for `phoenix exec`, to a folder that survives restarts and that only this agent can write. A folder others can write to is refused |
| `PHOENIX_SEAL_KEY` is set | That file. Nothing is made; its public half is what a request brings |

The file's first line marks it as a kept key, and its second names the agent it
was made for. The CLI uses a
file at that path only when it names this agent, so a key saved there by hand
(or by `keypair generate --output`) is never brought by mistake. `PHOENIX_SEAL_KEY`
can point at either kind of file; the per-role key file and the SDKs read only
the `keypair generate` kind.

If the key cannot be kept, the request says why and goes out without one; the
server then refuses it with `SEAL_KEY_NOT_REGISTERED` when it needs one.

The file is never replaced. Its name is the agent's when that is a plain lower-case
name; any other is hashed, so that agents sharing an account keep separate keys
also where file names ignore case. Go by the path that `phoenix request` prints.
It is never a file `phoenix keypair generate` wrote (`<name>.seal.key`): point
`PHOENIX_SEAL_KEY` at that one. Two machines that share one token must use the same
file: copy it, or give each its own identity. The kept file itself must not be a
link; the folder may be. The file and folder must belong to
the account (or root). Before a new key goes out, the folder it is in and every
folder above it up to `/` are synced to disk, on the real path with links
resolved, so a power cut cannot lose a key the server has. Where one of them
cannot be opened (such as a `/home` that others may only pass through), set
`PHOENIX_KEY_DIR` to a folder whose parent folders the account can read.
Phoenix makes durable what it creates; links (and folders) the operator made on
the way to the key folder are the operator's to keep on disk.

Before a read the CLI asks the server which key is registered. If it cannot find
out, the command fails; it does not fall back to reading plain.

### Rules

- **It belongs to the token that asked.** Give the agent a new token and the key
  is gone with the old one; its next request brings the same file again, one
  tap. A key an admin registered stays.
- **A request never replaces a key.** When the agent has another one, the request
  is refused with `SEAL_KEY_EXISTS`. Replacing is an admin act:
  `phoenix keypair generate <agent> --force`. That is also the way out when the
  private half is lost: set `PHOENIX_SEAL_KEY` to the file it writes.
- **One new key at a time.** While a request waits, the same token asking with a
  different key is refused (`SEAL_KEY_CONFLICT`) and noted on the card (if the
  grants file cannot be saved right then, the refusal says the human may not see
  it; it is tried again while that request waits, until a restart), with the
  address it came from. Two copies of the agent, or somebody else with its token.
- **The answer says what it saw.** An API approver sends back `seal_public_key`
  and, when another key was refused, `other_key_seen`; `phoenix approve` shows
  both and does that. An answer that saw less, or a CLI from before this, gets
  `SEAL_KEY_NOT_SHOWN` and registers nothing.
- **The agent is told a fingerprint, not the key.** Presenting the key is what
  path policy `require_sealed` asks for, so a token alone must not be able to
  look it up. Approvers and the dashboard see the key.
- Asking again with a key replaces an identical waiting request that brought none
  (made before sealing was required, or kept by an older server).
- An agent whose access list allows a path that policy only hands out sealed
  (`require_sealed`) may ask for it to get its key registered.

## Approving

### In the dashboard

**Requests** (`/dashboard/requests`) is the one page for this. A waiting
request is a card that asks one question, "May courier use infra/b2/app-key?",
with who asked and from which address, the agent's reason, the time left, and
four buttons:

| Button | What it gives |
|---|---|
| **No** | Nothing. The agent is told a human said no and not to ask again (10-minute cooldown). An optional note under **More** goes back to it. |
| **Once** | One read of each ticked secret, within the time the agent asked for. |
| **15 minutes** | Any number of reads for 15 minutes (less if the agent asked for less, or `max_grant_ttl` is lower). |
| **Always** | `read_value` on exactly the ticked paths, put on the agent's own access list. See [Always](#always). |

**More** has the rest: another of the listed times, "or N uses" (whichever
runs out first), the note, and what each button means for this request. With
several paths, untick the ones you do not want. Nothing here can widen what
was asked.

A card also shows each path in full with badges (**does not exist**, **hidden
from this agent**, **already allowed**), a red line for anything that would
make a yes fail (no seal key, token replaced since it asked, agent deleted), the
new key the request brings, if any ([The agent's key](#the-agents-key)),
and the path's attestation requirements. An answer never waives those. The
reason is in a box labelled **Agent says (not verified)**: escaped,
control/bidi/zero-width characters stripped, at most 300 characters, never a
link.

With the [1Password backend](configuration.md#1password-runtime-backend-broker-mode-read-only),
a request checks the spelling without confirming whether the field exists.
Approval checks that every selected path names one listed field. Untick any
missing or ambiguous paths before approving the rest. Each read checks the
listing again, subject to the configured cache lifetime.

Below the waiting cards:

- **Active now**: open grants with the time and uses left, and **Revoke**.
- **Always**: every path an agent may read because of an Always, and
  **Remove**. Removing counts from the very next read.
- **Expired, nobody answered** and **History** (30 days).

The page is live: a new request appears within about two seconds on any open
dashboard page, as a card in the list here and as a popup anywhere else
(**Later** closes it). It polls with plain short requests, so it needs nothing
special from a reverse proxy and picks up by itself after a lost connection. A
card on screen is never redrawn while you are using it, and one that expires
stays, marked expired. **Notify while this dashboard is open** turns on a browser
notification for when the tab is in the background; browsers offer that only
over HTTPS or on localhost. The page works without JavaScript too, just not
live.

Answers run the **same re-checks as the API** (current config, `deny_paths`,
address rules, `require_sealed`, the agent still exists with the token that asked,
active-grant cap) and are recorded as `dashboard@<ip>`. The dashboard login is
the approver here: the `approvers` list only controls API/CLI identities. Two
people, or a double tap: the first answer counts, the same answer again
returns the same result and adds nothing, and any other answer says the
request was already answered.

`/dashboard/requests/<req_id>` opens the page at one request, or shows how it
ended. Notifications link there, and the login page brings you back to it. The
old addresses (`/dashboard/approvals`, `/dashboard/grants`) redirect.

### Always

Always adds a rule to the agent's own access list (`acl.json`): `read_value`
on that exact path, never a wildcard, marked with the request it came from. It
is the same as writing the rule by hand, so it has no time limit, works from
any address, may be served plain (`require_sealed` and `bind_source_ip` are
for grants), also counts for the agent's role sessions when their scope covers
the path, and stays when access requests are turned off. Path attestation
policy still applies.

The audit log has `access_request.approved` with `always: true` and the
request id, and `always.removed` when it is taken back. Only the dashboard can
answer Always: an API approver need not be an admin, and this changes an
access list. Logins ([SSH](ssh-certificates.md)) have no Always.

Giving the agent a new token with a new permission list
(`phoenix agent create --force`) replaces all its rules, these included.

### From the CLI

Only identities listed in `approvers` (not sessions):

| Command | Does |
|---|---|
| `phoenix pending` | Pending access requests, with every path |
| `phoenix approve <req_id> [--ttl 15m] [--uses N] [--path p ...] [--yes]` | Shows every path (`+` kept, `-` removed by `--path`), action, TTL, use limit and the unverified reason, then asks y/N. `--uses 1` is the dashboard's Once |
| `phoenix deny <req_id> [--note "..."]` | Deny; starts the 10-minute cooldown |
| `phoenix grants [--all] [--agent name]` | List grants |
| `phoenix grants revoke <gnt_id>` | Revoke now |

`phoenix approve` and `phoenix deny` take a `req_...` ID. (`apr_...` IDs
belonged to step-up approvals, which were removed; those print why.) The y/N
answer is read from `/dev/tty`, or stdin when there is no terminal; `--yes`
skips the prompt for scripts.

Approval re-checks the **current** config: feature on, action grantable, no
path in `deny_paths`, no path whose address rule blocks the address that
asked, TTL clamped to `max_grant_ttl`, `require_sealed` and
`bind_source_ip`, the agent still exists, at most 10 active grants.

## A look at a value

Where agents [use secrets without seeing them](use-without-seeing.md), a request
with action `look` (`phoenix request <path> --look`) asks to be shown the value. It
is a request of its own kind: a yes to using a secret never shows it. The card says
the agent wants to see the value and has only **No** and **Once**. Every yes, from the
API too, is for one look; Always or a higher number of uses is refused
(`ALWAYS_NOT_ALLOWED`). It can be asked wherever `read_value` can.

## Request-only secrets

A policy rule with `request_only: true` makes a secret readable by agents only
through a request: no standing permission reads it, `*:admin` included. The
denial is `REQUEST_ONLY`, with `next_step: request_use` where the caller can ask
from where it is (`ask_user` with requests off,
or from an address a rule blocks), and a request is filed
even when the agent's ACL allows `read_value` (it is never `ALREADY_ALLOWED`).
The card says "Request-only" and has no Always button (only the dashboard ever
answers Always, and it refuses Always on these paths with `ALWAYS_NOT_ALLOWED`). Once and timed answers work as
usual, and the grant still passes the path's `source_ip` and `require_sealed`.
An Always answer given before the path became request-only stops reading it.
See [policy-and-attestation.md](policy-and-attestation.md#request-only-secrets)
for setting the rule and why taking it off always needs a person.

A request-only path that is also in `deny_paths` could never be read; Phoenix
refuses that pair.

## Machine rules win over requests

A policy rule with `source_ip` says *where* a secret may be read from. A request
and a person's yes say *who* may read it. A yes cannot change the where, so:

- A request for a path whose rule does not allow the address it comes from is
  refused at once with `ADDRESS_NOT_ALLOWED`. No card is shown and nobody is
  pinged, because approving it could never work. The answer names the agent's
  own address, never the allowed ones.
- A request filed before the rule blocked its address (an older server, or the
  rule changed while it waited) is refused the same way when someone answers
  it.
- To let a new machine read the path, change the rule:
  `phoenix policy add-source-ip '<pattern>' <address>`, which keeps the rest of
  it. The refusal gives that exact command to an agent that may change rules (with only `ask`, not for a rule that names a hidden secret). An agent with `policy: ask`
  sends that to the Requests page as a permission change, where a person
  approves it; it is logged and `phoenix changes undo` takes it back. See
  [permission-changes.md](permission-changes.md).
- `require_sealed` rules are not checked here: they are about how a value is
  delivered, not where. A path's own `require_sealed` still applies to every
  read, with a grant too, and `phoenix exec` reads sealed by itself.
- A grant made before this check (v0.28.0) whose reads the rule blocks stays
  until it runs out or is revoked, but every read with it is still refused by
  the rule, as it always was.

## Using a grant

`phoenix exec --redact-output --env NAME=phoenix://<path> -- <command>` with
the same socket or bearer token that asked and [its key](#the-agents-key),
from the same IP when address binding is on. Exec resolves sealed, decrypts in its own process, and
gives the child the value but no Phoenix credentials. A plain `GET` or
`resolve` without the registered seal key gets `SEALED_REQUIRED` while
`require_sealed` is on.

With `PHOENIX_ROLE` set, exec first asks with the role's session. Sessions never
use grants, so for a path the role may not read, exec asks again with the agent's
own token at `POST /v1/resolve-approved`. There the server allows a read only
through a grant that matches right now or an exact Always; the agent's other
access does not count.

### Uses

A grant with a use limit counts each path separately: Once on two secrets lets
each be read one time.

- A use is spent only when the value is handed over. A refused read, a dry run,
  a missing secret or an unmet policy costs nothing.
- `phoenix exec` resolves all or nothing: if one reference is refused, none is
  delivered and no use is spent. It also looks for the command first, so a typo
  in it costs nothing. Once the value was handed over the use is gone, even if
  the command then fails.
- The same path twice in one `exec` or resolve is one use.
- The count is saved before the value leaves the server, so it is exact under
  any number of calls at once and after a restart. If it cannot be saved,
  nothing is delivered (`REQUESTS_DEGRADED`). If the connection drops right
  then, the use is still spent: the server cannot know whether the value
  arrived. The same goes for a disk that fails twice in a row (the save, then
  putting the old file back): nothing is delivered, and the use may count as
  spent after a restart. It is never given back twice.
- When several grants cover a path, one without a use limit is used first.
- After the last use, reads get `GRANT_EXPIRED` with `request_use`.
- For an SSH login a use is one certificate, not one connection. It can log in
  until the approval's time ends, and Revoke ends that earlier.

### `--redact-output`

Without it, exec replaces itself with the command. With it, exec stays as the
parent, pipes the command's stdout and stderr, and replaces every resolved
value with `[REDACTED:<NAME>]` before passing the output on. The exit code is
passed through (128 + signal number if the command was killed). SIGTERM and
SIGHUP sent to exec go to the command; Ctrl-C reaches it from the terminal.

- It catches **accidents**: a script echoing its token, `curl -v` printing the
  `Authorization` header into an agent's transcript.
- It does **not** stop a hostile command: base64, splitting the value, writing
  it to a file or the network all get past it.
- A value split across two output chunks is still caught (the possible start
  of a value is held back until the next chunk). A value split between stdout
  and stderr is not.
- Values shorter than 4 bytes are not redacted (they would garble normal
  output); exec prints a warning naming the variable.
- Output that ends in the first few bytes of a secret is held until more
  output arrives or the command exits.

What a grant never does:

- It is never consulted for session tokens, for `list`, `write` or `delete`.
- It never waives the path's attestation policy (`source_ip`, `require_sealed`).
- It never makes `GET /v1/policy/check?check=allow_unseal` true, so an
  envelope cached while the grant was active cannot be unsealed by plugin
  unseal tools later.

## Revoking

Dashboard -> **Requests** -> **Revoke** (a grant) or **Remove** (an Always), or
`phoenix grants revoke gnt_...` (the owning agent, or an approver). Revoke is
idempotent. The very next use gets `403 GRANT_REVOKED` with next step
`ask_user`. If either cannot be saved, the page says `REVOKE_NOT_DURABLE` in
red: access is denied but that is not saved, and a restart may bring it back. Fix
the disk: the save is retried every 30 seconds, or do it again.

Expiry and revoke are checked on every request (no cache). Replacing an agent's
bearer token ends its grants: a grant is bound to the exact token that asked.
That includes an SSH login already signed under one: new logins stop at once
and an open session ends within about 30 seconds, as with a revoke.
Deleting an agent revokes its grants first.

### What revoke cannot do

- **It cannot take back a value already delivered.** The agent (or the
  child process) may have kept it. Rotate the secret if that matters.
- It does not stop a process that is already running with the value in its
  environment.
- A revoke that cannot be saved (`REVOKE_NOT_DURABLE`) denies at once, but a
  restart before a retry succeeds may bring the access back.

## Notifications

For a closed dashboard or expired sign-in, use [device notifications](web-push.md).
A push opens the exact access, SSH or permission request after sign-in. The
webhook below is optional and independent. A duplicate pending access request
produces neither a second push nor a second webhook.

Set `notify_url` and Phoenix sends one POST for each **new** request (`201`).
A repeat of a request that is already pending sends nothing. The POST runs in
the background with a 5 second timeout, no retries and no redirects. If it
fails, the server logs one line and the request goes on as normal.

What is sent:

- agent name, action, how many paths, the request id
- a link to `<notify_dashboard_url>/dashboard/requests/<req_id>` when
  `notify_dashboard_url` is set. The link is never built from the address the
  agent used to reach Phoenix.
- the paths, only when `notify_include_paths` is `true`

A change on the dashboard's Settings page sends one too, and so does a secret
shown or copied there. Each of these can be switched off on that page.
Switching one off sends its own last alert first, even when settings alerts are
already off, so no alert ever stops in silence.

What is never sent: the agent's reason, approve links, tokens of any kind.
You still log in to the dashboard to approve.

The message is plain text with ntfy headers:

```
POST <notify_url>
Content-Type: text/plain; charset=utf-8
Title: Phoenix: access request
Tags: key
Priority: high                                                    (only on pings that wait for a person)
Click: https://phoenix.example.net/dashboard/requests/req_...   (only with notify_dashboard_url)
Authorization: Bearer <token>                                     (only with notify_token_ref)

courier asks for read_value on 1 secret.
Request req_...: answer it in the Phoenix dashboard.
https://phoenix.example.net/dashboard/requests/req_...
```

Any webhook that accepts a plain-text POST works too; it can ignore the
headers.

A ping about something waiting for you (a secret request, a root login request,
a permission change an agent asks for) is sent with ntfy's `Priority: high`.
Pings that only report something already done (a setting changed, a secret
shown, permissions changed) keep the default priority.

At startup the server logs that notifications are on and the notify host
(not the full URL: an ntfy topic name works like a password). It warns when
`notify_url` is plain `http://` to a non-loopback host and
`notify_token_ref` is set, because the token would cross the network
unencrypted.

The same `notify_url`, token and link settings carry the dashboard's ping for a
secret shown or copied, which works with access requests off too and has its own
switch: see
[Showing and copying secrets](dashboard.md#showing-and-copying-secrets).

### ntfy example

Store the ntfy access token in Phoenix (not in the config), then point the
config at it:

```bash
phoenix set phoenix/ntfy-token -d "ntfy token for approval pings"   # paste tk_... when asked
```

```json
"access_requests": {
  "enabled": true,
  "notify_url": "https://ntfy.example.net/phoenix-approvals",
  "notify_token_ref": "phoenix://phoenix/ntfy-token",
  "notify_dashboard_url": "https://phoenix.example.net"
}
```

Restart the server. Subscribe to `phoenix-approvals` in the ntfy app; tapping
a notification opens that request. If your session has ended, sign in to see
it. The [installed app](dashboard.md#install-it-as-an-app) can ask for a
passkey automatically. Answering the request is a separate step.
The token is read from the store each
time a message is sent, so rotating it needs no restart. If the reference
cannot be read, nothing is sent (an unauthenticated post could land on a
public topic) and the server logs why, without the token. Consider adding
`phoenix/**` to `deny_paths` so no agent can request the token itself.

### A sound of its own for "an agent is waiting on you"

The ntfy Android app gives each priority its own notification channel, so a
high priority ping can make a different sound from your other alerts. Long-press
the ntfy app, tap **Notifications**, open **High priority** and pick a sound
(or use **Settings > Channel settings** in the app). See
[ntfy: from your phone](https://docs.ntfy.sh/subscribe/phone/).

That channel is shared by every topic you follow, so other high priority alerts
get the same sound. To keep the rest as they are, give Phoenix a topic of its
own (like `phoenix-approvals` above) and, in that topic's settings in the ntfy
app, turn on custom notification settings: the topic then gets channels of its
own, and you set the sound there.

## Limits

- Exact paths only, at most 10 per request, `read_value` or `look` only.
- 3 pending requests per agent, 50 pending in total.
- 10 new requests per agent per hour.
- 10-minute cooldown on a path after a human denies it. A No to using a secret also
  covers a look at it; after a No to a look, asking to use it is still possible.
- 10 active grants per agent (a further approval returns `GRANT_LIMIT`; the
  request stays pending).
- Reason capped at 300 characters.
- Grants last at most `max_grant_ttl` (24h ceiling).

Each `429` carries `Retry-After`. Limits are worked out from the saved
requests, so a restart does not reset them.

## The grants file and older servers

Never run an older server and this one on the same files at once, also not for the
moment of an upgrade or rollback: see
[One server per set of files](configuration.md#one-server-per-set-of-files).

`grants.json` keeps grants with a use limit in their own `limited_grants` map.
A server older than use limits does not know that map: it opens the file, runs
normally, never honours one of those grants, and drops them when it next saves.
Grants without a limit, requests and cooldowns carry over both ways. Files from
older servers load unchanged.

An Always rule in `acl.json` carries an `always` mark (request, who, when). An
older server ignores the mark and keeps the rule as any other; if it then
changes an agent, the mark is lost. The access stays, but the Requests page can
no longer list or remove it; edit the agent's rules instead.

An Always is written in two steps: an inactive rule first (marked `staged`, with
no actions, so no server of any version reads through it), and the real one only
after the answer is saved. If the server dies in between, the next start
finishes it when the answer was saved and throws it away when it was not.

A key a request brings is written the same way, in `asked_seal_key` on the agent's
record: first marked `staged`, where nothing uses it, and without the mark only
after the answer is saved. It names the request and the token it counts for.
`grants.json` keeps the public key on the request (`seal_key`). An older server
ignores both fields: to it these agents have no key, so with `require_sealed` on
it refuses their requests (`SEAL_KEY_NOT_REGISTERED`) until you update it again or
an admin makes them a key (`phoenix keypair generate <agent>`). It drops a field
when it saves the file; the agent then brings its key again with its next
request. A key never turns into one that outlives its token.

## Troubleshooting

Each denial has a `code` and a `next_step`. Full table:
[denial-codes.md](denial-codes.md#access-requests-and-grants).

| Code | What it means | What to do |
|---|---|---|
| `ACL_DENIED` with `ask_user` | The feature is off, the action is not `read_value`, or the path is in `deny_paths` | Turn the feature on, or change the ACL |
| `SESSION_CANNOT_REQUEST` | Sent with a `phxs_` session token | Unset `PHOENIX_ROLE`; use the agent's own token |
| `REQUESTS_DISABLED` (501) | `enabled` is false, the block is missing, or access requests are switched off on the Settings page | See [Turning it on](#turning-it-on) |
| `REQUESTS_DEGRADED` (503) | The grants file could not be saved or was quarantined | Check disk space and permissions; see `GET /v1/status` |
| `SEAL_KEY_NOT_REGISTERED` | `require_sealed` is on, the agent has no seal key and the request brought none | For sockets, ask the admin to register a key and set `PHOENIX_SEAL_KEY`. For tokens, update the CLI or set `PHOENIX_KEY_DIR` if it could not keep a key |
| `SEAL_KEY_EXISTS` | The agent has a different seal key | Use the file it has (`PHOENIX_SEAL_KEY`). Lost: an admin runs `phoenix keypair generate <agent> --force` |
| `SEAL_KEY_CONFLICT` | A request with another key from the same token is waiting | Wait for its answer. Two machines sharing a token need the same key file |
| `SEAL_KEY_NOT_SHOWN` | The answer did not see the new key, or that another one was refused | Reload the page, or update the phoenix CLI |
| `NOT_REQUESTABLE` | For a secret: a path is on the never-ask list (`deny_paths` in the config). For an SSH login: logins are off, or the machine is not configured | Ask the user; only a person changes the config |
| `ADDRESS_NOT_ALLOWED` | A path's rule does not let the agent's address read it | Ask the user; the rule has to change (`phoenix policy add-source-ip`), not be approved past |
| `ALREADY_ALLOWED` | The ACL already allows every path | Just read it |
| `TOO_MANY_PENDING` / `RATE_LIMITED` / `REQUEST_COOLDOWN` (429) | A limit was hit | Wait for `Retry-After`; ask the user instead of re-asking |
| `APPROVER_REQUIRED` | Approve/deny from an identity not in `approvers` | Use the dashboard, or add the name to `approvers` |
| `SELF_APPROVAL` | An agent tried to approve its own request | Another approver or the dashboard must decide |
| `SEALED_REQUIRED` | A grant-backed read without the registered seal key | Use `phoenix exec --redact-output`, as the account that asked; exec says what is missing |
| `ATTESTATION_REQUIRED` | The path's policy (`source_ip`, ...) was not met | A grant never waives this; meet the policy |
| `GRANT_EXPIRED` | The grant ran out of time or uses | Request again if still needed |
| `CREDENTIAL_CHANGED` | The token, identity, machine enrolment or socket mapping changed | Check `phoenix whoami` and ask again using the current credential |
| `ACL_WRITE_FAILED` | An Always could not be saved; nothing changed | Fix the disk, answer again |
| `GRANT_REVOKED` | A human revoked it | Ask the user before requesting again |
| `GRANT_LIMIT` | The agent has 10 active grants | Revoke some, then approve again |
| `REVOKE_NOT_DURABLE` | Revoked in memory but not saved | Fix the disk, revoke again, or rotate the secret |

Other things to check:

- **Grant approved but reads still fail:** same IP as the request
  (`bind_source_ip`)? Asked from two addresses, there are two requests: was the
  right one approved? Same credential (a rotated token ends grants)?
  The same key file as the request? Any uses left (`phoenix whoami`)?
- **No notification:** look for `access requests: notify for req_... failed`
  in the server log. Check `notify_url`, the token reference and that the
  request was new (a repeat of a pending one sends nothing).

## Endpoints

All responses are JSON with `Cache-Control: no-store`. Errors use the denial
shape and codes in [denial-codes.md](denial-codes.md#access-requests-and-grants).

Agent side (own bearer token; sessions get `403 SESSION_CANNOT_REQUEST`,
except `GET /v1/whoami`, which answers for a session too, showing its scope and no grants):

| Method + path | Does |
|---|---|
| `POST /v1/access-requests` | `{"paths":[...],"action":"read_value","reason":"...","ttl":"30m"}` (or `"action":"look"`) -> `201` new, `200` identical one already pending (same paths, action and address). Optional `seal_public_key`: the agent's key, registered by a yes when it has none. The answer has `new_seal_key_fingerprint` when a yes will do that |
| `GET /v1/access-requests[?status=pending]` | Your own requests |
| `GET /v1/access-requests/{id}` | One of yours (anything else is `404`), with `next_step` and `message` |
| `GET /v1/grants[?include=inactive]` | Your own grants |
| `POST /v1/grants/{id}/revoke` | Give up your own grant early |
| `GET /v1/whoami` | Identity, your ACL rules, active grants, pending requests, feature summary with the `seal_key_fingerprint` of your registered key |

Approver side (an identity in `approvers`, not a session):

| Method + path | Does |
|---|---|
| `GET /v1/access-requests[?status=&agent=]` | Every agent's requests, with source IP, auth method, `already_allowed_paths`, `new_seal_key` and, when another key was refused, `other_key_refused_at` and `other_key_refused_from` |
| `POST /v1/access-requests/{id}/approve` | Optional `{"paths":[subset],"ttl":"15m"}`: may narrow paths and shorten TTL, never widen. With `new_seal_key` on the request, `seal_public_key` must repeat it; with `other_key_refused_at`, `"other_key_seen": true` |
| `POST /v1/access-requests/{id}/approve-limited` | The same plus `"uses":1` (1 to 1000, required). Its own address so a server too old to count uses answers `404` instead of allowing any number. `/approve` refuses `uses` |
| `POST /v1/access-requests/{id}/deny` | Optional `{"note":"..."}`; starts a 10-minute cooldown on those paths |
| `GET /v1/grants?agent=&include=inactive` | Every grant |
| `POST /v1/grants/{id}/revoke` | Revoke any grant (idempotent) |

## Status and audit

`GET /v1/status` (`status:list` or admin) shows `access_requests.state` (`ok` / `degraded`,
for example a quarantined or unwritable grants file) and `audit.state`
(`degraded` while committed grant events wait to reach the audit log; they
are retried every 30 seconds). Grant events are audit actions such as
`access_request.created`, `access_request.approved`, `grant.revoked`, each
preceded by an `....attempt` line. The first two carry `seal_public_key` when the
request brings one; `access_request.other_key_refused` is a second key. Reads through a grant are normal
`read_value` / `resolve` entries with metadata `grant_id`.

## Logins as grants

A request with action `ssh_login` asks to log in to a machine, not to read a secret.
It follows this same flow with its own rules: see
[SSH certificates](ssh-certificates.md).

## Grants replace step-up roles

Step-up session approvals (role fields `step_up`, `step_up_ttl`,
`elevates_acl`, `allowed_agents`) were removed; access requests are the one
approval system. A config that still has those fields stops at startup with
a line naming each. To replace a step-up role, give the agent's own ACL what
it uses daily, and have it ask for the rest with `phoenix request`; a human
approves exact paths for a limited time.
