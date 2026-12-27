# Phoenix Secrets — CLI Usage

## Store and retrieve secrets

```bash
# Store secrets (prompts for the value with input hidden)
phoenix set myapp/db-password -d "Production database password"
phoenix set myapp/api-key -d "Stripe API key"

# A login: store the username and the page next to the password
phoenix set personal/petstore -d "Pet food account" --username me@example.com --url https://shop.example.com/login

# Read a secret
phoenix get myapp/db-password

# List secrets with their descriptions (never values).
# myapp, myapp/ and myapp/* all mean the folder myapp/. A folder with ? or [ in
# its name needs the slash at the end: phoenix list 'what?/'
phoenix list myapp/
phoenix list --tag prod          # only secrets tagged prod
phoenix list myapp/ --names      # bare paths, one per line, for scripts

# Everything about one secret except its value
phoenix info myapp/db-password

# Change its description, tags, username or link; the value is not touched
phoenix describe myapp/db-password -d "Production database, app user" --tags prod,db
phoenix describe personal/petstore --username you@example.com --url ""   # "" clears a field

# Delete a secret
phoenix delete myapp/old-key
```

Every command checks its options before contacting the server. An option it
does not have (`phoenix list --prefix x/`) prints `no such option`, the usage
line, and exits 2; that is a typo, never a permission problem. `phoenix
<command> --help` prints the usage. A value after an option that takes one is
a value even if it starts with `-`, and `--` ends the options, so a path that
starts with `-` still works: `phoenix get -- -odd/key`. Reading a single
secret whose path contains `*` answers 400 "wildcards are not secret names; to
list a folder, end the path with /". `phoenix get myapp` or `phoenix info myapp`
on a folder says to end the path with a slash.

An empty `phoenix list` prints nothing on stdout and a note on stderr: there may
be secrets you have no `list` permission for, or ones a person has
[hidden](policy-and-attestation.md#hidden-secrets).

`phoenix describe` needs `write` on the path and an existing secret. It never
reads or writes the value, so "created by" and "updated" (who wrote the value,
and when) stay as they were; the change is in the audit log as `describe` with
the names of the changed fields. `phoenix set` without `--username` or `--url`
keeps what is stored. A link must be a full `http://` or `https://` address
with no password in it. Paths, descriptions, tags, usernames and links are visible to
every agent with `list` on the path: put nothing secret in them. A name with `?`, `#` or `%` in it is used exactly as
typed; quote it, or the shell may change it. `phoenix list`'s output did not change; usernames and
links are shown by `phoenix info`, MCP `phoenix_list` and the dashboard, to
callers with `list` on the path. An older server has no `describe` (the CLI
says so) and ignores a username or link sent with `set`; the CLI then exits 1
and says the value was saved without it.

Where [agents use secrets without seeing them](use-without-seeing.md), `get`,
`resolve` and `export` answer an agent with `USE_OR_ASK`: use the secret through
`phoenix exec`, or ask a person for one look with `phoenix request <path> --look`.

## Generate a secret

```bash
phoenix generate myapp/db-password -d "App database password"
phoenix generate myapp/signing-key --chars hex --length 64
phoenix generate myapp/db-password --overwrite        # a new value; the old one is lost
```

Phoenix makes a random value on the server and stores it. The value is never
printed, not even to you: only the path is. Use it with `phoenix exec`.

| `--chars` | Characters | Length without `--length` | Shortest |
|---|---|---|---|
| `safe` (default) | letters, digits, `-` and `_`, as the dashboard makes | 24 | 16 |
| `alnum` | letters and digits | 24 | 16 |
| `symbols` | also punctuation (no quotes, backslash or space) | 24 | 16 |
| `hex` | `0-9a-f` | 64 | 32 |

The longest is 1024. All but `hex` have at least one character of each kind. A
secret that exists is left as it is unless you say `--overwrite`; its description,
tags, username and link then stay unless given. `-d`, `--tags`, `--username` and `--url` work as for `set`. It
needs `write` on the path. MCP: `phoenix_generate`.

## Reference resolution

Use `phoenix://...` references to keep plaintext out of configs and many prompt flows.

```bash
# Resolve a single reference (outputs raw value, pipeable)
phoenix resolve phoenix://myapp/db-password

# Resolve multiple references
phoenix resolve phoenix://myapp/db-password phoenix://myapp/api-key
```

`phoenix resolve` is the general CLI/script command. For OpenClaw built-in
SecretRefs, use the stdin/stdout provider command instead:

```bash
phoenix openclaw-exec-provider
```

See [Integrations](integrations.md#openclaw) for the OpenClaw config shape.

## Exec wrapper

```bash
phoenix exec \
  --env DB_PASSWORD=phoenix://myapp/db-password \
  --env STRIPE_KEY=phoenix://myapp/api-key \
  -- node server.js
```

Phoenix resolves all references, strips its own credentials from the child
environment, and then `exec`s into the command. The child gets only the mapped
secret values, not the broker credentials: every `PHOENIX_*` variable (for
example `PHOENIX_TOKEN`, `PHOENIX_MCP_TOKEN`, `PHOENIX_MASTER_PASSPHRASE`,
`PHOENIX_ROLE`), `OP_SERVICE_ACCOUNT_TOKEN`, and the variable named by
`PHOENIX_OP_TOKEN_ENV` are removed from its environment.

Additional exec flags:
- `--timeout 5s`
- `--mask-env`
- `--redact-output`: exec stays as the parent and replaces every resolved
  value in the command's stdout/stderr with `[REDACTED:<NAME>]`; the exit code
  is passed through. A guard against accidental echo, not a hostile command.
  Values under 4 bytes are not redacted. See
  [Access requests](access-requests.md#--redact-output).

## Temporary access (request-use grants)

```bash
# Agent: ask a human for an exact path you were denied (--look: to see its value once)
phoenix request infra/b2/app-key --reason "nightly backup fails auth" --ttl 30m [--wait]
phoenix request status req_...
phoenix whoami

# Approver (dashboard, or an identity in access_requests.approvers)
phoenix pending
phoenix approve req_... [--ttl 15m] [--uses 1] [--path infra/b2/app-key] [--yes]
phoenix deny req_... --note "use the staging key"
phoenix grants --all
phoenix grants revoke gnt_...

# Agent: use the grant
phoenix exec --redact-output --env B2_KEY=phoenix://infra/b2/app-key -- ./backup.sh
```

Request and use access with the agent's own token or socket. Approvers need
a token. Sessions cannot request or use grants. `phoenix whoami` reports
on whatever credential you use. See
[Access requests](access-requests.md).

## Log in to a machine (SSH certificates)

```bash
phoenix ssh --list     # machines you may ask for, and approvals you already have
phoenix ssh build-1 --reason "install the firewall rules" --ttl 15m -- sudo -n ./install.sh
```

Asks a human if there is no approval yet (inside an approval `--reason` is optional), then logs in with a throwaway key and a
certificate that ends with the approval. To return immediately, add `--request-only`
and omit the command. Check `phoenix request status req_...`, then log in with
`phoenix ssh build-1 --request-id req_... -- 'your command'`. See [SSH certificates](ssh-certificates.md).

## Secure secret input

Add `--new` to refuse an existing path, even one hidden from you. With
[use without seeing](use-without-seeing.md) on, agents get that protection by
default. Use `--overwrite` only to allow replacing the old value.

Run `phoenix set <path>` with no value and Phoenix asks for it with echo off,
like `ssh-keygen` or `sudo`. Paste and press Enter:

```
$ phoenix set myapp/api-key -d "Stripe API key"
Value for myapp/api-key (input hidden):
Received 32 chars, sha256 9f86d081…
ok: myapp/api-key
```

- The value never appears on screen, in shell history, or in `ps`.
- Leading/trailing whitespace is trimmed, since clipboard copies often carry a
  stray newline or space.
- Phoenix shows none of the value, so none of it can land in an agent's
  transcript. It shows the length and, for values of 20+ characters, the first
  8 hex digits of the value's SHA-256, so you can tell you pasted the right
  thing: compare with `sha256sum < key.txt` of a known copy, a file holding
  exactly the value (no newline, no surrounding spaces: Phoenix trims those
  from what you paste).
  Shorter values get no fingerprint, because a short value could be guessed
  from it.

For multi-line values (PEM keys, certs), add `--multiline`. Paste the whole
block, then press Ctrl-D. Input stays hidden, nothing is written to disk, and
Ctrl-C cancels without saving:

```
$ phoenix set ssh/deploy-key --multiline
Paste value for ssh/deploy-key, then press Ctrl-D (input hidden):
Received 27 lines, 1679 chars
ok: ssh/deploy-key
```

There is deliberately no `$EDITOR` mode: editors write temp, swap, and backup
files, which would leave the secret on disk.

For scripts and agents, pipe the value in with `--value-stdin`. Only a single
trailing newline is removed, so multi-line values (PEM keys, certs) work from a
file:

```bash
some-command-that-prints-a-token | phoenix set myapp/api-key --value-stdin
phoenix set ssh/deploy-key --value-stdin < deploy_key.pem
```

Avoid `echo "secret" | ...`: it puts the secret in your shell history. There
is no `-v <value>` flag; it was removed for the same reason (and it showed the
value in process listings).

## Audit log

```bash
phoenix audit --last 10
phoenix audit --agent deployer --since 2026-02-26T00:00:00Z
phoenix audit --who robin --authority night-desk     # also --host
```

`--agent` also finds lines under the identity's [former names](authentication.md#who-authority-and-kind).
From a server that records them, lines end with `who=`, `host=`, `authority=` and `attested=`.

`phoenix audit --would-refuse` adds up, by identity, the reads that go through only
while [use without seeing](use-without-seeing.md#turning-it-on) is off.

Secret values are never written to the audit log.

`phoenix audit` returns at most 10,000 entries (the newest), and searches only
the current log file and the newest archive. See
[Audit log rotation](configuration.md#audit-log-rotation).

## Import and export

With use without seeing enabled, an agent's import keeps existing paths.
It still imports new paths and exits with an error for conflicts unless
you chose `--skip-existing`. Use `phoenix set <path> --overwrite` to replace one.

### Import from `.env`

```bash
phoenix import secrets.env --prefix myapp/
```

### Import from 1Password (one-time migration)

```bash
export OP_SERVICE_ACCOUNT_TOKEN="ops_..."
phoenix import --from 1password --vault Engineering --prefix myapp/
```

Options:
- `--item <name>` import a single 1Password item
- `--dry-run` preview mappings without writing
- `--skip-existing` skip paths that already exist in Phoenix, whether or not you
  may read them (needs a server from v0.26.0 on; an older one is refused)

### Export as `.env`

```bash
phoenix export myapp/ --format env > .env
```

With a seal key set, sealed answers are opened before they are written. If a
secret can't be read or opened, `export` stops with an error and a non-zero exit:
do not keep that file as a backup. A name that `.env` cannot hold (`=`, a leading
`#`, spaces or line breaks) is refused too; use `--format json` for those. Two names
that become one (`db-key` and `db_key`) are refused in both formats.

## Session management

```bash
# List active sessions (admin sees all, non-admin sees own)
phoenix sessions list
phoenix sessions list --role dev
phoenix sessions list --agent deployer

# Show session details
phoenix sessions info ses_abc123def456

# Revoke a session (immediate effect)
phoenix sessions revoke ses_abc123def456
```

Step-up session approvals (`phoenix approve apr_...`) were removed; use
[access requests](access-requests.md) for human-approved access.

When `PHOENIX_ROLE` is set, the CLI auto-mints a session on the first request
and caches it for the session lifetime:

```bash
export PHOENIX_ROLE=dev
phoenix exec --env KEY=phoenix://dev/api-key -- ./deploy.sh   # mints session, then runs it
phoenix exec --env PASS=phoenix://dev/db-pass -- ./migrate.sh # reuses cached session
```

See [Session Identity](session-identity.md) for full details.

## Agent management

```bash
# Create an agent with scoped ACL (admin only). Asks for the token (hidden,
# twice) at a terminal; scripts and generated tokens use --token-stdin.
# (set -C: never write a token into a file that is already there.)
# The token file goes to the agent's machine; then delete it here.
(umask 077; set -C; openssl rand -hex 32 > deployer.token) &&
phoenix agent create deployer --token-stdin < deployer.token \
  --acl "myapp/**:list,read_value;staging/**:list,read_value,write"

# Without --acl an agent sees every secret's name and description and reads no
# values. With --acl none it sees nothing.
phoenix agent create helper
phoenix agent create loner --acl none

# Update an existing agent (re-create with --force; without --acl that clears
# its permissions). A different token ends
# the agent's role sessions. If it answers that it could not be saved (full disk),
# the old token has ended and the new one is not in force: fix that, run it again.
# (Your own old token goes on working, so that you can.) A rule change it makes
# follows the rules of live changes and can be undone; to change only the rules,
# use phoenix agent permissions (below), which needs no token of that agent.
(umask 077; set -C; openssl rand -hex 32 > deployer-new.token) &&
phoenix agent create deployer --token-stdin < deployer-new.token \
  --acl "myapp/**:list,read_value,write" --force

# Describe an existing agent (admin only). Its token, permissions and sessions
# stay as they are. Options left out are not changed; "" clears one.
phoenix agent set deployer --who robin --authority night-desk --kind agent --formerly old-deployer

# Show those fields, for one agent or all
phoenix agent show deployer

# List all agents (admin only)
phoenix agent list

# Delete an agent (admin only)
phoenix agent delete deployer

# An identity that no token logs in as, for a machine's socket (admin only)
phoenix agent create app --no-token --acl "services/app/*:read_value"

# Take an agent's token away. Nothing else about it changes.
phoenix agent remove-token app

# Give it a token (back). Asks for it, or reads it from stdin.
phoenix agent set-token app
phoenix agent set-token app --token-stdin < token-file
```

For names in `access_requests.approvers`, the server refuses `create` (including
`--force`), `delete`, `set-token` and `remove-token`. See
[Protecting API approvers](access-requests.md#protecting-api-approvers).

`agent remove-token` ends the token’s sessions and approvals, any SSH login
under them, and any request still running with the token. It does **not** take
the agent's access away: the access list stays, with what a human answered with
**Always**, and a socket mapped to the agent can still use all of it. The
command lists the Always paths. `agent list` shows `(no token)`.

If `set-token` answers that it could not be saved (full disk), the same goes as for
`create --force`: the old token has ended and the new one is not in force, except
that your own old token goes on working.

## Permissions and rules, live

```bash
# The agent's own token is not needed, nor a restart. At once with admin on "agents"/"policy";
# with ask there it waits for a person on the dashboard's Requests page.
phoenix agent permissions courier                                  # show
phoenix agent permissions courier add "infra/key:read_value" --reason "deploys"
phoenix agent permissions courier remove "infra/key"
phoenix policy rules
phoenix policy set "app/*" --source-ip 192.0.2.10 --require-sealed
phoenix changes                    # waiting and applied
phoenix changes status chr_...     # did a person answer?
phoenix changes undo chg_...
phoenix reload acl                 # after a hand edit, instead of a restart
```

See [Permission changes](permission-changes.md).

## Machines

A machine that runs Phoenix's [local service](local-service.md) has a key of its own, and each of
its sockets is one identity. Every command here needs `admin` on `machines`
**and** on `agents`: it is the same power as issuing tokens.

```bash
phoenix machine add nas              # prints a code for phoenix-local enroll; once, for 10 minutes
phoenix machine confirm nas e7c1-90ab-4f2a-91c3-07be   # what the machine's own screen shows
phoenix machine allow nas --socket app --as app        # the socket "app" on nas is the identity "app"
phoenix machine recognize nas --login dev --program codex --folder /srv/app --as app   # an agent, by what runs
phoenix machine forget nas --rule 0a1b2c3d             # that rule; at the next request
phoenix machine list                                   # rules too, in the order they are read
phoenix machine disallow nas --socket app              # off at the next request
phoenix machine add nas --again      # a new key; the old one works until the confirm
phoenix machine addresses nas 192.0.2.7                # where its key may be used from (any = anywhere)
phoenix machine remove nas           # refused from the next request on
```

A key works only from the address the machine enrolled from, unless you set
others. That is the address the connection comes from: behind NAT, or a proxy
that opens TLS, it is shared with everything else there (and such a proxy sees
the key). On a login that agents share, a program or folder in a rule is a name tag and
not a wall: see [Recognize a coding agent](local-service.md#recognize-a-coding-agent).
`confirm` stops when a replacement came from a new address; add
`--new-address` if that is right.

ACL paths are glob patterns: `ns/*` matches one level, `ns/**` matches
recursively. `agent create` takes the `agent set` options too. What they mean:
[Who, authority and kind](authentication.md#who-authority-and-kind). See [ACL path patterns](authentication.md#acl-path-patterns).

## Without a token: the local service's socket

With no token and no role set, `phoenix` uses the socket of the machine's
[local service](local-service.md) if there is one.

| Variable | Meaning |
|---|---|
| `PHOENIX_AUTH` | `socket` or `token` says which. A token or a role wins unless it is `socket` |
| `PHOENIX_SOCKET` | The socket (default `/run/phoenix/phoenix.sock`) |
| `PHOENIX_SOCKET_WAIT` | Seconds in which to wait for it and begin another try (default 10; 0 is one try). One try takes at most 60 seconds. After a lost reply the CLI never retries a request creation, revocation or non-dry-run resolve, including `exec` |

Use `list`, `info`, `request`, `request status`, `grants` (including `--all` and
`revoke` for your own grants), `exec`, `resolve`, `verify`, `openclaw-exec-provider`
and `whoami`. See [socket grants and sealing](local-service.md#ask-for-temporary-access).
Every other command that asks the server exits 2 and says so, before anything is
sent. Exit 69 means the service did not answer, or that a sandbox keeps `phoenix` from asking it.

## Sealed key pairs

```bash
# Generate a seal key pair for an agent
phoenix keypair generate myagent -o /etc/phoenix/keys/myagent.seal.key

# The private key is written to -o (default ~/.config/phoenix/keys/<name>.seal.key)
# The public key is printed to stdout
```

The key pair is made on this machine. Only the public key is sent to the
server (`POST /v1/keypair`); the private key is written with mode 0600 and
never leaves the client. `--force` replaces a key already registered.

Set `PHOENIX_SEAL_KEY` to the private key path to enable sealed mode. A bearer
token caller using `phoenix request` needs neither: its first request makes and brings
the key ([The agent's key](access-requests.md#the-agents-key)).
See [Sealed Responses](sealed-responses.md).

## Server status

```bash
phoenix status
```

Shows server health, secret count, agent count, policy summary, and recent
audit activity. Needs `status:list` (or admin). `Settings:` lists every feature, on or off, where that
comes from (config file, default, or the dashboard's Settings page) and what else
is missing.

## Reference verification

```bash
# Verify all phoenix:// references in a file are resolvable
phoenix verify config.yaml

# Dry-run — checks access without resolving values
phoenix verify --dry-run config.yaml
```

Quote the whole reference or assignment on one line, as in
`"phoenix://my app/key #1%?"` or `'API_KEY=phoenix://my app/key #1%?'`.
Letters and digits (ASCII), spaces and `.` `_` `/` `-` `#` `%` `?` are literal.
End the line after the closing quote or follow it with a space, tab, comma,
`]`, `}`, `;` or `)`. An unquoted reference must have no spaces and end the line.
Verification exits with 1 for a failed check or an ambiguous or unsupported
reference, including escaped slashes. Use literal `phoenix://` references.
It reports the first problem line without printing its contents.

## Environment variables

| Variable | Meaning |
|---|---|
| `PHOENIX_SERVER` | Server URL (default `http://127.0.0.1:9090`) |
| `PHOENIX_TOKEN` | The identity's token |
| `PHOENIX_CA_CERT` | CA certificate file, for an `https://` server |
| `PHOENIX_ROLE` | Work through a [session role](session-identity.md) |
| `PHOENIX_SEAL_KEY` | Seal private key file; not needed for requests |
| `PHOENIX_KEY_DIR` | Where the key that `phoenix request` makes is kept (default `~/.config/phoenix/keys`), for a home folder that is read-only |

`phoenix help` lists the rest. For the socket's, see
[Without a token](#without-a-token-the-local-services-socket).

## Emergency access

Break-glass secret retrieval directly from disk when the server is down:

```bash
phoenix emergency get myapp/db-password --data-dir /data/phoenix
```

Requires direct access to the data directory. Logs the access to the audit
trail with agent `emergency-local`. See [Key Management](key-management.md).

## Master key management

```bash
# Rotate the master encryption key
phoenix rotate-master

# Add or change passphrase protection on the master key
phoenix-server --protect-key --config /data/phoenix/config.json
```

See [Key Management](key-management.md) for details.

## Policy testing

```bash
# The rule in force on the server for a path (admin or ask on "policy")
phoenix policy show production/db-password
# ... or from a policy file, offline
phoenix policy show production/db-password --file /data/phoenix/policy.json

# Let one more address read a path (keeps the rest of the rule)
phoenix policy add-source-ip 'production/*' 192.0.2.44 --reason "why"

# Dry-run an attestation check against a policy file
PHOENIX_POLICY=/data/phoenix/policy.json phoenix policy test --agent deployer --ip 192.0.2.10 production/db-password
```

`phoenix policy test` reads the file in `PHOENIX_POLICY`. `phoenix policy show`
no longer does: it says so when the variable is set, and `--file` reads a file.

## Removed commands

These print why they went and exit 1: `phoenix token mint`, `phoenix cert
...`, `phoenix init` (use `phoenix-server --init <dir>`), `phoenix agent-sock
...`, `phoenix resolve --signed`,
`phoenix mcp-server --http` (stdio MCP stays), `phoenix policy test --time`,
`phoenix approve|deny apr_...`, `phoenix set -v/--value` (use the hidden
prompt or `--value-stdin`), `phoenix exec --output-env` (run the command
under `phoenix exec` instead), and the OpenClaw provider aliases
`phoenix resolve --stdin-json` / `phoenix secret-provider openclaw` (use
`phoenix openclaw-exec-provider`). See
[removed settings](configuration.md#checking-a-config-and-removed-settings).

## Related docs

- [Getting Started](getting-started.md)
- [Teach your agents Phoenix](agents.md)
- [Authentication](authentication.md)
- [Session Identity](session-identity.md)
- [Policy and Attestation](policy-and-attestation.md)
- [Integrations](integrations.md)
- [Sealed Responses](sealed-responses.md)
