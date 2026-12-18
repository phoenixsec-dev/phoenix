---
name: phoenix
description: Phoenix secrets manager. Use when you need a secret, API key, token or credential (phoenix exec, phoenix:// references), when Phoenix denies access and you must ask a human for temporary use, when you need root or an SSH login on another machine (phoenix ssh, approved by a human), when an agent's permissions or a rule for secrets must change (phoenix agent permissions, phoenix policy set; no restart), or when asked to set Phoenix up.
---

# Phoenix Secrets Manager

Manage secrets securely through the Phoenix secrets management system.
Secrets are encrypted at rest (AES-256-GCM), access-controlled per agent,
and audited. Prefer `phoenix://` reference workflows to reduce raw secret exposure.

Important: Phoenix does not currently enforce global "reference-only" usage.
Agents with read-capable credentials can still retrieve plaintext via `phoenix get`,
`phoenix resolve`, or direct API reads.

Operational preference: use `phoenix exec` as the default secret-consumption path.
Use `phoenix get`/`phoenix resolve` only when explicitly needed for debugging or
manual inspection.

## Setting Phoenix up for someone

Pick the setup with the person:

- **Phoenix on the same machine as you** (Linux with systemd): the recommended
  install is `install-server.sh`. It runs Phoenix under its own `phoenix` login,
  so you, running as their login, cannot read its key.
- **A separate machine:** binaries or Docker (`docs/quickstart.md`).

What you do: explain the choice, point them to `docs/single-machine.md`, and
afterwards check it with `systemctl status phoenix` and
`curl -fsS http://127.0.0.1:9090/v1/health`. Do not download the script for
them: it runs as root, and a file you could write is one you could change.

What you hand to the person, in their own terminal:

- fetching and running the installer as root:
  `sudo curl -fsSLo /root/install-server.sh https://raw.githubusercontent.com/phoenixsec-dev/phoenix/main/scripts/install-server.sh`
  then `sudo bash /root/install-server.sh` (it refuses without a terminal);
- typing the dashboard password;
- keeping the admin token it shows, in a password manager;
- creating your token (`phoenix agent create`, see `docs/single-machine.md#your-agents`)
  in a file named after you, and telling you its path and which secret paths to ask for;
- approving your requests on the dashboard (the admin token alone can't);
- using the admin token only from a root shell (`sudo -i`), never in a shell you
  or another agent run in.

If the installer says `LABEL, NOT A WALL`, tell the person and stop there; the
fix is theirs to choose.

Never:

- add yourself to the `docker` group or to sudoers, or ask for passwordless sudo;
- store, copy or remember the admin token or the dashboard password;
- run `phoenix-server --init` or the installer yourself;
- make, ask for or pass on a passkey one-time code (`phoenix-server --passkey-code`);
- edit `phoenix.service` or `/etc/phoenix/config.json` to loosen them.

## Commands

Use the `phoenix` CLI for all operations. The CLI must be configured with
environment variables before use:

- `PHOENIX_SERVER` — server URL (default: `http://127.0.0.1:9090`)
- `PHOENIX_TOKEN` — bearer token for authentication
- `PHOENIX_CA_CERT` — CA certificate path (for HTTPS)
- `PHOENIX_SEAL_KEY` — seal private key file path; not needed for requests
- `PHOENIX_KEY_DIR` — where your key is kept when your home folder is read-only

### Preferred: run a command with secrets injected

```bash
phoenix exec --env KEY=phoenix://namespace/secret -- <command> [args...]
```

Resolves references and injects them as environment variables into the child
process. Phoenix broker credentials are stripped from the child environment.
Values live only in that process's environment; never write them to a file
(`--output-env` was removed for that reason). Add `--redact-output` to mask a
value the command prints by mistake.

### Store a secret

```bash
# Agents/scripts: pipe the value in
<command that outputs the value> | phoenix set <namespace/key> --value-stdin -d "description" --tags "tag1,tag2"

# Humans at a terminal: no value flag, Phoenix prompts with input hidden
phoenix set <namespace/key> -d "description"
```

There is no `-v`/`--value` flag: a value on the command line leaks to shell
history and the process list.

Always give `-d`: it is how people and other agents find the secret later.
For a login, also give `--username <name>` and `--url <page>`, so a person can
open it from the dashboard. Neither is secret; never put a password in them,
in `-d` or in a tag.

To add or fix a description, tags, username or link on a secret that exists:

```bash
phoenix describe <namespace/key> -d "what it is for" --username <name> --url <page>
```

It needs write on the path and never reads or writes the value. Use it instead
of setting the value again. `""` clears a field.

### Find the secret you need

```bash
phoenix list [folder/] [--tag <tag>]   # each path with its description
phoenix info <namespace/key>           # description, tags, username, link, dates
```

Use these to find a secret by what it is for. Neither shows the value, and
both need only list access. `phoenix list --names` prints bare paths for
scripts. MCP: `phoenix_list` returns the same descriptions, with usernames and links.
With the 1Password backend, copy the exact listed path for reads and requests.
If you cannot list it, ask the user for the Phoenix path. Do not guess from
a 1Password title, label or ID.

`services/browser`, `services/browser/` and `services/browser/*` all list
`services/browser/`; other wildcards are refused. If `?` or `[` is part of a
folder's name, end it with `/`: `phoenix list 'what?/'`. There is no `--prefix`
option.

Every command refuses an option it does not have with
`no such option` and exit code 2, before contacting the server: that is a
typo, not a permission problem, so fix the command and retry. `phoenix
<command> --help` shows its options; `--` ends options (for a path that
starts with `-`).

### Delete a secret

```bash
phoenix delete <namespace/key>
```

### Resolve references

```bash
phoenix resolve phoenix://namespace/key [phoenix://namespace/key2 ...]
```

Resolves one or more `phoenix://` references to their values. Prefer
`phoenix exec` for normal operations; use explicit resolve for targeted debugging.

### Read a secret directly

```bash
phoenix get <namespace/key>
```

Returns the decrypted value. Use sparingly — prefer `phoenix exec` and references.

### Verify references in a file

```bash
phoenix verify <file>
```

Scans a file for `phoenix://` references and verifies each is resolvable
with the current credentials. Checks ACL and attestation. Exits with code 1
on any failure.

Use `--dry-run` to check that paths exist and are accessible without resolving
secret values. Dry-run uses the server-side `?dry_run=true` endpoint, which
exercises ACL and attestation policies without returning plaintext values.

### Check system status

```bash
phoenix status
```

Shows server health, secret count, agent count, policy summary, and recent
audit activity. Use this to verify what an agent has set up.

`Settings:` lists every feature: on or off, the config setting behind it, and
what else is missing. "a person's switch" means someone can switch it on the
dashboard's Settings page at once; everything else is a line in the server's
config file, then a restart. Never switch one yourself, and never ask for the
dashboard password. A feature set by "Settings page" was switched by a person on
purpose: ask them, do not work around it. The same goes for `SESSIONS_OFF` (your
session works again once a person switches sessions on; do not mint around it)
and a local service that answers `NOT_SET_UP` while its owner has it switched off.

### Show the rule for a path

```bash
phoenix policy show <secret-path>                    # live, on the server
phoenix policy show <secret-path> --file policy.json # a policy file, offline
```

The live form needs `admin` or `ask` on `policy`.

### Test attestation

```bash
phoenix policy test --agent <name> --ip <ip> <secret-path>
```

Dry-run attestation check against the local policy file.

### Create an agent

```bash
phoenix agent create <name> --token-stdin --acl "namespace/*:list,read_value,write;other/*:list" < token-file
```

Without `--token-stdin` it asks for the token at a terminal. Never put a token in
the command line: it lands in shell history and the process list.

Creates a new agent with the specified ACL permissions (admin only).
Actions: `list` (see names), `read_value` (read values), `write`, `delete`,
`admin`, `ask` (only on `agents` and `policy`, see below). `audit:list` and
`status:list` let an identity read `phoenix audit` and `phoenix status` without
full admin; they must be written on exactly `audit` and `status`. The old `read`
shorthand was removed; write `list,read_value`. To change an existing agent,
use `phoenix agent permissions`, not `--force`.

If the server says a name is reserved by `access_requests.approvers`, stop
and ask the server operator to manage that identity in the ACL file. Leave the
approver list in place.

### List agents

```bash
phoenix agent list
```

### Describe an agent

```bash
phoenix agent set <name> --who <w> --authority <a> --kind <k> --formerly <old1,old2>
phoenix agent show [name]
```

Records who uses an identity and in what role (admin only), so the audit log
can show them apart. Its token and sessions stay. These are labels: they grant
nothing, and no header or argument of yours can set them for your own calls.
`phoenix whoami` shows yours.

### Export secrets

```bash
phoenix export <folder/> -f env
```

Exports secrets under a prefix as `KEY=VALUE` pairs.

### Import secrets

```bash
phoenix import <envfile> -p <namespace/>
```

Imports `KEY=VALUE` pairs from a `.env` file into a namespace.

### Audit log

```bash
phoenix audit [-n 20] [-a agent-name] [-s 2025-01-01T00:00:00Z] [--who w] [--host h] [--authority a]
```

Query the audit log. Filter by count, agent, time range, or who, host and authority.
Needs `audit:list` (or admin); `phoenix status` needs `status:list`.

### Sealed mode

You need no key before your first request: `phoenix request` makes one, keeps the
private half on this machine (`~/.config/phoenix/keys/`) and brings the public
half. The human's yes registers it, and the CLI uses it from then on. Never read,
copy or print the key file.

- `SEAL_KEY_NOT_REGISTERED` with a note that the key could not be kept: set
  `PHOENIX_KEY_DIR` to a folder only you can write, that survives restarts, and
  ask again. Without such a note the CLI is too old: tell the user.
- `SEAL_KEY_EXISTS`: you are registered with another key. Use that file, or ask
  the user; only an admin can replace it.
- `SEAL_KEY_CONFLICT`: another copy of you is already asking with a different
  key. Tell the user; do not retry.

When sealed mode is active, `phoenix get`, `phoenix resolve`, and
`phoenix exec` transparently encrypt/decrypt values using NaCl box.

## Changing permissions or rules (no restart)

Never edit `acl.json` or the policy file and ask for a restart. Change them live:

```bash
phoenix agent permissions <name>                                  # show
phoenix agent permissions <name> add "app/**:list,read_value" --reason "why"
phoenix agent permissions <name> remove "app/**"                  # or "app/**:write"
phoenix agent permissions <name> set "app/*:list;logs/**:list"
phoenix policy rules
phoenix policy set "app/*" --source-ip 192.0.2.10,10.0.0.0/24 --require-sealed --reason "why"
phoenix policy add-source-ip "app/*" 192.0.2.44 --reason "why"    # keeps the rest
phoenix policy remove "app/*"
phoenix policy set "cloud/root-token" --request-only --reason "why"  # only an approved request reads it
```

MCP: `phoenix_permissions`, `phoenix_policy_rule`, `phoenix_changes`,
`phoenix_reload`. No token of the other agent is needed.

The answer says which happened:

- `Applied` with a `chg_...` id: in force now. You have `admin` on `agents`
  (or `policy`).
- `Asked` with a `chr_...` id: a person approves it on the dashboard's Requests
  page, and it says why it waits (you have `ask`, not `admin`; it gives you more
  than you have; it takes `request_only` off a rule, which always needs a person;
  or every change waits right now). Tell the user in chat what you
  asked for, then check with `phoenix changes status chr_...`. Do not ask again,
  and do not look for another way: waiting is the intended path.
- `403 ... needs admin or ask`: you may not; ask the user.

`phoenix changes undo chg_...` reverses one change if nothing changed the same
thing since; otherwise it says what did. `phoenix changes` lists recent ones.

If an answer says the file "was changed on disk since Phoenix read it", someone
edited it by hand: `phoenix reload acl` (or `policy`) loads it after the start-up
check, without a restart. Don't overwrite the edit. If you edited a file yourself
(an older habit), the same command loads it.

Config-file settings (listeners, paths) still need a restart; that is a person's
job.

## When you are denied a secret

A denial that says `next: request temporary use` means a human can allow it:

```bash
phoenix request <namespace/key> --reason "what you need it for"
```

Nothing has to be set up first, not even a seal key. It returns a `req_...` id
at once. Tell the user in chat what you asked for, and that your first request
brings a new key. A person may take up to an hour to answer (the request then
expires), so don't sit on it: carry on with other work, and run
`phoenix request status <req_id>` when the user says they answered, or every few
minutes. Don't use `--wait`: it blocks until a person answers, which can be an
hour; it is for people at a terminal and for scripts. The answer
says how far it goes, and `phoenix request status <req_id>` shows it again:

- `one use left`: one read of each secret. Use it with
  `phoenix exec --redact-output --env NAME=phoenix://<namespace/key> -- <command>`.
  Get the command right first: the use is spent once the value is handed over,
  even if your command then fails. A typo in the command name or another
  refused reference costs nothing.
- `until 14:32`: any number of uses until then.
- `always`: it is on your access list now; just use it.
- `denied`: a human said no. Do not ask again; ask the user in chat if you
  really need it. Read the note, if there is one.

When the time or uses run out, reads say `GRANT_EXPIRED`; request again only if
you still need it.

`REQUEST_ONLY`: a rule makes this secret readable only through a request a person
approves, whatever your own permissions say. That is on purpose, not a mistake to
fix: if the denial says `next: request temporary use`, request it as above for
each job that needs it (there is no Always); otherwise tell the user. Never try
to take the rule off to get at it.

`ADDRESS_NOT_ALLOWED` on a request, or `rule: source address; yours is ...` on
a read: a rule lets only certain machines
read it, and yours is not one. No person can approve past it, so don't file a
request. If the denial gives you a `phoenix policy add-source-ip` command, you
may change rules: run it only when the user wants this machine let in (with
`ask` it goes to a person). Otherwise tell the user what it said.

`NOT_REQUESTABLE` for a secret: the path is on the server's never-ask list (its config).
Only a person changes that list; tell the user, don't ask again.

If `phoenix` says the local service doesn't recognize the caller or isn't set up,
tell your human; don't look for another way in.

## Root on another machine

Phoenix can give you a short SSH login to another machine, once a human
approves it. Use this whenever you need root or a shell somewhere else.

1. `phoenix ssh --list` shows the machines you may ask for, and any approval
   you already have.
2. If the machine is listed:
   `phoenix ssh <machine> --reason "<why>" -- '<command>'`
   Quote the whole command as one string. Use `sudo -n` inside it for root.
3. A human approves on their side. That can take up to an hour; the command
   waits. If your tool call times out first, the request stays open: tell the
   user the `req_...` id, and once they say they answered, check it with
   `phoenix request status <req_id>`. If it was approved, run the command again
   without `--reason`: it uses the approval, and never files a new request. If it
   says it needs approval (the approval ended), tell the user rather than asking
   again yourself.
   Inside an active approval, later commands run at once and `--reason` is
   optional. If the human allowed it once, you got one
   certificate: run everything you need in that one command, because the next
   `phoenix ssh` asks again.
4. Never ask the user to open a terminal or run sudo for you. If the machine
   is not listed, or the human denies it, say so and stop.

If it says the machine needs approval although a human already approved it,
check that this command uses the same `PHOENIX_TOKEN` and runs from the same
machine as the one that asked. An approval belongs to one agent, token and IP.

## Safety Guardrails

- **Never ask the user to paste secrets into chat** — have them run
  `phoenix set <path>` in their own terminal (hidden prompt), or use
  `phoenix import`, so values never appear in conversation history
- Prefer `phoenix://` references in config files over hardcoded values
- Recommend least-privilege ACL scopes per agent (e.g. `namespace/*:list,read_value` not `*:admin`)
- Use `phoenix verify --dry-run` to validate references without exposing values
- Use `phoenix status` to review the security posture after setup
- All secret access is logged — use `phoenix audit` to review
- **Passkeys are for people, not agents.** On the dashboard a person may use a
  passkey (fingerprint, face or phone PIN) to sign in, open secrets and approve
  your requests. You can't use one and never need to. Never run
  `phoenix-server --passkey-code`, and never ask the person for its code: only
  root or the server's own account can make it, and it lets someone add a
  passkey. If they want passkeys, point them to `docs/passkeys.md`.

## Runbook: Add a Secret and Grant Agent Access

Typical flow for setting up a new secret with proper access control:

```bash
# 1. Store the secret (human runs this and pastes at the hidden prompt)
phoenix set myapp/api-key -d "OpenAI API key"

# 2. Create an agent with scoped access
#    (human runs this; the token file goes to the agent's machine)
(umask 077; set -C; openssl rand -hex 32 > deployer.token) &&
phoenix agent create deployer --token-stdin --acl "myapp/*:list,read_value" < deployer.token

# 3. Verify the agent can access the secret
phoenix policy test --agent deployer --ip 10.0.0.5 myapp/api-key

# 4. Validate references in config files
phoenix verify --dry-run docker-compose.yml

# 5. Review the setup
phoenix status

# 6. Check audit trail
phoenix audit -n 10
```
