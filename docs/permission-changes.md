# Changing permissions and rules without a restart

An agent's permissions (the ACL) and the rules for secrets (the policy file) can
be changed while Phoenix runs. Nobody edits a file, nobody restarts the server,
and the agent's token and sessions are untouched. Every change is one line in the
audit log, and one command undoes it.

Each change either applies at once (**live**) or waits for a person on the
dashboard's Requests page (**ask**). Who gets which is in the ACL.

## Who may do what

Two paths in the ACL hold the rights:

| ACL rule | What the identity may do |
|---|---|
| `agents: admin` | Change any identity's permissions at once |
| `agents: ask` | Ask for such a change; a person approves it |
| `policy: admin` | Set or remove a rule for secrets at once |
| `policy: ask` | Ask for that; a person approves it |
| `audit: list` | Read the audit log (`phoenix audit`, `GET /v1/audit`) |
| `status: list` | Read the server status (`phoenix status`, `GET /v1/status`) |

An identity with neither is refused, as before. `admin` includes `ask`, and
`*: admin` (the admin --init makes) includes both paths. `admin` on `agents`
already let an identity replace an agent with a new token and new permissions;
live changes do the same thing without the token, so they give an admin nothing
it did not have. `ask` is new.

Why `admin` and a new action, rather than something else: the ACL already uses
`admin` on `agents` as "may manage identities" (`phoenix agent create`), so
existing admins keep working with no edit, and an agent you trust less gets
`ask` instead. Being able to ask never lets anything happen without a person.

`audit: list` and `status: list` only read. Neither answer holds a secret value,
a token or a token hash, and they change nothing. An agent's seal public key in
a request line is shown to them as its fingerprint (`seal_key_fingerprint`):
presenting that key is what `require_sealed` asks for, so a token alone must not
be able to look it up. `admin` there sees the lines as they are. They count only when written
on exactly `audit` or `status`: a wildcard such as `*: list` is about secret
names and does not open the audit log. `admin` on those paths (and `*: admin`)
keeps working as before. Why two rights and not one: they were already two
separate admin checks, and status is the smaller one (counts, settings, the
last five audit lines, without the names of
[hidden secrets](policy-and-attestation.md#hidden-secrets)). Listing or ending other agents' sessions, and adding or
removing machines, still need `admin` on `sessions` or `machines`: those change
who can get in, which is more than reading.

An admin agent that should also read the log, live:

```bash
phoenix agent permissions deployer add "audit:list;status:list"
```

Give one agent the live right, another the ask right:

```bash
phoenix agent permissions deployer add "agents:admin;policy:admin"
phoenix agent permissions helper   add "agents:ask;policy:ask"
```

(Run by an admin, or by a person approving it on the Requests page.)

## When even an admin's change waits for a person

- **The agent gives itself more.** `permission_changes.self_widen` in the config
  decides: `"ask"` (the default, and what `--init` writes) or `"live"`. "More"
  means any path and action it did not already have in so many words; when in
  doubt Phoenix counts it as more, so the mistake can only be an extra question.
  Taking from itself is always live.
- **The Settings page says so.** "Changes by agents apply at once" off sends
  every change by every agent to a person. "Agents give themselves more at once"
  off sends self-widening to a person even where the config says `"live"`. The
  page only ever switches towards asking: the config file allows; the page
  switches within it.

- **It takes `request_only` off a rule for secrets.** Removing such a rule,
  setting it without `request_only`, undoing the change that added it, or
  reloading a hand-edited policy file that drops it always waits for a person,
  even for `admin` on `policy` with `self_widen: "live"`. Adding `request_only`
  is an ordinary change. See [request-only secrets](policy-and-attestation.md#request-only-secrets).

An agent that may create identities can still create a new one with more than
itself (that is what `agents: admin` means). Give `ask` instead of `admin` to an
agent you don't trust with that.

`phoenix agent create --force`, which replaces an existing agent's token and
rules together, changes the rules only as a live change would: it is refused
where the change would need a person, or where it would leave nobody able to
change permissions (an admin can no longer `--force` its own `*: admin` away when
it is the last one). It drops the agent's rules from Always answers, as it always
did. When it changes rules (Always rules included), that is logged and recorded
like any other change (`how: force`); an undo brings back the other rules, not
the Always ones.

## Commands

```bash
# Show an agent's permissions (an admin or asker any; anyone their own)
phoenix agent permissions courier

# Change them: add rules or actions, remove them, or set the whole list
phoenix agent permissions courier add    "infra/key:read_value" --reason "deploys infra"
phoenix agent permissions courier remove "infra/key"            # the whole rule
phoenix agent permissions courier remove "app/*:write"          # one action
phoenix agent permissions courier set    "app/*:list,read_value;logs/**:list"

# Rules for secrets (the policy file): see, set the whole rule on a path, remove
phoenix policy rules
phoenix policy set "app/*" --source-ip 192.0.2.10,10.0.0.0/24 --require-sealed
phoenix policy add-source-ip "app/*" 192.0.2.44   # one more address; the rest stays
phoenix policy set "cloud/root-token" --request-only  # only an approved request reads it
phoenix policy set "personal/**" --hidden         # leave the names out of agents' lists
phoenix policy show app/db                        # the rule that applies to one path
phoenix policy remove "app/*"

# What changed and what waits (each area only to those with a right there,
# plus your own requests); whether a person answered; undo one change
phoenix changes
phoenix changes status chr_...
phoenix changes undo chg_...

# Load acl.json or the policy file after a hand edit
phoenix reload acl
phoenix reload policy
```

An agent using MCP has the same through `phoenix_permissions`,
`phoenix_policy_rule`, `phoenix_changes` and `phoenix_reload`. Commands and tools
use the agent's own token, also where it otherwise works through a role session.

Every answer says what happened: `Applied` with a change id (`chg_...`), or
`Asked` with a request id (`chr_...`) and why it waits.

## Approving

A change that waits shows on the dashboard's Requests page under "Permission
changes waiting for you": who asked and from where, the change in words, the
rules now and after a yes, and the agent's reason (not verified). **Approve**
applies it at once through the same checks as a live change; **No** closes it.
A request waits 24 hours. The ping for new requests goes out for these too
(unless request alerts are off).

Approving a change whose subject changed since it was asked is refused: the
request closes as failed and nothing changes. The agent asks again.

## What every change goes through

- **The start-up check.** The new access list or policy file is checked with the
  same code the server runs at start. A change that would stop the next start is
  refused and the message says why.
- **Somebody can still change permissions.** A change (or a reload) that leaves
  no identity with a token and `admin` on `agents` is refused.
- **Saved like the other data files.** Written to a temporary file and renamed
  over the old one, so a crash leaves the old file or the new one, never half.
  Both files are locked for the server's lifetime, like its other data files, so
  two servers can't share a policy file any more. A change answered with an
  error may take access away, but never gives any: when the save fails, a
  permission change that only takes away stays in force (and is saved as soon
  as the disk allows; Phoenix retries every 30 seconds); anything else is taken
  back, and so is every rule change (a new rule can replace a stricter one on a
  wider pattern). When the file was replaced but the disk could not confirm it,
  the answer says the change is in force and Phoenix keeps trying to confirm.
- **Hand edits are never overwritten.** Phoenix remembers what the file held
  when it last read or wrote it. If someone edited it since, every write is
  refused (a live change, a new agent, an Always answer, a retried save):
  "the ACL file was changed on disk since Phoenix read it (a hand edit?)",
  naming `phoenix reload acl`. The same for the policy file.
- **Never against an older state.** Each change remembers the newest change to
  the same thing when it was made. A request approved later, or an undo, applies
  only if that is still the newest, even when the rules happen to look the same
  again, and only to the same identity (not one deleted and made again under its
  name). Otherwise it is refused and the request closes as failed. A change to
  the same thing (or a reload of its file) closes the requests waiting about it
  at once, with a note saying which change did; the agent asks again if it still
  needs it. An identity from before v0.25.0 gets its serial saved the first time
  a change touches the access list, so that it can be told apart.
- **The policy file must exist.** Rules are saved to the file named in
  `policy.path`. A server without one refuses rule changes and says to set it
  (one restart; `--init` sets it up for new installs).

## Loading a hand-edited file

`phoenix reload acl` (needs `admin` on `agents`) and `phoenix reload policy`
(`admin` on `policy`) load the file on disk after the start-up check, and log who
loaded it and what it changed. It is a change like any other: with `ask` it waits
for a person, and a reload that gives the agent itself more is self-widening.
What a person approves is exactly the file that was checked: if it changes again
before the yes, the approval is refused.

A token changed, taken away or given back in the file ends that agent's
sessions and grants for good, as replacing a token does: putting the old file
back does not bring them back. The grants are revoked and the file swapped in
under one lock, so none can be approved in between. A reload loads the file
as it is, as a restart would, also over changes Phoenix could not save yet
(a full disk); the summary lists every token it brings back. The approval card lists everything the file changes: new
identities with all their rules, removed ones, and for the others their rules,
token, seal key, serial and labels (never a hash). A reload can't be undone;
edit the file back and reload again.

## Undo

`phoenix changes undo chg_...` puts back what was there before that change, if
nothing changed the same agent (or the same rule) since, a reload of its file
included. Otherwise it refuses and
names the later change, or says it was already undone. Undoing is a change: the
same rights apply, it may wait for a person, and it is logged with `undo_of`.
The newest 500 changes are kept for undo.

## The audit log

Each change is one line, after an `.attempt` line written first: when the audit
log can't be written, a live change is refused rather than made unlogged. The
one exception is `--force` that really replaces an agent's existing token: it
goes ahead without the attempt line, so a token being replaced never keeps
working, and its other lines are written if they can be. If its save then fails
too, another agent's old and new tokens both stop working: once there is room,
run the replacement again to put the new token in force (a restart before
Phoenix has saved that the old token ended may bring the old token back). Your
own old token keeps working, so that you can try again. `--force` with the
same token, or an agent's first token, is refused like a live change:

| Field | What |
|---|---|
| `action` | `permissions.change`, `policy.change`, `acl.reload`, `policy.reload`; `....ask` when it was filed for a person, `....denied` for a No |
| `agent` | who made it: the identity, or `dashboard@<ip>` for a person's approval |
| `path` | the identity whose permissions changed, or the rule's path; for an undo refused before it was tried, the change's id |
| `metadata.summary` | in words: `courier: added read_value on infra/key` |
| `metadata.before`, `after` | the rules before and after, as JSON (never a token or its hash) |
| `metadata.change_id` | the id to undo it with |
| `metadata.request_id`, `asked_by`, `approved_by` | when a person approved it |
| `metadata.undo_of` | for an undo |
| `metadata.target` | for such a refused undo: what the change was about |

`phoenix audit` prints the summary, change id and approver at the end of each
line; the dashboard's Audit page shows them under the path.

## Alerts

[Device notifications](web-push.md) can open the exact pending request after
unlock. Applied changes require both the server switch and device security
alerts. Push previews omit the policy, paths and addresses.

For webhook delivery, "Permission change alerts" on the Settings page sends a message to
`access_requests.notify_url` for every applied change: what changed, who, and
the undo command. Off by default; turn it on there. A change waiting for a
person is a request alert: it goes out while request alerts are on. Both name
secret paths and addresses only where request alerts may name secrets
(`notify_include_paths`, and not switched off on the Settings page); otherwise
they say "courier's permissions" or "a rule for secrets".

## Files

| File | What |
|---|---|
| `acl.json`, the policy file | changed in place, as above |
| `changes.json` (next to `acl.json`) | waiting requests and the changes that can be undone. Rules and names only, no token. A damaged file stops the server at start, naming it; move it away to start with an empty record |

An older Phoenix ignores `changes.json`, the `ask` action (it allows nothing
there), the `permission_changes` block and the new Settings switches.

## Not live

Config-file settings (listeners, paths, timeouts) still need a restart. The
Settings page covers the switches.
