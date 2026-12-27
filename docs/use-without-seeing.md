# Use secrets without seeing them

An agent that prints a secret puts it in its conversation history, and you can't
take it back from there. With this setting on, an agent that asks for a value is
told how to use it instead:

```text
$ phoenix get myapp/api-key
error: HTTP 403 [USE_OR_ASK] agents on this server use secrets without seeing them, ...
  next: use it without seeing it: phoenix exec --redact-output --env NAME=phoenix://myapp/api-key -- <command>. Only if you must see the value, ask for one look: phoenix request myapp/api-key --look --reason "why"
```

This covers `phoenix get`, `phoenix resolve`, `phoenix export`, the MCP tools
`phoenix_get`, `phoenix_resolve` and `phoenix_unseal`, the SDKs and the HTTP
routes behind them, sealed or not. `phoenix exec` works as before.

## What it does and does not stop

It is a guard against accidents, not a wall.

- **The server knows who is asking.** That comes from the identity's recorded
  `kind`, never from anything in the request.
- **It can't know what for.** `phoenix exec` fetches the value into a process the
  agent started and passes it to the command. Its request says `"purpose":
  "exec"`, and a hostile agent can send the same, read its own command's
  environment, or run `phoenix exec -- printenv`. So an agent that means to see a
  secret it may use still can.
- **What it gives you:** the easy way is the safe way, values stay out of
  transcripts by default, and the audit log says how each value was read
  (`read_as`).

For a secret an agent must not have at all, don't give it permission: let it
[ask each time](access-requests.md), or make the secret
[request-only](policy-and-attestation.md#request-only-secrets). For a wall between
an agent and a value, something under another login has to do the work with it.

This switch also protects existing secrets against accidental replacement.
Before enabling it, update agent scripts that replace secrets to use
`phoenix set <path> --overwrite` (API clients send `"overwrite":true` on PUT).
SDK writes without that field also refuse replacement. An agent's import
keeps existing values and finishes the batch with an error unless you chose
`--skip-existing` for 1Password. Replace individual values with `set --overwrite`.
People and services keep the old default. Anyone can use `set --new` to create only.

## Who counts as an agent

Every identity whose `kind` is not `person` or `service`. One with no kind counts
as an agent, so nothing slips through because nobody described it.

```bash
phoenix agent set robin --kind person        # you, at a terminal
phoenix agent set nightly --kind service     # a script or program that reads values itself
phoenix agent show                           # what is recorded
```

- Give a script its own identity with kind `service`, rather than relabelling an
  agent. Or leave it as it is and start it with `phoenix exec`.
- An identity that counts as an agent can't make itself a person or service, or
  clear its kind to get there. (Before you switch this on, one with no kind may still
  describe itself: that is step 2 below.) One with `admin` on `agents` can still make a new identity, so don't give an
  agent that.
- A role session counts as its agent does, and a machine's socket as the identity
  it is mapped to. Give a container that reads values itself (`phoenix resolve`, an
  SDK) an identity with kind `service`; `phoenix exec` in front needs nothing.

## Turning it on

**New installs have it on**, and `--init` records its `admin` identity as a
`person`. **Upgraded installs have it off** until you switch it.

1. See who it would affect. While it is off, every read it would refuse is marked
   in the audit log:

   ```bash
   phoenix audit --would-refuse
   ```

   It counts the newest 10,000 such reads and says so when there were more.

   Only reads since the upgrade are marked, so give it a normal day or two. Older
   CLIs don't say what a read is for: `verify` and `openclaw-exec-provider` from
   before this version, and `exec` from before v0.25.0, are marked and would be
   refused. Update those.
2. Record people and scripts as above. Start with your own `admin`: on an upgraded
   install it has no kind. Do it before the next step; afterwards another admin
   identity has to, or you switch this off for a moment.
3. Switch on **Agents use secrets without seeing them** on the dashboard's
   [Settings page](dashboard.md#settings-dashboardsettings). It works at once,
   without a restart, and is in the audit log. Switch it off the same way.

To have it on without the dashboard, or so that a stolen dashboard password can't
switch it off, set it in the config file and restart:

```json
"agents": { "use_without_seeing": true }
```

## Asking for a look

```bash
phoenix request myapp/api-key --look --reason "the vendor's form needs it typed in"
```

MCP: `phoenix_request_use` with `look: true`. The card on the Requests page says
the agent wants to **see** the value. A yes is always for one look, never for a
time or Always. Then the same command that was refused shows the value, once:
`phoenix get`, `phoenix resolve`, or the MCP tools.

- A yes to *using* a secret does not show it, and a look is not a use.
- `phoenix export` shows every value in a folder, so an agent needs a look approved
  for each. Without them all it stops at the first one, spends no look, and prints
  the requests to make, or which secrets can't be asked for.
- The rest is as for any [access request](access-requests.md): exact paths, the
  same token and address (or the same [socket](local-service.md#ask-for-temporary-access)), a time limit, `deny_paths` and rules on the secret.

## Making a new secret

An agent that needs a new password should not make it up either:

```bash
phoenix generate myapp/db-password -d "App database password"
```

The server makes a random value and stores it. The command prints only the path.
See [CLI usage](cli-usage.md#generate-a-secret).

## For clients of the API

`POST /v1/resolve` takes a `purpose`: `exec`, `verify` or `openclaw` for a value
that is used and not shown. Anything else, or none, is a look, and so is every
`GET /v1/secrets/{path}`. (`all_or_nothing` without a `purpose` counts as `exec`,
because older CLIs send that.) A refused read has the code
[`USE_OR_ASK`](denial-codes.md#use_or_ask), and an approved look is handed out only at
`POST /v1/resolve-look`.

`phoenix openclaw-exec-provider` is a use: its output goes to the OpenClaw gateway
that starts it. A program with one of the SDKs is not told apart from an agent
looking, so give it a `service` identity.
