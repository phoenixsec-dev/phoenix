---
name: phoenix
description: Get and use passwords, API keys and tokens from Phoenix, the secrets manager. Use when a task needs a credential, when you must make a new one or are asked to show one, when a phoenix command or tool refuses you, or when you need SSH, a login or root on another machine.
---

# Phoenix: secrets for agents

Phoenix keeps secrets and hands them to the commands you run. You name a secret by its
path, such as `myapp/api-key`, and don't need its value. Keep values out of what you print,
because this conversation is kept; step 5 is the one exception.

The `phoenix` command is already set up for you. `phoenix_` tools, if you have them, find,
ask and make as the commands below do; to use a secret, run `phoenix exec` in a shell.

## 1. Find the secret

```bash
phoenix list                 # every path you can see, with what it is for
phoenix list myapp/          # one folder (a folder, not a search word)
phoenix info myapp/api-key   # description, username, link; never the value
```

Pick by description and copy the path exactly. Seeing a name does not mean you may use it;
step 2 tells you. Not listed? It may be hidden from you: ask the user for its exact path.

## 2. Use it

```bash
phoenix exec --redact-output --env 'API_KEY=phoenix://myapp/api-key' -- sh -c \
  'printf "Authorization: Bearer %s" "$API_KEY" | curl -sS -H @- https://api.example.com/v1/items'
```

- You choose the name `API_KEY`. It exists only inside the command after `--`, so
  **keep the single quotes**: without them your own shell fills in an empty `$API_KEY`.
- **Never put it in a program's arguments,** as in `curl -H "... $API_KEY"`: anyone on the
  machine can read those. Pipe it in as above (`curl --data-binary @-` takes a body, others
  have `--password-stdin`), or run a program that reads the variable: `-- python3 job.py`.
- Two secrets: give `--env` twice. Don't write a value to a file.

## 3. When it is refused: ask, then wait

A refusal says what to do after `next:`. If that is `phoenix request`, a person can say yes:

```bash
phoenix request infra/backup-key --reason "nightly backup of the web server"
```

It prints a `req_...` id at once. Tell the user what you asked for and why, and pass on a
`Key: new` line. They have about an hour, so do other work; `--wait` would block you. When
they say they answered, or every few minutes, run `phoenix request status req_...`:

| It says | Do |
|---|---|
| `pending` | Wait. Don't ask again |
| `one use left` | Run the command it prints. Get it right first: a failed run still spends it |
| only `until 14:32`, or `always` | Use it as often as you need until then, or from now on |
| `denied` | A person said no. Read the note, don't ask again, talk to the user |
| `expired` | It ended without an answer. Ask the user before you request again |

## 4. Make a new secret

```bash
phoenix generate myapp/db-password -d "Database password of myapp"
```

Phoenix makes a random value and stores it; you get only the path, and use it as in
step 2. Never make up a password yourself. Always give `-d`: it is how others find it, so
put nothing secret in it. For another shape: `--length 32`, `--chars alnum`, `symbols` or `hex`.

- `write is not allowed`: `phoenix whoami` shows where you have `write`. `myapp/*` covers
  `myapp/db`, not `myapp/a/db`; `myapp/**` covers both. Nothing fits? Ask the user.
- `already exists`: choose another path. `--overwrite` destroys the old value for good, so
  only when the user wants that.
- Store a command's output safely with `<command> | phoenix set <path> --new --value-stdin -d "..."`.
- When the user has the value, never ask for it in chat: they run `phoenix set <path>` in
  their own terminal, or add it on the dashboard.

## 5. See a value: only when using it is impossible

`USE_OR_ASK` means agents here use secrets without seeing them: do step 2. Ask for one look
only if no command can use the value, or the user must read it and can't open it on the
dashboard. A person decides, and the status prints how to read it.

```bash
phoenix request myapp/api-key --look --reason "why no command can use it"
```

## 6. SSH or root on another machine

```bash
phoenix ssh --list
phoenix ssh build-1 --request-only --reason "restart the web server"
# Check the id as in step 3. After approval, use that same id:
phoenix ssh build-1 --request-id req_... -- 'sudo -n systemctl restart web'
```

Quote the command as one string. A failed login still spends a use. Not listed, denied
or ended? Tell the user. Don't ask them to open a terminal or run sudo for you.

## What a refusal means

| It says | Do |
|---|---|
| `next: ... phoenix request` | Step 3. You need a person's yes, or the last one ran out |
| `USE_OR_ASK`, `ALREADY_ALLOWED` | Step 2. If `phoenix exec` was refused too, tell the user |
| `NOT_FOUND`, `no secret at exactly this path` | The name is wrong, or hidden from you. For a secret, step 1 |
| `REQUEST_COOLDOWN`, `GRANT_REVOKED` | A person said no or took it back. Don't ask again; talk to the user |
| `TOO_MANY_PENDING`, `RATE_LIMITED` | Too many requests for now. Tell the user, and try later |
| `ADDRESS_NOT_ALLOWED`, `source address` | A rule keeps this machine out, and no approval changes that. Tell the user |
| `Phoenix can't tell`, `CALLER_UNCLEAR` | It isn't sure which program you are. Tell the user what it said; often you must be started again |
| `not allowed to open the socket` | A sandbox around your commands, most likely. Tell the user. If your own tools can ask them to run one command outside it, ask that way, never around it |
| `was started by`, `AGENT_IN_AGENT` | Another agent started you, so you get no access. Tell the user to start you directly |
| `NOT_REQUESTABLE`, or any `next: ask the user` | Only a person can fix it. Tell the user what it said |
| `unauthorized`, `no auth configured`, `can't be reached` | You have no valid Phoenix login here, or Phoenix is down. Tell the user |

A refusal is a decision, not a fault to work around. Don't look for the value in files or
other tools, use another identity's token, open Phoenix's key files, print the value with
`phoenix exec -- printenv`, or change a rule to let yourself in.

Setting Phoenix up or managing it is another job: [read this first](https://github.com/phoenixsec-dev/phoenix/blob/main/docs/agents.md#an-agent-that-runs-phoenix-for-you).
