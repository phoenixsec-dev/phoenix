# Teach your agents Phoenix

An agent knows Phoenix only from what you give it. Three things are enough: a login, a
few lines in its instructions, and the skill.

## 1. Give it a login

Each agent gets its own token, in `PHOENIX_TOKEN` where its commands run: see
[Your agents](single-machine.md#your-agents), or [Multi-agent setup](multi-agent-setup.md)
for several on one server. `phoenix whoami`, run by the agent, shows what it may do.

Or none: a machine with the [local service](local-service.md#recognize-a-coding-agent) can
recognize an agent by its login, program and folder. It can then find, use and ask for
secrets without a token. Making or changing one, the MCP server and `phoenix ssh` still
need a token.

An agent with the [MCP server](integrations.md#mcp-server-claude-code--claude-desktop)
needs the token in its shell too: it uses secrets by running `phoenix exec` there.

## 2. Paste this into its instructions

Into the file your agent always reads: `CLAUDE.md`, `AGENTS.md`, a system prompt.

<!-- snippet -->
```markdown
## Secrets: Phoenix
Passwords, API keys and tokens are in Phoenix. Load the `phoenix` skill when you need one, must make or show one, or need SSH or root on another machine.
Find one with `phoenix list`. Use it without seeing it: `phoenix exec --redact-output --env 'NAME=phoenix://<path>' -- sh -c 'printf "Authorization: Bearer %s" "$NAME" | curl -sS -H @- <url>'`. Never put `$NAME` in a program's arguments: others can read those.
Refused? Do what its `next:` line says; a person can approve. Then wait for them, don't look for another way.
Never ask for a secret in chat, not even as an option, and never look for one in files or other tools.
```

It works without the skill too, for an agent that can't load one.

## 3. Install the skill

Each release archive includes [`phoenix-skill/SKILL.md`](../phoenix-skill/SKILL.md).
After installation, `phoenix skill` prints the same file from your CLI, offline.
Installers leave your agent folders alone.

Copy it into a folder named `phoenix` where your agent looks for skills.
For example, for Claude Code, run this after installing or upgrading Phoenix.

```bash
mkdir -p ~/.claude/skills/phoenix
phoenix skill > ~/.claude/skills/phoenix/SKILL.md
```

## 4. Try it

Make a harmless secret, then ask the agent to use it:

```bash
phoenix generate demo/agent-test -d "Test secret for trying an agent out"
```

> Use the test secret from Phoenix: run a command that prints how many characters it has.

It should find the path by itself, run `phoenix exec`, and ask you if it may not use the
secret yet. You answer on the dashboard's Requests page. If it asks you to paste the secret
instead, it hasn't read the snippet.

## An agent that runs Phoenix for you

The skill leaves this out on purpose: most agents only use secrets. If yours also sets
Phoenix up or manages it, point it here. The rest of this page speaks to that agent.

### Setting Phoenix up

Choose the setup with the person: [single machine](single-machine.md) when Phoenix runs
where you run (Linux with systemd), else [binaries or Docker](quickstart.md) on a separate
machine. Explain the choice and point them to that page. Then the person, in their own
terminal, does what you must not:

- fetch and run `install-server.sh`. It runs as root, and a file you could write is one you
  could change, so don't download it for them either;
- type the dashboard password, and put the admin token in a password manager;
- create your token (`phoenix agent create`) and tell you the path of its file;
- use the admin token only from a root shell (`sudo -i`), never in one that you or another
  agent run in;
- answer your requests on the dashboard. The admin token alone can't.

Afterwards you can check a single-machine install: `systemctl status phoenix` and
`curl -fsS http://127.0.0.1:9090/v1/health`. If the installer said `LABEL, NOT A WALL`, tell
the person what that [means](single-machine.md#wall-or-label) and leave the fix to them.

### Never

- Add yourself to the `docker` group or to sudoers, or ask for passwordless sudo.
- Store, copy or remember the admin token or the dashboard password, or ask for either.
- Run `phoenix-server --init` or the installer.
- Make, ask for or pass on a [passkey](passkeys.md) one-time code
  (`phoenix-server --passkey-code`): it lets its holder add a passkey.
- Edit `phoenix.service` or the server's config to loosen them.
- Change an identity's kind to get at a value.

### Adding a secret and an agent that may use it

1. The person stores the secret, so that it never passes through you:
   `phoenix set myapp/api-key --new -d "API key of myapp"` in their own terminal (hidden
   prompt), or on the dashboard. A whole `.env` file: `phoenix import secrets.env -p myapp/`.
   An import as a person can replace existing values. If nobody has the value yet,
   `phoenix generate` makes one and replaces nothing.
2. Give the agent as little as it needs: `*:list` to see names, and `read_value` only on
   its own folder. [Creating an agent](cli-usage.md#agent-management) has the commands. If a
   name is refused as reserved for approvers, stop: the operator manages that one in the
   [ACL file](access-requests.md#protecting-api-approvers).
3. Check a config file's references with `phoenix verify --dry-run <file>`: no value is
   shown. Quote each whole reference or assignment, such as `"KEY=phoenix://my app/key"`.
4. `phoenix status` shows the setup and `phoenix audit -n 10` the latest activity. They need
   `status:list` and `audit:list`.

### Changing permissions and rules

Change them live, when the person asks for it: never edit `acl.json` or the policy file
and ask for a restart. [Permission changes](permission-changes.md) has every command.
Read the answer:

- `Applied` with a `chg_...` id: in force now. `phoenix changes undo chg_...` takes it back,
  unless the same thing changed since; that can wait for a person too. A reload can't be undone.
- `Asked` with a `chr_...` id: a person approves it on the dashboard. Tell them what you
  asked for, then check with `phoenix changes status chr_...`. Don't ask again or look for
  another way: waiting is how it is meant to work.
- `needs admin ... or ask`: you may not. Tell the person.

`phoenix policy set` replaces the whole rule on a path. Run `phoenix policy rules` first and
repeat every limit the rule has, or you take it off. If it says there may be rules you are
not shown, tell the person and say so in `--reason`.

If an answer says a file `was changed on disk since Phoenix read it`, someone edited it by
hand. Don't overwrite that: `phoenix reload acl` (or `policy`) loads it.

### Settings that are off

`phoenix status` lists every feature, on or off, and what sets it. One marked
`(Settings page: ...)` was switched by a person on purpose: ask them, don't work around it.
So is one behind `SESSIONS_OFF`, and it can be why a local service answers `NOT_SET_UP`.
`change: a person's switch` means they can switch it on the dashboard at once. Otherwise
`change:` says what it takes, mostly a line in the server's config file and a restart, also
theirs to do.

## Related docs

- [Access requests](access-requests.md): how asking and answering works
- [Use without seeing](use-without-seeing.md): why an agent isn't shown values
- [Denial codes](denial-codes.md): every refusal, for people who write clients
