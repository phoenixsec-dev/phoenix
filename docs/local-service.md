# The local service

`phoenix-local` runs on each Linux machine and hands secrets to containers and
services **without a token and without a `.env` file**. The machine has one key.
Each container or service gets a socket (a file it can talk to) of its own, and
an admin says which identity that socket is. There is no Phoenix login in the
container that could be copied out and used elsewhere.

```
container ──socket "app"──> phoenix-local ──machine key, HTTPS──> Phoenix server
                                                                  "app" on nas is the identity app
```

It can also [recognize a coding agent](#recognize-a-coding-agent) such as Claude Code
or Codex by the program that is running, its Linux login and its folder.

Use `phoenix whoami` to check the socket, then `list` and `info` to find a
secret. A service can ask for temporary access, check the answer and use it
with `phoenix exec`. The socket also supports `resolve`, `verify` and
`openclaw-exec-provider`.

## What it proves, and what it does not

> Anything that can use a socket can read every secret its identity may read, as
> often as it likes, for as long as the socket is allowed. Removing the socket or
> the machine stops future reads. Values already read stay with whoever read them.

So give each socket an identity that may read only what that one service needs.
Who can use a socket you handed out:

- **Everything inside the container or unit,** children of `phoenix exec`
  included, whoever can `docker exec` into it, and whoever can mount the same
  folder elsewhere. Whoever holds an open connection can use its one request.
- **A login on the host with the same user number as a process inside.** Linux
  lets a login look into its own processes through `/proc/<pid>/root/`, also when
  they are in a container. Run a container that holds a socket as root inside the
  container, or as a user number **no login on the host has** (not 1000 where
  people or agents log in as 1000).
- **Another service with the same login.** Two systemd units that share a `User=`
  each have their own socket and their own lines in the audit log, but one can
  reach the other's socket through `/proc`. For a real boundary give a service a
  login of its own.
- **Root on the machine.** It can also copy the machine's key. A copy works as
  every socket of that machine, from an address the machine may use, until the
  machine is removed or enrolled again.
- **An admin of machines** (`admin` on `machines` and on `agents`) can give a
  socket any identity's access. It is the same power as issuing tokens.

**The folder is the grant.** A socket's name used again later opens for whatever
still has that folder mounted, as the new identity. Use new names, or remove the
old containers first.

Its owner can switch the local service off for every machine at once on the
dashboard's Settings page. A machine whose key and address check out then gets
`LOCAL_SERVICE_OFF`, with an audit line naming it, until it is on again. A wrong
key or address is answered as it is when the service is on.

## Install

You need the server's `https_listener` ([LAN deployment](lan-deployment.md)) and
systemd on the machine. From an unpacked Linux release archive, or in a checkout
after these two lines:

```bash
CGO_ENABLED=0 go build -o phoenix ./cmd/phoenix              # only in a checkout
CGO_ENABLED=0 go build -o phoenix-local ./cmd/phoenix-local  # only in a checkout
sudo install -m 0755 phoenix /usr/local/bin/phoenix
sudo scripts/install-local.sh ./phoenix-local
```

It makes the login `phoenix-local`, the service and these, and starts it:

| Path | What |
|---|---|
| `/usr/local/bin/phoenix-local` | the program |
| `/etc/phoenix-local/machine.json` | the server's address and certificate, and the machine's key. The service can read it and cannot change it |
| `/var/lib/phoenix-local/endpoints/<name>/` | a socket's folder, the thing you hand out |
| `/run/phoenix/phoenix.sock` | the common socket, there only while a rule [recognizes programs](#recognize-a-coding-agent) on this machine |

systemd runs it as two processes that start, stop and update together. The service
itself has no special permission. `phoenix-local-look` has the one that Linux asks
for to see another login's program and folder, and can do nothing else: no network,
no key, and it cannot open a file. [Why, and how](recognizing-programs-design.md).

Being in the group `phoenix-local` is having the key, so the installer, `enroll`
and `doctor` refuse when anybody else is in it. Run the installer again to update.
`sudo scripts/install-local.sh --uninstall` removes the service and the key; then
run `phoenix machine remove <name>` on an admin machine.

## Enrol

```bash
# on an admin machine (a token with admin on "machines" and on "agents")
phoenix machine add nas                       # prints a one-time code, good for 10 minutes

# on the machine, as root
phoenix-local enroll --server https://phoenix.example:9443 --ca ca.crt   # asks for the code

# on the admin machine: the string the machine's own screen shows
phoenix machine confirm nas e7c1-90ab-4f2a-91c3-07be
```

`--ca` is the server's `ca.crt`, or `system` for a certificate the machine
already trusts. Compare the string with the machine's screen, not with a message:
that is what makes it certain which machine you confirm. Ctrl-C is safe; run the
same command again with the same code.

`phoenix-local status` (root) shows the machine and each socket.
`phoenix-local doctor` (root) says what would stop the service from starting, and whether this
machine can recognize programs.

**A new key:** `phoenix machine add nas --again`, then `enroll` and `confirm` as
above. The old key works until the confirm. **After a crash in the middle** the
service uses a confirmed new key by itself, also after a reboot;
`phoenix-local enroll --finish` makes it permanent.

**Moving to another Phoenix server:** add the machine there and run `enroll` with
the new `--server` and `--ca`. The old enrolment is used until the new server
confirmed. Remove socket folders you no longer want under
`/var/lib/phoenix-local/endpoints/` before allowing sockets there.

## Give a socket to a container

```bash
phoenix agent create app --no-token --kind service --acl 'services/app/*:read_value'
phoenix machine allow nas --socket app --as app
```

**Order matters once:** allow the socket, wait until `phoenix-local status` shows
it as `ok` (up to 35 seconds, or `systemctl reload phoenix-local` for at once),
then start the container.

```yaml
services:
  app:
    environment:
      PHOENIX_AUTH: socket            # fail clearly if the socket is ever missing
    volumes:
      - type: bind                    # the LONG form, with create_host_path: false
        source: /var/lib/phoenix-local/endpoints/app
        target: /run/phoenix
        read_only: true
        bind:
          create_host_path: false     # a missing folder is an error, not made by Compose
      - /usr/local/bin/phoenix:/usr/local/bin/phoenix:ro
    entrypoint: ["phoenix", "exec", "--env", "DB_PASSWORD=phoenix://services/app/db-password", "--"]
    command: ["/usr/local/bin/start.sh"]      # the image's own entrypoint and arguments go here
```

- Any user in the container can use the socket. Read-only keeps files out of the
  folder; it does not stop connecting.
- **Never use the short `host:container` form (or `docker run -v`) for the socket
  folder,** and keep `create_host_path: false` in the long form. Without it, current
  Compose versions make a missing folder themselves, owned by root, and the service
  will not use that folder until someone removes it. With it, and with
  `docker run --mount`, the container refuses to start instead.
- This fits a service that takes its secrets as environment variables when it
  starts and whose start command can be wrapped. It writes no files: a compose
  file that uses `${VARIABLE}` from a `.env`, or an app that only reads a secret
  from a file, is not served.

## Give a socket to a systemd service

`systemctl edit backup.service`:

```ini
[Service]
Environment=PHOENIX_AUTH=socket
BindReadOnlyPaths=/var/lib/phoenix-local/endpoints/backup:/run/phoenix
ExecStart=
ExecStart=/usr/local/bin/phoenix exec --env "RESTIC_PASSWORD=phoenix://services/backup/repo-password" -- /usr/local/bin/backup.sh
```

The empty `ExecStart=` clears the original command; the next line is that command
with `phoenix exec ... --` in front. If the socket's folder is not there yet the
unit does not start: do the allow-and-wait step first.

## Recognize a coding agent

A coding agent usually proves who it is with a token file, and any program that can
read the file can be that agent. Instead, a rule can say who it is:

```bash
phoenix agent create web --no-token --acl 'web/*:list,read_value'
phoenix machine recognize nas --login dev --program claude-code --folder /srv/web --as web
```

Claude Code running as `dev` in `/srv/web`, or below it, is now `web`. It needs no
token and no setting: `phoenix whoami` in there says who it is and by what. A
token that is set is still used first, so nothing changes for agents that have one.

> **On a login that agents share, this is an honest name tag, not a wall.** It
> tells honest agents apart and puts the right name in the audit log. Any program of
> that login can start the listed program in the listed folder, steer one that runs,
> or place a file where the list looks. Give such an identity no more than you would
> trust the whole login with. **For a wall, give each agent a login of its own** and
> make a rule for that login: other logins cannot get past it. Root can.

| Part of a rule | Meaning |
|---|---|
| `--login` | Always needed. The Linux login, or its number (use the number for a login that is not in the machine's `/etc/passwd`) |
| `--program` | `claude-code`, `codex`, `gemini-cli` or `opencode`, [where they are usually installed](#where-phoenix-looks-for-the-program); or the full path of the program's file, with `*` for one folder name or a part of it: `/opt/agents/codex/*/codex`. Never a name: a process can call itself anything |
| `--folder` | The agent's current folder is this one or below it. Repeat it for more. A Git worktree somewhere else is another folder |
| `--unit` | The caller belongs to this systemd service of the machine, such as `backup.service` |
| `--as` | The identity |
| `--before` | Put the rule in front of this one |

Rules are read from the top and **the first that applies counts**, so put the
narrower one first. `phoenix machine list` shows them in order, and `phoenix
machine forget nas --rule <id>` takes one away. Changes count from the next
request; the first rule of a machine takes up to 35 seconds.

A rule with only `--login` covers everything that login runs, and one with `--unit`
fits a service without a socket of its own. Neither looks at programs.

**Phoenix looks at the caller and at what started it,** up to the first process of
another login. Two answers are refusals of their own:

- **Can't tell** (`CALLER_UNCLEAR`): a rule asks for a program or folder and something
  in that line is unclear. The program's file was replaced since it started (an
  update: start the agent again), it runs in a sandbox or container with files of its
  own, or `node` or `python` rewrote its command line, as `npx` does (start the
  installed program instead). Phoenix never guesses, and never uses the program
  further up in its place.
- **An agent inside another** (`AGENT_IN_AGENT`): Claude Code started Codex, and a rule
  makes them different identities, or knows only Codex. Neither is used, so that an agent
  cannot borrow another's access. Start it by itself. If both are to be the same
  identity, make rules that say so.

Some agents are scripts that `node` or `python` runs. Then only the command line says
which, and any process can write anything there. The audit log says `script-name` for
that weaker match, and `program-file` for one by the program's own file.

**Who shares an approval.** What a person [approves](#ask-for-temporary-access) belongs
to the rule, for that login's user number on that machine. Every program the rule covers
can see, use and end it: a second Claude Code in the same folder, too. With a rule for
only a login, that is everything the login runs. Another rule, login or machine, or a
token or socket for the same identity, cannot. It ends when the rule is
taken away (also if you make the same one again), the identity is replaced, or the
machine is removed or confirmed with a new key.

**What it needs:** Linux 6.5 or later, on amd64 or arm64, and a `/proc` in which
the service sees other logins' processes (no `hidepid`). `sudo phoenix-local doctor` tries each thing for real. If one
does not work, recognizing is off with that reason and sockets go on as before.

**Containers** keep their own sockets. Never mount `/run/phoenix` of the host into
one: a process in there with a login's user number counts as that login.

### Where Phoenix looks for the program

What counts is the file that runs, not the link you start it by. The four names cover
these, with home folders in `/home` or `/root`:

| Installed with | Which |
|---|---|
| The maker's own install script | Claude Code, Codex, OpenCode |
| `npm install -g`, for everybody, in `~/.npm-global` or `~/.local`, or with nvm; `bun install -g` | all four |
| Homebrew on Linux, in `/home/linuxbrew/.linuxbrew` | all four |
| A system package, such as Claude Code's for apt, with the program itself in `/usr/bin`; or a plain file in `/usr/local/bin` | Claude Code, Codex, OpenCode |
| The VS Code extension | Claude Code, Codex |

Anywhere else, such as with pnpm, mise, Volta or Nix, with home folders in another place,
or with `CODEX_HOME` set, name the file by its path. To find it, start the agent and run
this as the same login:

```bash
pgrep -u "$USER" -f codex       # the numbers of the processes that may be it
readlink /proc/<number>/exe     # the file to name
```

Put `*` where the version is, or the rule stops working with the next update:
`--program '/opt/agents/codex/*/codex'`. If the file is `node`, `bun` or `python3`, the
agent is a script, and the script's path is what to name. It is the first path after `node`
in `tr '\0' '\n' </proc/<number>/cmdline`, which can also show what the agent was asked to do,
so don't pass on the whole of it. Never name `node` itself: every program that runs on it
would be the agent.

**OpenCode 2 and folders.** Its normal screen hands all work to one background server for
the whole login, and that server's folder is the home folder, whatever project you are
in. So a rule with `--folder` for the project does not apply, and Phoenix cannot tell
projects apart there. `opencode run` uses that server too when it is already running.
Start either with `--standalone`, which gives it a server of its own in the project's
folder, or make the rule without a folder.

### Inside a coding agent's sandbox

Codex and Claude Code can run the agent's shell commands in a sandbox, and `phoenix` is
then one of them. Neither lets it through as it comes:

| | `phoenix` in the sandbox | Outside it |
|---|---|---|
| **Codex**, `read-only` or `workspace-write` | `not allowed to open the socket`: without network access no socket opens | works |
| **Codex**, `workspace-write` with `network_access = true` | reaches the service. A rule with a program or folder refuses it with `CALLER_UNCLEAR` | works |
| **Claude Code**, `/sandbox` on (it is off unless you turn it on) | `not allowed to open the socket` | works |
| **Claude Code**, with `allowAllUnixSockets` as well | reaches the service. A rule with a program or folder refuses it with `CALLER_UNCLEAR` | works |

The second refusal is on purpose. A sandbox shows its programs files of its own, so a
path in there proves nothing about which program it is.

The sandbox protects you from what the agent runs, so keep it. What you can do, and what
each one opens:

- **Let single `phoenix` commands run outside it, and be asked each time.** Codex asks when
  a command needs it, unless its approvals are off; a rule in `~/.codex/rules/` with
  `pattern = ["phoenix"]` and `decision = "prompt"` makes it ask always. Claude Code can ask
  to run a blocked command again outside the sandbox, unless its settings forbid that; an
  allow rule for the command, or a mode that approves by itself, answers for you.
  **Do not allow `phoenix exec` without being asked:** it runs whatever command comes after
  `--`, so that would let everything out of the sandbox. `phoenix whoami`, `phoenix list`,
  `phoenix info` and `phoenix request` only talk to Phoenix.
- **Give the agent a login of its own, a rule with only `--login`, and a sandbox that lets
  sockets through** (the second and fourth line above). Such a rule asks nothing about the
  program, so the sandbox does not matter to it. But the setting is not only for Phoenix: in
  Codex it opens the network, in Claude Code every socket the login may use, such as Docker's.
- **Give it a token instead,** if the sandbox lets it reach the Phoenix server. Then the
  agent holds something that can be copied, and no program or folder is checked.
- **Leave it as it is,** and run what needs a secret yourself.

## Ask for temporary access

Run these inside the service or container with its socket mounted, or as an agent
that a rule recognizes. The usual
listing rules decide which names and descriptions you can see. Socket
metadata paths exclude backslashes, carriage returns, line feeds and NUL.
Use a token to inspect a name containing these characters.

```bash
export PHOENIX_AUTH=socket
phoenix whoami
phoenix list services/
phoenix info services/app/key
phoenix request services/app/key --reason "Run the maintenance job"
phoenix request status req_...   # use the ID the request returned
phoenix grants
phoenix exec --redact-output --env APP_KEY=phoenix://services/app/key -- ./job
```

A human answers on the dashboard or with an approver token. They can allow
one use or a limited time. Always would change the access list for every
machine using that identity, so it is unavailable here. `phoenix grants --all`
includes past grants for this socket. `phoenix grants revoke gnt_...` ends one
early. `whoami` includes pending requests and active grants.

**Who gets the answer?** Every process with this socket shares it. (On the common
socket: [everything the rule covers](#recognize-a-coding-agent).) Another
socket, machine or token for the same identity cannot see, use or revoke it
as its owner. The identity still shares its standing permissions, request
limits and denial cooldown. Removing or replacing the identity, confirming
a new machine key, removing the machine, or removing or remapping the socket
ends its grants and pending requests. Repeating an unchanged `machine allow`
is safe. Reusing a removed socket name starts fresh.

**Sealed delivery.** Use the key an admin registered for the identity with
`phoenix keypair generate <identity>`. Give the workload read-only access to
the private file and set `PHOENIX_SEAL_KEY` to its path inside that workload.
The local service needs only the machine key. It forwards the public seal
header on metadata and resolve calls. Socket requests cannot register keys
or use a key brought by a bearer request. If grants require sealing, set up
the key before asking. A path's sealing rule also applies independently.
A missing or wrong key cannot spend a sealed use. For independent keys,
give the workloads separate identities.

**Looks.** Where [agents use secrets without seeing them](use-without-seeing.md),
`phoenix resolve` through a socket is refused with `USE_OR_ASK` unless the identity's
kind is `service` or `person`; `phoenix exec` works. `phoenix request <path> --look`
asks to see a value once, and `phoenix resolve` then shows it to this socket only.

## Move a service off its token

1. `phoenix machine allow nas --socket app --as <its identity>`, and wait for `ok`.
2. Give it the socket as above, and take `PHOENIX_TOKEN` out of its settings.
3. Check that it runs: `phoenix audit -a <its identity>` shows its reads with the
   machine as host and `attested=yes`.
4. `phoenix agent remove-token <its identity>`: the token’s sessions, approvals and SSH
   logins end. Socket grants stay. **What a human answered with Always stays,** and so does its
   access list; the socket can use both. The command lists the Always paths.

To go back, in this order:

1. `phoenix agent set-token <its identity>` gives the identity a new token. The
   service does not have it yet, and its socket still works.
2. In the service's settings take out `PHOENIX_AUTH=socket` **and the socket's
   mount** (`volumes:` entry or `BindReadOnlyPaths=`), and put back `PHOENIX_TOKEN`
   (the new one), `PHOENIX_SERVER` and, where it was set, `PHOENIX_CA_CERT`. A mount
   that stays would open for whatever the name is used for next.
3. Start it anew: `docker compose up -d` makes a new container (`restart` keeps the
   old settings and mount), or `systemctl daemon-reload` and restart the unit.
   Check in `phoenix audit` that it reads with `attested=no`: that is the token.
4. `phoenix machine disallow nas --socket app`.

## The client's settings

| Variable | Meaning |
|---|---|
| `PHOENIX_AUTH` | `socket` or `token`. Unset: a token or a role if one is set, else the socket if there is one |
| `PHOENIX_SOCKET` | The socket. Default `/run/phoenix/phoenix.sock`; keep it there |
| `PHOENIX_SOCKET_WAIT` | Seconds in which to wait for the service and begin another try. Default 10; 0 is one try |

One try may take up to 60 seconds, and never longer than `--timeout`. So the most a
command, and a container's start with it, can be held up is the wait plus one try:
70 seconds by default, when the service has fallen silent.
If `phoenix exec --timeout` expires while waiting to connect, the CLI exits
with 69. Once connected, a timeout can mean the service already acted.

Over a socket the client sends no token, uses no role and ignores
`PHOENIX_SERVER` and `PHOENIX_CA_CERT`. `PHOENIX_SEAL_KEY` works as before.
A command run by `phoenix exec` gets none of these settings, so it looks at the
default path. With the parent's socket there it is the same identity. With the
parent's socket elsewhere it finds nothing there, or **another** socket and so
another identity: keep the socket at the default path.

## When something is wrong

| What you see | What to do |
|---|---|
| `Phoenix's local service isn't answering on this machine (...)`. Exit 69 | The service is not running, or the socket is not there. `systemctl status phoenix-local`, then `phoenix-local status` |
| `This program is not allowed to open the socket of Phoenix's local service (...: operation not permitted)`. Exit 69 | The service may be fine. Something keeps this one program from sockets, most likely a sandbox: see [Inside a coding agent's sandbox](#inside-a-coding-agents-sandbox) |
| `Phoenix doesn't recognize this caller.` `NOT_RECOGNIZED` | The socket is not allowed (any more): `phoenix machine allow`. On the common socket: no rule applies. Find the `ref` in the audit log |
| `This machine's Phoenix service is not set up for this.` `NOT_SET_UP` | Not enrolled, not confirmed, removed, used from a new address, the identity was deleted or made again, or the local service is switched off on the dashboard's Settings page (`LOCAL_SERVICE_OFF`). `phoenix-local status` and its journal on the machine, and the `ref` in the audit log, say which |
| `That isn't available through the local Phoenix service yet.` `OPERATION_NOT_AVAILABLE` | Use `phoenix exec`, or a token |
| `` `phoenix get` is not available through the local Phoenix service yet.`` Exit 2 | The same, said before anything is sent |
| `The Phoenix server can't be reached from this machine.` `SERVER_UNREACHABLE` | The server is down, or its certificate changed |
| `No answer from the Phoenix server.` `NO_ANSWER` | No usable answer from the server, or the service itself stopped in the middle or fell silent. The client retries safe reads if the wait allows it. `journalctl -u phoenix-local` says which |
| `The local Phoenix service is busy.` `BUSY` | More than 16 requests at once on the machine, or 8 from one user number. The common socket has 16 of its own, 4 for one user number. If the text says `refused this login too often`: something under that login keeps asking and is refused. Find it in the audit log; the count is forgotten after a minute without a refusal |
| `ANSWER_LOST` | The server may have filed a request, revoked access or spent a use. Check `phoenix whoami` and `phoenix grants` before trying again. The updated CLI never automatically retries these calls after a lost reply |
| `REQUEST_REFUSED` | Something other than `phoenix` talks to the socket; the text names the rule |
| `phoenix-local status`: `its folder is ..., not a folder owned by phoenix-local` | A container was started before its socket existed. Stop it, remove the folder as root, `systemctl reload phoenix-local` |
| `a unit with ... BindReadOnlyPaths` does not start | Its socket is not there yet: allow it and wait for `ok` |
| `enroll` says the group must have no members | Take that login out of the group `phoenix-local` |
| `CALLER_UNCLEAR` or `AGENT_IN_AGENT` | The text says what was unclear, or which agent started which. See [Recognize a coding agent](#recognize-a-coding-agent) |
| `This machine can't recognize programs right now (...)` `RECOGNIZING_OFF` | The text gives the reason; `sudo phoenix-local doctor` shows each check. It comes back by itself within 35 seconds once that is fixed |
| An agent is `NOT_RECOGNIZED` | The `ref` leads to the audit line with the login, and the program and folder if the program is a known one. No program there: its file is not on the list, and the log does not say which file it was. [Find it and name it by its path](#where-phoenix-looks-for-the-program). A program and the wrong folder: with OpenCode 2 that is [its background server](#where-phoenix-looks-for-the-program) |
| The log says `using the staged enrolment` | `phoenix-local enroll --finish` |

The server's codes are in [denial codes](denial-codes.md#machines-and-their-sockets).

## Not supported yet

- Rootless Docker and Podman: they run as an ordinary login, which cannot enter
  the closed folder. Use a token.
- A program that a sandbox runs with files of its own, where a rule asks for a
  program. [What to do instead](#inside-a-coding-agents-sandbox).
- Asking a person whether an agent inside another may act as itself.
- Apps that need a secret as a file.
- SELinux in enforcing mode (Fedora, RHEL): untested. A container needs the right
  label to use a socket from a folder of the host.
- AppArmor: Docker's default profile allowed it where it was tried; other profiles
  are unverified.
- Docker with user-namespace remapping: expected to work, untested.
- macOS and Windows. Use a token there.
- MCP, `phoenix get`, writes, deletes, approvals, administration and SSH.
