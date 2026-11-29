# Phoenix on the same machine as your agents

The recommended setup when Phoenix and your agents share one Linux machine:
Phoenix runs as a systemd service under its own `phoenix` login, installed by
`scripts/install-server.sh`.

**Why.** Your agents run as your login. Anything your login can read, they can
read. If Phoenix's key and secrets belong to your login (`phoenix-server --init
~/.phoenix`), an agent can open them directly and Phoenix's rules are only labels.
Under a login the agents can't become, they can only ask Phoenix's API, and its
rules, requests and audit log really hold. That is a **wall**.

Docker on the same machine is not a wall: the Docker daemon is root, and anyone
who can use it (the `docker` group) can become root. Docker keeps a container
away from the host; it does not keep the host's user away from Phoenix's data.
Docker is a fine choice on a separate machine. Phoenix is one Go program with no
dependencies, so it needs no container here.

Needs Linux with systemd (amd64 or arm64), `curl`, `tar` and `sudo`. macOS has
no installer for this yet: there, run Phoenix on another machine for a wall.

- [Install](#install)
- [Wall or label](#wall-or-label)
- [Your agents](#your-agents)
- [Upgrade](#upgrade)
- [Moving an existing install](#moving-an-existing-install)
- [Uninstall](#uninstall)
- [Troubleshooting](#troubleshooting)

## Install

Run this yourself, in your own terminal, not through an agent:

```bash
curl -fsSLO https://raw.githubusercontent.com/phoenixsec-dev/phoenix/main/scripts/install-server.sh
sudo bash install-server.sh
```

The script is also in every Linux release archive, as `scripts/install-server.sh`;
run from there, it installs that archive's version. It:

1. downloads the latest release and checks it against the release's `checksums.txt`
   (`PHOENIX_VERSION=vX.Y.Z` picks another version);
2. creates the `phoenix` system login and group, with no login shell;
3. installs `phoenix-server` and the `phoenix` CLI to `/usr/local/bin`, owned by root;
4. runs `phoenix-server --init` as `phoenix`. **You type the dashboard password**
   (Enter makes one up and shows it once) and answer whether the dashboard may show
   secrets (Enter means no);
5. shows the **admin token** once, on your terminal only. It is never written to
   a file, a log or the journal. Put it in a password manager now;
6. installs the hardened `phoenix.service`, starts it and waits until it answers;
7. checks whether your login can become `phoenix` without a password (see
   [Wall or label](#wall-or-label)), and prints what to do next.

A first install refuses to run without a terminal, because nobody could type the
password or see the token.

Check it works:

```bash
systemctl status phoenix
curl -fsS http://127.0.0.1:9090/v1/health
```

Then store a first secret, with the admin token, in your own terminal:

```bash
read -rs PHOENIX_TOKEN && export PHOENIX_TOKEN   # paste the admin token, then Enter
phoenix set demo/api-key -d "first secret"       # paste a value at the hidden prompt
phoenix exec --env KEY=phoenix://demo/api-key -- sh -c 'echo "KEY has ${#KEY} characters"'
unset PHOENIX_TOKEN
```

Sign in to the dashboard at `http://127.0.0.1:9090/dashboard/` with the dashboard
password. That is where you answer your agents' requests: the admin token alone
can't approve them (only agents listed in `access_requests.approvers` can, with
`phoenix approve`; see [Access Requests](access-requests.md)). No browser on this
machine? From your own computer: `ssh -L 9090:127.0.0.1:9090 <this machine>`, then
open the same address there.

`unset` matters: an agent started from a shell that still holds the admin token
inherits it.

### What goes where

| Path | Owner and mode | What |
|---|---|---|
| `/etc/phoenix/config.json` | `root:phoenix 0640` | Config. Phoenix can read it, not change it |
| `/var/lib/phoenix/` | `phoenix 0700` | Master key, store, access list, audit log, certificates. The only place Phoenix can write |
| `/usr/local/bin/phoenix-server`, `phoenix` | `root 0755` | Programs |
| `/etc/systemd/system/phoenix.service` | `root 0644` | The unit |

To change a setting: `sudoedit /etc/phoenix/config.json`, then
`sudo systemctl restart phoenix`. Other machines need HTTPS: set
`https_listener.enabled` to `true` and see [LAN Deployment](lan-deployment.md);
the certificate clients trust is `/var/lib/phoenix/ca.crt`
(`sudo cat /var/lib/phoenix/ca.crt`).

The master key has no passphrase: the service must start on its own after a
reboot. The `phoenix` login's file permissions are what protect it.

### The hardened unit

The service runs as `phoenix` with no capabilities, no new privileges, a read-only
system, no home folders, its own `/tmp`, no devices, and a system-call filter. It
can write only `/var/lib/phoenix`. `systemd-analyze security phoenix` scores it
1.1, "OK". The rest of that score is network access, which a server needs to
answer clients and to send `notify_url` pings, and the clock device that
`ProtectClock` itself allows for reading.

Don't loosen it. Never add `ReadWritePaths`, `User=root` or capabilities to make
something work; open an issue instead.

## Wall or label

The service keeps Phoenix's files away from every login that can't become
`phoenix` or root. Whether that is a wall depends on the login your agents run as:

- **Wall:** becoming root needs a password the agents don't know.
- **Label:** the login has passwordless `sudo`, or is in the `docker` group (also
  `lxd`, `incus-admin`). Then anything running as it can become root and read
  the master key. Phoenix still works, but its rules only guide well-behaved
  agents.

The installer checks the login that ran it and says plainly which it is. It never
refuses: you decide. Check another login (the one your agents run as):

```bash
sudo bash install-server.sh --check <login>     # exit 0: wall, 3: label
```

To turn a label into a wall:

- `docker` group: `sudo gpasswd -d <login> docker`, then log out and in again.
  Rootless Docker is fine.
- passwordless sudo: remove `NOPASSWD` for that login (`sudo visudo`, and the
  files in `/etc/sudoers.d`).

Also: sudo remembers your password for a few minutes in the terminal where you
typed it. Don't let an agent run commands in that terminal meanwhile (`sudo -k`
forgets it at once).

The [threat model](threat-model.md#setups-wall-or-label) lists every setup.

## Your agents

Agents talk to `http://127.0.0.1:9090`, the CLI's default, so they need no
`PHOENIX_SERVER`. Each agent gets its own token from you, with the admin token,
in your own terminal:

```bash
read -rs PHOENIX_TOKEN && export PHOENIX_TOKEN   # the admin token
mkdir -p ~/.config/phoenix
(umask 077; set -C; openssl rand -hex 32 > ~/.config/phoenix/claude.token) &&
phoenix agent create claude --token-stdin --acl 'claude/*:list,read_value' < ~/.config/phoenix/claude.token
unset PHOENIX_TOKEN
```

Name the file after the agent and tell the agent its path. It runs with
`PHOENIX_TOKEN` set from that file, for example
`export PHOENIX_TOKEN="$(cat ~/.config/phoenix/claude.token)"` in the script or
settings that start it. Its own token file is the only Phoenix credential an
agent should ever hold.

This agent may read what you put under `claude/`. Everything else it must ask
for: when it is denied a secret, it asks with `phoenix request`, and you answer
on the dashboard ([Access Requests](access-requests.md)). It can't list paths
outside `claude/`, so tell it the path it should ask for (`demo/api-key`).

**Tokens under one login are labels.** Every agent that runs as your login can
read every token file of that login, so one agent can use another's token. The
access list and the audit log then say which token was used, not which agent.
What stays a wall is the line between your login and Phoenix's files, and the
admin token and dashboard password, as long as no agent can read them. To
separate agents from each other, run them under separate logins or in containers,
and see the [local service](local-service.md).

The `phoenix` skill (`phoenix-skill/SKILL.md`) tells agents what they may do here
and what they must leave to you.

## Upgrade

Run the installer again; it installs the latest release (or `PHOENIX_VERSION`):

```bash
sudo bash install-server.sh
```

It downloads and checks the new version, runs its `--check-config` on your config
while the old server keeps running, and stops if the new version refuses it.
Otherwise it stops the old server, so two never use the same files, starts the
new one and waits until it answers. If the new one doesn't start, the old one is
put back and started again. Nothing asks for a password; your data, tokens and
dashboard password stay.

## Moving an existing install

Already running `phoenix-server --config ~/.phoenix/config.json` as yourself? Move
the data under the `phoenix` login; your secrets, tokens and dashboard password
stay. Stop your own server first. A passphrase on the master key must go
(`phoenix-server --protect-key --config ~/.phoenix/config.json`, empty
passphrase), because the service starts without anyone to type it.

```bash
sudo groupadd --system phoenix
sudo useradd --system --gid phoenix --home-dir /var/lib/phoenix --no-create-home --shell /usr/sbin/nologin phoenix
sudo install -d -o phoenix -g phoenix -m 0700 /var/lib/phoenix
sudo cp -a ~/.phoenix/. /var/lib/phoenix/
sudo chown -R phoenix:phoenix /var/lib/phoenix
sudo install -d -o root -g phoenix -m 0750 /etc/phoenix
sed "s#$HOME/.phoenix#/var/lib/phoenix#g" ~/.phoenix/config.json | sudo install -o root -g phoenix -m 0640 /dev/stdin /etc/phoenix/config.json
sudo rm /var/lib/phoenix/config.json
sudo bash install-server.sh
```

With a config in place, the installer treats it as an upgrade: it checks the
config with `--check-config` and starts the service on the moved data. Check
your secrets are there (`phoenix list` with the admin token), then delete
`~/.phoenix`: while it exists, your agents can still read the old copy of every
secret.

## Uninstall

```bash
sudo bash install-server.sh --uninstall   # removes the service and programs; keeps the data
sudo bash install-server.sh --purge       # removes everything, secrets included
```

`--uninstall` keeps `/etc/phoenix`, `/var/lib/phoenix` and the `phoenix` login;
running the installer again picks them up as they were. `--purge` asks you to type
`delete everything`, then deletes both folders and the login. There is no undo;
keep a backup of `/var/lib/phoenix` and `/etc/phoenix` if you may want them back.

## Troubleshooting

| What you see | What to do |
|---|---|
| `a first install asks for the dashboard password ...` | Run it yourself in a terminal: `sudo bash install-server.sh`, not piped, not from an agent |
| `does not match its checksum` | The download is damaged or not the release. Nothing was installed; try again later |
| `the new version refuses this config` | The lines above it name each setting. Fix them with `sudoedit /etc/phoenix/config.json`; the old version keeps running meanwhile |
| `Phoenix did not start` | `journalctl -u phoenix -n 50` says why |
| `... is in use by another running phoenix-server` | A second server (an old `phoenix-server --config ...` in a terminal) uses the same files. Stop it |
| `connection refused` on 9090 | `systemctl status phoenix`; is `server.listen` still `127.0.0.1:9090`? |
| `permission denied` reading `/var/lib/phoenix` | As intended. Use `sudo`, or ask Phoenix through its API |
| `LABEL, NOT A WALL` | See [Wall or label](#wall-or-label) |
| An agent has the admin token | Rotate it: [Admin Token Lifecycle](admin-token-lifecycle.md) |
