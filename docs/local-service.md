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

It does two things only: resolve references (`phoenix exec`, `resolve`, `verify`,
`openclaw-exec-provider`) and say who the caller is (`phoenix whoami`).
Everything else needs a token, as before.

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
`phoenix-local doctor` (root) says what would stop the service from starting.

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
phoenix agent create app --no-token --acl 'services/app/*:read_value'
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
ExecStart=/usr/local/bin/phoenix exec --env RESTIC_PASSWORD=phoenix://services/backup/repo-password -- /usr/local/bin/backup.sh
```

The empty `ExecStart=` clears the original command; the next line is that command
with `phoenix exec ... --` in front. If the socket's folder is not there yet the
unit does not start: do the allow-and-wait step first.

## Move a service off its token

1. `phoenix machine allow nas --socket app --as <its identity>`, and wait for `ok`.
2. Give it the socket as above, and take `PHOENIX_TOKEN` out of its settings.
3. Check that it runs: `phoenix audit -a <its identity>` shows its reads with the
   machine as host and `attested=yes`.
4. `phoenix agent remove-token <its identity>`: its sessions, approvals and SSH
   logins end. **What a human answered with Always stays,** and so does its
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
| `Phoenix doesn't recognize this caller.` `NOT_RECOGNIZED` | The socket is not allowed (any more): `phoenix machine allow`. Find the `ref` in the audit log |
| `This machine's Phoenix service is not set up for this.` `NOT_SET_UP` | Not enrolled, not confirmed, removed, used from a new address, the identity was deleted or made again, or the local service is switched off on the dashboard's Settings page (`LOCAL_SERVICE_OFF`). `phoenix-local status` and its journal on the machine, and the `ref` in the audit log, say which |
| `That isn't available through the local Phoenix service yet.` `OPERATION_NOT_AVAILABLE` | Use `phoenix exec`, or a token |
| `` `phoenix get` is not available through the local Phoenix service yet.`` Exit 2 | The same, said before anything is sent |
| `The Phoenix server can't be reached from this machine.` `SERVER_UNREACHABLE` | The server is down, or its certificate changed |
| `No answer from the Phoenix server.` `NO_ANSWER` | No usable answer from the server, or the service itself stopped in the middle or fell silent. The client tried again if the wait allowed it. `journalctl -u phoenix-local` says which |
| `The local Phoenix service is busy.` `BUSY` | More than 16 requests at once on the machine, or 8 from one user number |
| `REQUEST_REFUSED` | Something other than `phoenix` talks to the socket; the text names the rule |
| `phoenix-local status`: `its folder is ..., not a folder owned by phoenix-local` | A container was started before its socket existed. Stop it, remove the folder as root, `systemctl reload phoenix-local` |
| `a unit with ... BindReadOnlyPaths` does not start | Its socket is not there yet: allow it and wait for `ok` |
| `enroll` says the group must have no members | Take that login out of the group `phoenix-local` |
| The log says `using the staged enrolment` | `phoenix-local enroll --finish` |

The server's codes are in [denial codes](denial-codes.md#machines-and-their-sockets).

## Not supported yet

- Rootless Docker and Podman: they run as an ordinary login, which cannot enter
  the closed folder. Use a token.
- A process on the host with no unit and no container. Use a token.
- Apps that need a secret as a file.
- SELinux in enforcing mode (Fedora, RHEL): untested. A container needs the right
  label to use a socket from a folder of the host.
- AppArmor: Docker's default profile allowed it where it was tried; other profiles
  are unverified.
- Docker with user-namespace remapping: expected to work, untested.
- macOS and Windows. Use a token there.
- Agents, MCP, reading one secret, listing, writing, access requests, SSH.
- Recognizing a caller by its login or its program. Only the socket counts.
