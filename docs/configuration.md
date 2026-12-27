# Phoenix Secrets — Configuration and Operations

## Configuration reference

The server reads a JSON config file. `config.example.json` is a starter template.
It is the one named with `--config`, else with `PHOENIX_CONFIG`, else
`/data/config.json`. A named file must exist, or the server refuses to start.
A [single-machine install](single-machine.md) uses `/etc/phoenix/config.json`
and keeps the data in `/var/lib/phoenix` (see [Single-machine
install](#single-machine-install)). The defaults below are the Docker paths;
`--init <dir>` writes `<dir>/...` instead.
The example binds to loopback (`127.0.0.1`), where plaintext HTTP is the safe,
supported default. `server.listen` always serves plain HTTP; anything that
crosses a wire uses the HTTPS endpoint, `https_listener`. The server starts
either way, but logs a prominent `INSECURE TRANSPORT` warning when
`server.listen` is a non-loopback address, because bearer tokens and secret
values would cross the network in cleartext.

Check a config file without starting the server (see
[Checking a config](#checking-a-config-and-removed-settings)):

```bash
phoenix-server --check-config --config /data/config.json
```

| Field | Description | Default |
|-------|-------------|---------|
| `server.listen` | Plain HTTP bind address; keep it on loopback | `127.0.0.1:9090` |
| `https_listener.enabled` | Serve HTTPS (the only way to turn it on) | `false` |
| `https_listener.listen` | HTTPS bind address; required when enabled | `--init`: `0.0.0.0:9443` |
| `https_listener.cert` | Server certificate; required when enabled | `--init`: `<dir>/server.crt` |
| `https_listener.key` | Server private key; required when enabled | `--init`: `<dir>/server.key` |
| `https_listener.ca_cert` | Internal CA certificate; used only by `--reissue-cert` | `--init`: `<dir>/ca.crt` |
| `https_listener.ca_key` | Internal CA key; used only by `--reissue-cert` | `--init`: `<dir>/ca.key` |
| `store.path` | Encrypted store file | `/data/store.json` |
| `store.master_key` | Master key file | `/data/master.key` |
| `store.backend` | Secret backend (`file` or `1password`) | `file` |
| `acl.path` | ACL definition file | `/data/acl.json` |
| `audit.path` | Audit log file | `/data/audit.log` |
| `audit.rotate_mb` | Rotate the audit log at this size; archives are kept forever. Negative = never rotate. See [Audit log rotation](#audit-log-rotation) | `50` |
| `auth.bearer.enabled` | Bearer token auth; must stay `true` (it is the only way to log in) | `true` |
| `policy.path` | Attestation policy file (optional). Rules in it can be changed live ([Permission changes](permission-changes.md)) | `--init`: `<dir>/policy.json`; else — |
| `permission_changes.self_widen` | Whether an agent with `admin` on `agents` may give itself more at once (`"live"`) or a person approves that (`"ask"`). See [Permission changes](permission-changes.md) | `ask` |
| `agents.use_without_seeing` | Agents use secrets through `phoenix exec` and are not shown them. `true` here can't be switched off on the Settings page. See [Use without seeing](use-without-seeing.md) | `false`; the Settings page then decides, and `--init` switches it on there |
| `session.enabled` | Enable session identity | `false` |
| `session.ttl` | Default session lifetime | `1h` |
| `session.roles` | Named role definitions (see below) | — |
| `access_requests.*` | Request-use grants: agents ask a human for temporary use of exact secrets (see below) | block missing = off |
| `ssh_ca.*` | Short-lived SSH login certificates, approved through grants. See [SSH certificates](ssh-certificates.md) | block missing = off |
| `machines.path` | Records of machines that run the [local service](local-service.md): hashes of their keys and what their sockets are. Made by `--init`, or when the first machine is added | `machines.json` next to the ACL file |
| `onepassword.vault` | 1Password vault name | — |
| `onepassword.service_account_token_env` | Token env var name | `OP_SERVICE_ACCOUNT_TOKEN` |
| `onepassword.cache_ttl` | Runtime read/list cache duration | `60s` |

The rules that [recognize coding agents](local-service.md#recognize-a-coding-agent) are in
`caller-rules.json` in the same folder as the machine records. There is no setting
for it. Back it up with them. If it is missing, no agent is recognized and nothing else changes.

## Session identity

Session identity replaces static tokens with short-lived, role-scoped sessions.
See [Session Identity](session-identity.md) for the full guide.

```json
{
  "session": {
    "enabled": true,
    "ttl": "1h",
    "roles": {
      "dev": {
        "namespaces": ["dev/**", "staging/**"],
        "actions": ["list", "read_value"],
        "bootstrap_trust": ["bearer"]
      },
      "deploy": {
        "namespaces": ["prod/**"],
        "actions": ["list", "read_value"],
        "bootstrap_trust": ["bearer"],
        "require_seal_key": true,
        "max_ttl": "15m"
      }
    }
  }
}
```

Each role defines: `namespaces` (required), `bootstrap_trust` (required:
`bearer` and/or `local`; `["local"]` alone means loopback callers only),
`actions` (default: list + read_value), and optional `require_seal_key`
(sealed responses only) and `max_ttl`.

A role does not raise an agent above its own ACL. To give an agent temporary
access to more, approve an [access request](access-requests.md).

## Access requests

Agents that are denied a secret can ask a human for temporary use of exact
paths. Off when the block is missing (upgraded installs); on in
`config.example.json` and `--init`. Full guide, config reference and
troubleshooting: [Access Requests](access-requests.md).

```json
{
  "access_requests": {
    "enabled": true,
    "request_ttl": "1h",
    "default_grant_ttl": "1h",
    "max_grant_ttl": "8h",
    "grantable_actions": ["read_value"],
    "require_sealed": true,
    "bind_source_ip": true,
    "approvers": [],
    "deny_paths": ["phoenix/**"],
    "notify_url": "https://ntfy.example.net/phoenix-approvals",
    "notify_token_ref": "phoenix://phoenix/ntfy-token",
    "notify_include_paths": false,
    "notify_dashboard_url": "https://phoenix.example.net"
  }
}
```

The `notify_*` keys are optional. `notify_url` gets one POST per new request
(ntfy-style; agent, action, path count, request id, dashboard link; never the
reason), and one when a secret is shown or copied in the dashboard.
`notify_token_ref` names a secret in this Phoenix store that is sent
as a bearer token; never put the token itself in the config. The server
refuses to start if `notify_url` or `notify_dashboard_url` is not a plain
`http(s)://` URL or contains a `user:password@` part, or if
`notify_token_ref` is not a `phoenix://` reference.

## Dashboard

The operator dashboard provides a browser-based UI for approvals, sessions,
audit, and role inspection. All assets are embedded — no CDN or build step.

`phoenix-server --init` turns it on and sets its password. On an older install,
or to change the password, generate a hash (yourself, not through an agent):

```bash
phoenix-server --hash-password
# Enter dashboard password: ****
# Confirm dashboard password: ****
# $2a$10$...
```

Then put it in the config and restart:

```json
{
  "dashboard": {
    "enabled": true,
    "password_hash": "$2a$10$...",
    "session_ttl": "4h",
    "reveal": false,
    "notify_on_reveal": true
  }
}
```

| Field | Type | Description |
|-------|------|-------------|
| `dashboard.enabled` | `bool` | Enable the dashboard at `/dashboard/` |
| `dashboard.password_hash` | `string` | bcrypt hash of operator password (generate with `phoenix-server --hash-password`) |
| `dashboard.session_ttl` | `string` | Dashboard session lifetime (default `4h`) |
| `dashboard.trusted_proxies` | `[]string` | Reverse proxies (IPs or CIDRs) whose `X-Forwarded-For` the dashboard believes (default: none). Set it if the dashboard is behind a reverse proxy; see [Dashboard](dashboard.md#network-access-tls-reverse-proxy) |
| `dashboard.reveal` | `bool` | Let the dashboard show and copy secret values (default `false`). Finding, adding and editing work either way. Only this file can turn it on |
| `dashboard.web_push` | `bool` | Allow [device notifications](web-push.md) (default true, no devices enrolled). False disables setup and sending after restart. Protect `dashboard-push.json` beside the ACL |
| `dashboard.notify_on_reveal` | `bool` | Ping the owner when a value is shown or copied (default `true`). Goes to opted-in security devices and the configured webhook, also with access requests off. The audit line is always written |
| `dashboard.passkey_origin` | `string` | The https address the dashboard is opened at, such as `https://phoenix.example.com`. Turns on [passkeys](passkeys.md). Never an IP address; plain `http://` only on `localhost` |
| `dashboard.passkey_password_fallback` | `bool` | Let the password do what a passkey tap does, logged and pinged each time (default `true`). The Settings page can switch it off within this |
| `dashboard.settings_path` | `string` | Where the dashboard's Settings page saves what it switched off. Default `dashboard-settings.json` next to the ACL file. Needed only when two servers keep their ACL files in one folder |

The [Settings page](dashboard.md#settings-dashboardsettings) lists every feature and
can switch some of them off and on again, within what this file allows.

`password_hash` is required when the dashboard is enabled (`dashboard.pin`
was removed; a config that still sets it will not start).
The password is stored as a bcrypt hash — the plaintext never appears in config.
Validation rejects non-bcrypt values in `password_hash` to prevent accidental
plaintext storage.

The dashboard uses cookie-based auth with HMAC-signed tokens and CSRF protection.
Login attempts are rate-limited with exponential backoff (5 failures before lockout,
up to 60s delay, per source IP). Failed login attempts are logged to the audit trail.

**Transport security:** When a request arrives over HTTPS (`https_listener`)
or through a TLS reverse proxy (detected via `X-Forwarded-Proto: https`),
the session cookie is set with `Secure` flag automatically. For production use:

- Restrict to loopback access only (`server.listen: "127.0.0.1:9090"`), or
- Use the HTTPS endpoint (`"https_listener": {"enabled": true}`), or
- Run behind a TLS reverse proxy (e.g., Nginx Proxy Manager)

Do not expose the dashboard over plain HTTP on a network you do not control —
the server logs a loud startup warning if you do.

## One server per set of files

`phoenix-server` keeps its store, ACL, grants, sessions and machines in memory and
rewrites each file whole, so two servers on the same files would undo each
other's writes. At start it locks every file it rewrites (store, ACL, grants
file, sessions file, machines file, settings file, policy file, change record `changes.json`, audit log) through an empty `<file>.lock` next to it, and
refuses to start while another server holds one. Two servers may share an audit
log if both have a negative `rotate_mb`, and a master key if their stores are
separate. A shared key cannot be rotated (409) while both run: give the other
server its own copy of the key file first, because after a rotation the old key
is the only one that opens its store.
The lock ends with the process, however it ends; a leftover `.lock` file blocks
nothing. On a filesystem without locks the server starts and logs a `WARNING`.

**Leftover temp files.** Each file is saved by writing `<file>.tmp-<number>` and
renaming it into place. A server killed mid-write leaves that temp file behind.
Once it holds the locks, the server removes those next to the store, ACL, grants
file, sessions file, machines file, settings file, policy file, `changes.json` and the store's `.pre-rotate`
snapshot, and logs one line per file. Only exact names go (the number as
`os.CreateTemp` writes it) and only plain files: a folder or symlink with such a
name is someone else's and stays. It skips a folder while `--init` runs there.
A file the config names (any path in it, in use or not) is never removed, by
whatever name it is reached. One that cannot be removed is logged and left; the
start goes on. The config check also refuses a config that names a file
`<file>.tmp-<number>` where `<file>` is one the server writes (store and master key
with the file backend, ACL, audit log, grants, machines, settings, sessions while
on, the SSH CA key while on) or a backup it writes next to one (`.pre-rotate`,
`.emergency-key`, `.prev`, `.prev.new`). Paths for a feature that is off are not
checked, but are still never removed.

Temp files next to the master key (`master.key.tmp-*`, `master.key.prev.new.tmp-*`)
and `<store>.emergency-key.tmp-*` are never removed: one may hold the only copy of
a new key from a rotation that was cut off. The server logs a `WARNING` naming
each. Check what it holds before you delete it.

**Upgrading and going back:** only v0.25.0 and newer lock. An older server neither
makes nor checks a lock, so the two can run on the same files without an error and
undo each other's writes. The same goes for an older server's `rotate-master` or
`--protect-key`. Stop the old server before you start the new one on its files; to
roll back, stop the new one before you start the old one.

## A missing store, access list or machines file

Startup and `--check-config` require the access list at `acl.path`. With the
file backend they also require the store at `store.path`, even if the audit
log is empty or missing. Set `store.path` to the file itself. Both startup
and `--check-config` reject a directory there. A failed mount can hide both
the store and the audit log. Losing only the audit log does not prevent
startup. The 1Password backend needs no local secret store.

**If the store is missing**, leave the server stopped. Check the path in the
error and make sure the right volume is mounted. If the file was lost, restore
it from backup with the matching master key. Run `phoenix-server --check-config`
with your config before restarting. The check looks for the store without
opening it or creating files. Only startup checks that the key opens the store.

**For a new installation**, run `phoenix-server --init <new directory>` as usual.
It creates all three files. No marker or data conversion is needed to upgrade
or roll back. Before rolling back, verify the store is present. Older versions
may start empty if the audit history is also missing.

**To start empty on purpose**, first verify the mount and path. Before v0.25.0
the first secret created the store. An unused installation from that time or
a hand-written setup without a store looks just like a lost store with no
audit history. In either case Phoenix stops. Only if you intend to keep the
existing configuration and start with no secrets, create the missing file at
`store.path` as the server user, with mode `0600` and these contents. Never
overwrite an existing file.

```json
{"version":1,"secrets":{},"namespaces":{}}
```

**Machine records** still use the audit log and its archives. Before v0.26.0
`machines.json` was created with the first machine. If the file is missing,
a record of a successful machine change or a request through its socket
stops startup and fails `--check-config`. Without that history Phoenix cannot
tell a lost machines file from one that never existed. If the file appears
after Phoenix opened empty records, restart to load it. To start without
machines on purpose, create the missing file with `{"machines":{}}` in it.
This also avoids scanning the entire log and all archives at startup.

If the access list, store and machines file are all missing and required,
`--check-config` reports all three in one run.

## Audit log rotation

When `audit.log` passes `audit.rotate_mb` (default 50), Phoenix renames it to a
dated archive in the same directory and starts a new `audit.log`:

```text
audit.log                                  current file
audit-20261108T120000.000Z.log             newest archive, plain text
audit-20261101T093000.000Z.log.gz          older archives, gzipped
```

- **Nothing is ever deleted.** Removing old archives is your decision.
- **No line is lost.** The rename happens while writers wait, so every line is
  in exactly one file. The archive name is the UTC time of the rotation.
- **The newest archive stays plain** until the next rotation, so the dashboard
  and `GET /v1/audit` can read it backwards when the current file is too short.
  Older archives are gzipped in the background; the plain file is removed only
  after its `.gz` is complete. Read them with `zcat`.
- An existing log larger than the limit is rotated on the first write after
  upgrading.
- Set `"rotate_mb": -1` only if you rotate the file another way, and then
  only while Phoenix is stopped. Phoenix keeps its file open, and
  copy-and-truncate on a running server can lose a line written between the
  copy and the truncate.

Queries (dashboard Audit page, Overview, `GET /v1/audit`, `phoenix audit`)
read from the end of the log and stop once they have enough entries, so they
stay fast however large the log grows. They search only the current file and
the newest archive, and at most 64 MB per query. When that cut a search short
the dashboard says so and the API returns `"truncated": true`.

## 1Password runtime backend (broker mode, read-only)

Phoenix can broker access to secrets stored in 1Password:

```json
{
  "store": {
    "backend": "1password"
  },
  "onepassword": {
    "vault": "Engineering",
    "service_account_token_env": "OP_SERVICE_ACCOUNT_TOKEN",
    "cache_ttl": "60s"
  }
}
```

Behavior:
- `GET/resolve` go through Phoenix ACL + attestation + audit, then read from 1Password; `list` goes through ACL + [hidden](policy-and-attestation.md#hidden-secrets) + audit
- `set/delete` are blocked

Use exactly the path from `phoenix list --names` for references, access rules
and requests. For example, the field `API Key` on the item `My App` becomes
`phoenix://my-app/api-key`. Phoenix lowercases each part, changes spaces to
hyphens and keeps only `a-z`, digits, hyphens and underscores. It omits empty
names and paths shared by multiple fields. Rename the item or field in
1Password to give it a unique path, then check the rules for that path.

A cold read lists the vault once and fetches each item whose title can
match the path, usually one item. A full list fetches every eligible item.
The service account needs both list and item access. A batch shares the item
listing. Phoenix can cache names and requested values for `cache_ttl`. Set it
to `0s` to disable caching between requests. If a matching item cannot be
checked, Phoenix refuses the read or approval until it can verify the name.

## Transport security

Phoenix is LAN-scoped by design — internet/WAN exposure is out of scope and
unsupported (see [Threat Model](threat-model.md)). Within that envelope:

The default configuration starts the server on plain HTTP at `127.0.0.1:9090`.
This is safe for local-only use — loopback traffic never reaches a NIC, so the
server is not reachable from the network and TLS would add nothing.

The moment traffic crosses a wire, use HTTPS. There is one way to turn it
on: `https_listener`. `phoenix-server --init` generates an internal CA and a
server certificate and writes the block for you, switched off:

```json
{
  "server": { "listen": "127.0.0.1:9090" },
  "https_listener": {
    "enabled": true,
    "listen": "0.0.0.0:9443",
    "cert": "/data/server.crt",
    "key": "/data/server.key",
    "ca_cert": "/data/ca.crt",
    "ca_key": "/data/ca.key"
  }
}
```

Set `"enabled": true` and point clients at `https://<host>:9443` with
`PHOENIX_CA_CERT` set to `ca.crt`. Keep `server.listen` on loopback for local
tools and health checks. `ca_cert` and `ca_key` are only read by
`phoenix-server --reissue-cert`, which signs a new server certificate with
extra names (SANs). If that is cut off, the server finds the new pair at the
end of the key file, uses it and logs a warning: run `--reissue-cert` again.

If you bind `server.listen` to a non-loopback address, the server still
starts but logs a prominent `INSECURE TRANSPORT` warning: bearer tokens and
every secret value it returns would cross the network in cleartext.

| Deployment | Config | Result |
|-----------|--------|--------|
| Local only | Default (`127.0.0.1`, HTTPS off) | Plain HTTP on loopback — safe |
| LAN / remote | `127.0.0.1` + `https_listener.enabled: true` | HTTPS for the network, HTTP for local tools |
| Behind reverse proxy | `127.0.0.1`, proxy terminates TLS | Plain HTTP on loopback, TLS to clients |

Client certificates (mTLS) and the separate `tls` block were removed; see
[removed settings](#checking-a-config-and-removed-settings).

See [LAN Deployment](lan-deployment.md) for the full multi-host setup,
including re-issuing the server certificate with LAN IP/hostname SANs.

### How the HTTPS endpoint works

`https_listener` adds HTTPS while existing consumers keep their HTTP
address and configuration. Both endpoints use the same handler, secret store,
ACLs, policies, sessions, rate limiter, and audit logger. The additional listener
uses the direct client address for source-IP policy, just like the primary.
HTTP requests are not redirected.

When enabled, `listen`, `cert`, and `key` must all be set (`--init` writes
them).

The certificate must cover the hostname or IP selected clients use. For a
private CA, install its public trust certificate on those clients and set
`PHOENIX_CA_CERT` alongside their new HTTPS `PHOENIX_SERVER` URL. Verify the
certificate before sending credentials; do not disable certificate checks.
Other consumers need no configuration changes. HTTP remains unencrypted and
continues to produce the existing warning on non-loopback binds. Tokens retain
their existing permissions on both transports; there are no HTTPS-only tokens.

An omitted or disabled `https_listener` opens no additional socket. When it is
enabled, a configuration mistake stops startup, the same as any other config
error: a blank `listen`, `cert`, or `key`, or a certificate and key that cannot
be loaded. Phoenix exits with `invalid config: ...` instead of starting without
the HTTPS endpoint you asked for. Problems with the host rather than the config
(the address is in use or cannot be bound, or the listener stops accepting
connections) are logged as `Optional HTTPS listener ... primary endpoint
continues` and HTTP keeps serving. The primary reserves its port first, so an
overlapping optional address cannot take it. HTTPS never falls back to
plaintext.

The existing HTTP health check only checks HTTP. Monitor HTTPS separately with
certificate verification and expiry alerts. An optional HTTPS outage should not
cause a restart loop for working HTTP consumers. Certificates load at startup;
replacing a certificate requires a restart. Role sessions survive restarts (see
[Session identity](session-identity.md#restarts)).

For Docker, publish the HTTPS port. The shipped `docker-compose.yml` already maps
`127.0.0.1:9443:9443`, reachable from that host only. Drop the `127.0.0.1:` only
for a deliberate LAN deployment (see [LAN Deployment](lan-deployment.md)). The
server must bind a container-reachable address for a published port
(`0.0.0.0:9443`, as `--init` writes). The HTTP health check is unchanged.

To stop using the additional endpoint, restore the selected clients' previous
URLs and disable `https_listener.enabled`, then restart during a planned window.
Keep the original endpoint's settings and other consumers' configuration intact.

## Architecture summary

```text
+-----------+     phoenix://     +---------+     AES-256-GCM     +-------+
|  Agent /  | ---- resolve ----> | Phoenix | ---- envelope ----> | Store |
|   Tool    |  (token/session/   | Server  |    encryption       | (JSON)|
+-----------+  ACL/attestation)  +---------+                     +-------+
                                      |
                                      v
                                 +---------+
                                 | Audit   |
                                 | Log     |
                                 +---------+
```

Authentication flow:
- request
- session token (`phxs_`) or bearer token
- ACL authorization (plus session scope, then grants)
- attestation policy check
- secret access
- audit log write

## Single-machine install

`scripts/install-server.sh` (guide: [Single machine](single-machine.md)) runs
the server as the `phoenix` login under systemd:

| What | Where |
|---|---|
| Config | `/etc/phoenix/config.json`, `root:phoenix 0640`; the folder `root:phoenix 0750` |
| Data: master key, store, access list, grants, sessions, machines, audit log, CA and certificates | `/var/lib/phoenix`, `phoenix 0700` |
| Programs | `/usr/local/bin/phoenix-server`, `/usr/local/bin/phoenix` |
| Unit | `/etc/systemd/system/phoenix.service`: `phoenix-server --config /etc/phoenix/config.json` |
| Addresses | as `--init` writes them: HTTP `127.0.0.1:9090`, HTTPS `0.0.0.0:9443` (off) |

It makes them with `phoenix-server --init /var/lib/phoenix --config
/etc/phoenix/config.json`: given with `--init`, `--config` says where the new
config goes (default `<dir>/config.json`), and `--init` refuses if a file is
already there. The installer also sets `PHOENIX_INIT_SERVICE=phoenix`, so
`--init`'s closing lines say the service starts it instead of how to start a
server by hand. Change settings with `sudoedit /etc/phoenix/config.json` and
`sudo systemctl restart phoenix`; the server cannot change its own config. Its
logs are in the journal: `journalctl -u phoenix`.

## Docker

Docker images are published to Docker Hub as `phoenixsecdev/phoenix`
(`linux/amd64` and `linux/arm64`). Tags: `latest` (newest final release),
`X.Y.Z`, `vX.Y.Z`, and `X.Y`. The image runs as uid 1000 and keeps all
state in the `/data` volume.

```bash
# First run: initialize the volume with HTTPS on (prints the admin token and
# the dashboard password once)
docker run --rm -v phoenix-data:/data phoenixsecdev/phoenix --init /data --https

# Start the server; dashboard at https://127.0.0.1:9443/dashboard/
docker run -d --name phoenix -p 127.0.0.1:9443:9443 -v phoenix-data:/data \
  --restart unless-stopped phoenixsecdev/phoenix

# Use the CLI inside the container
export PHOENIX_TOKEN=<admin token>
docker exec -e PHOENIX_TOKEN phoenix phoenix status
```

The generated config listens on `127.0.0.1:9090` *inside the container*,
so a `-p 9090:9090` port mapping reaches nothing. To use Phoenix from the
host or other machines, publish the HTTPS port, 9443 (`--init --https` turned
it on; on an older install set `https_listener.enabled` to `true`): traffic
crosses the Docker bridge, which Phoenix treats as an untrusted network. How to
trust its `ca.crt` with `PHOENIX_CA_CERT` is in
[Quickstart: reaching the container from the host](quickstart.md#reaching-the-container-from-the-host).

The image healthcheck probes `/v1/health` over plain HTTP on the
container's loopback, which stays on when HTTPS is turned on.

The repo's `docker-compose.yml` builds the image from source and follows
the same flow (`docker compose run --rm phoenix --init /data --https`, then
`docker compose up -d`).

## Checking a config and removed settings

`phoenix-server --check-config` runs the checks startup runs on the config
file, the policy file it names, the HTTPS certificate and
[missing data files](#a-missing-store-access-list-or-machines-file), then exits. It
does not open the store or bind a port, so you can run it before deploying a
new version:

```bash
phoenix-server --check-config --config /data/config.json
# policy OK: /data/policy.json (21 rules)
# config OK: /data/config.json
```

Exit status is 0 when the config would start, 1 otherwise, with the reason.

`phoenix-server --print-listen --config <config>` prints `server.listen` as the
server reads it (its default when the field is left out) and exits. Scripts use
it instead of parsing the JSON themselves; `scripts/install-server.sh` does.

Settings that Phoenix no longer has are never silently ignored. If the
config, the policy file, or a role still uses one, startup (and
`--check-config`) stops with one line per field saying what was removed, why,
and what to use instead, for example:

```text
invalid config: config uses settings Phoenix no longer has (delete them to start):
  auth.mtls: removed. Why: client certificates (mTLS) were removed: .... Instead: use bearer tokens over https_listener; ....
  session.roles.ops.step_up: removed. Why: step-up approvals were folded into access requests. Instead: turn on access_requests; ....
```

Removed in this release (see `RELEASE_NOTES.md` for why each went):

| Where | Removed | Use instead |
|---|---|---|
| config | `tls` | `https_listener` |
| config | `auth.mtls` | bearer tokens over `https_listener`; move `ca_cert`/`ca_key` into `https_listener` to keep `--reissue-cert` |
| config | `attestation.token`, `attestation.nonce` | session roles; `source_ip` rules |
| config | `attestation.local_agent` | the [local service](local-service.md) on each machine |
| config | `onepassword.enabled` | `store.backend: "1password"` (the connector stays) |
| role | `step_up`, `step_up_ttl`, `elevates_acl`, `allowed_agents` | [access requests](access-requests.md) |
| config | `dashboard.pin` | `dashboard.password_hash` (`phoenix-server --hash-password`) |
| config | `dashboard.allow_multi_login` (v0.23.0) | nothing: several dashboard logins are always allowed (up to 5); delete the line |
| role | `bootstrap_trust` `"mtls"` / `"token"` | `"bearer"` / `"local"` |
| role | `attestation` list (`"source_ip"`, `"require_sealed"`, `"require_mtls"`, `"cert_fingerprint"`) | `bootstrap_trust: ["local"]` for loopback only; `require_seal_key: true` for sealed |
| policy | `rules` list with `allowed_ips` (old format) | `{"attestation": {"<path>": {"source_ip": [...]}}}` |
| ACL | action `read` | `list,read_value` (or just the one you need) |
| policy | `require_mtls`, `cert_fingerprint`, `deny_bearer`, `process`, `require_fresh_attestation`, `credential_ttl`, `allowed_tools`, `deny_tools`, `require_nonce`, `nonce_max_age`, `require_signed`, `time_window`, `time_zone` | `source_ip`, `require_sealed` |

Removed API routes (`/v1/token/mint`, `/v1/challenge`, `/v1/proxy`,
`/v1/certs/*`, `/v1/approvals`, `/v1/approval/...`) answer `410 Gone` with the
reason. Removed CLI commands and flags (`phoenix token`, `phoenix cert`,
`phoenix init`, `phoenix agent-sock`, `phoenix resolve --signed`,
`phoenix mcp-server --http`, `phoenix policy test --time`, `phoenix approve
apr_...`, `phoenix set -v`, `phoenix exec --output-env`, `phoenix
secret-provider openclaw`, `phoenix resolve --stdin-json`) and
`phoenix-server --init --passphrase` print a short explanation and exit 1.

## Related docs

- [Getting Started](getting-started.md)
- [Authentication](authentication.md)
- [Session Identity](session-identity.md)
- [Access Requests](access-requests.md)
- [Dashboard](dashboard.md) — operator UI deployment and security model
- [Key Management](key-management.md)
- [API Reference Index](api-reference-index.md)
