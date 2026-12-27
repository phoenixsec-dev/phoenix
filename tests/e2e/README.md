# Phoenix end-to-end harness

The canonical Phoenix e2e suite. It runs only throwaway state, localhost-bound services, and synthetic values. Run the full matrix in an isolated test environment.

## Run

```bash
./tests/e2e/run-all.sh --list
./tests/e2e/run-all.sh --scenarios 01,13,17
./tests/e2e/run-all.sh --skip 09,12,26,31 --no-skips   # what CI's e2e job runs on every pull request
./tests/e2e/run-all.sh --format jsonl   # or: --format tap
```

CI (`.github/workflows/ci.yml`, job `e2e`) runs every scenario except 09 and 12,
which need an outside service, 26, which installs on the machine it runs on, and 31,
which job `e2e-install` runs as root on its throwaway runner, with the second half of 36. A new scenario file is picked up by itself.
`--no-skips` counts a skip as a failure.

The core suite needs Bash, Go, curl, Python 3, and jq. Set `GO_BIN` for a non-PATH Go executable, or `E2E_BIN_DIR` to use prebuilt binaries.

> Without `E2E_BIN_DIR` every scenario builds this checkout first (Go's cache makes that quick), into a folder only this checkout uses. Binaries in an `E2E_BIN_DIR` you set are used as they are: after a change, set `E2E_REBUILD=1` too, or scenarios silently test the old ones.

Scenario 09 additionally needs Docker Compose and `psql`; it chooses a per-run project and free localhost port. Scenario 12 is opt-in: it needs the `op` CLI, `OP_SERVICE_ACCOUNT_TOKEN`, and a read-only synthetic vault selected by `PHOENIX_E2E_OP_VAULT` (default `phoenix-test`). Manual `stack.sh` use can override `COMPOSE_PROJECT_NAME` and the `E2E_*_PORT` variables. Scenario 18 builds Git commit `21a6ca4` (v0.13.5) and the current checkout. Scenario 23 builds the newest published release tag that is not newer than `internal/version` (and is not this very tree); `./tests/e2e/scenario-23-upgrade-previous-release.sh <tag or commit>` (or `E2E_PREV_REF`) starts from another one, v0.22.0 or newer. Both need the git history and tags, so a shallow clone is not enough.

## Add a scenario

1. Add one executable `scenario-NN-name.sh`; do not edit a registry.
2. Source `lib.sh`, call `scenario_start`, and use a unique `init_scenario NN`.
3. Keep setup, assertions, and teardown in that file; shared mechanics belong in `lib.sh`.
4. Confirm discovery with `./run-all.sh --list`.
5. Confirm isolated execution with `./run-all.sh --scenarios NN --format jsonl`.

## Conventions for agents

- Exit `0` for pass, `77` for an explicit environmental skip, and nonzero for failure.
- Never use real secrets, production Phoenix, or production credentials. Values must be visibly synthetic.
- Bind listeners and fixture ports to localhost only.
- No prompts or manual approval steps; drive approval APIs programmatically.
- Every scenario must be repeatable and clean up its process, temporary state, and containers.
- Never print tokens or secret values, not even synthetic ones. Compare them with `assert_secret`, which names the check only.
- Machine consumers should use JSON Lines or TAP rather than scrape colored human logs.

## Inventory

| ID | Coverage | Status |
|---:|---|---|
| 01–04 | lifecycle, ACL isolation, attestation (`source_ip`, `require_sealed`), exec credential stripping (incl. `PHOENIX_MCP_TOKEN`, `PHOENIX_MASTER_PASSPHRASE`, `OP_SERVICE_ACCOUNT_TOKEN`) | implemented |
| 05 | rotation under load | implemented |
| 09–11 | PostgreSQL rotation, MCP stdio, zero-plaintext config | implemented |
| 12 | 1Password read-only backend: resolve, write rejection, missing item | implemented; opt-in, exits 77 when `OP_SERVICE_ACCOUNT_TOKEN` is unset |
| 13 | OpenClaw exec-provider protocol and edge cases | implemented |
| 14 | bearer-role, pre-minted session, HOME-unset bootstrap, invalid auth combinations | implemented |
| 15 | sanitized audit metadata and spoof resistance | implemented |
| 17 | sealed-response S1–S8 plus policy/keypair regressions | implemented |
| 18 | v0.13.5 → current in-place data/config/ACL/audit upgrade: the old config's removed settings are refused by name (startup and `--check-config`), then removed; `--reissue-cert` works with the CA paths moved into `https_listener` | implemented |
| 19 | secure transport: `https_listener` alongside HTTP, shared auth/ACL/source-IP/session/rate-limit/store behavior, dashboard cookies, fatal HTTPS misconfiguration, HTTPS bind-failure containment, plaintext warnings, removed `tls` block refused, `mcp-server --http` explains its removal | implemented; listeners stay on loopback; non-loopback warning uses an unbindable TEST-NET-1 address |
| 20 | Hermes caller metadata: capture, sanitization/cap, unlisted-header exclusion, ACL spoof resistance, tool headers (`X-Hermes-Tool` hint only, `X-Phoenix-Tool` ignored) | implemented |
| 21 | Request-use grants: ACL deny with `request_use`, request, human deny, cooldown (also after restart), narrowed API approval, sealed use via `phoenix exec`, plaintext refused, `allow_unseal` false, dashboard login + narrowed approve (CSRF enforced, reason escaped) + `phoenix exec --redact-output` (stdout/stderr redacted, exit code passed through, no `PHOENIX_TOKEN` in child) + dashboard revoke, Once (refused batch costs nothing, exact across restarts), Always (survives a restart, gone at once on Remove), CLI `request` / `pending` / `approve req_ --yes` / `request status`, revoke, restart keeps state, 1-minute expiry | implemented; takes ~65s (shortest legal grant is 1m) |
| 22 | Removed settings: config and policy with removed fields fail `phoenix-server --check-config` (exit 1, one line per field) and startup; clean files pass; removed API route answers 410; removed CLI command explains itself | implemented |
| 23 | Previous release → current → previous → current on the same files: secrets, descriptions, policy, agents, deleted agent, seal key, active/revoked/pending grants, role session, dashboard login; the previous release on the new files must work with everything there, or refuse and change nothing | implemented |
| 24 | Fresh install: `--init` (no config editing) ends with a dashboard login that approves an agent's request; the password is printed once and is not on disk; `--init --https` | implemented |
| 25 | Data directory on a really full tmpfs (no bytes, then no files): the server starts; reads, a grant, dashboard login, session mint and renew and a machine's socket work; secret writes, new agents, machines and sockets and token replacements that answer 500 give nothing; session and grant revokes hold, say they are not saved and are saved once there is room; a wrong master key and a missing store, access list or machines file are refused | implemented; needs a user namespace that may mount, or passwordless sudo; takes ~95s |
| 26 | Local service, the real install: root, systemd, real logins and folders | implemented; exits 77 unless root **and** `PHOENIX_E2E_ALLOW_ROOT=1`, and at the end when Docker is missing; only for a machine that can be thrown away, so not in CI |
| 27 | Local service as one login in a temporary folder: enrol, allow, every client command, refused operations, sealing, audit, rights, moving off a token, a new key, service and server down, flooding, a swapped identity, a removed machine, nothing secret in a log | implemented; needs Linux, else exits 77 |
| 28 | Local service with Docker: exec in a container, another socket out of reach, a child and a second container, `/proc` by user number, a restart of the service, a name used again, the Compose long and short forms, a folder made too early | implemented; needs Linux, Docker, Compose and a login that is not root, else exits 77 (without Compose after everything else ran); `PHOENIX_E2E_IMAGE` (default `alpine:3.21`) |
| 29 | First request brings the key: a fresh token asks, one tap approves and registers, the agent uses it with no admin command; read-only home, restart, second key, lost key, No, new token | implemented |
| 30 | Permissions and rules change without a restart: a live change used at once, undo (and undo twice refused), an asked change approved on the dashboard (form token enforced), self-widening waits for a person (also through `agent create --force`), a hand edit refused then loaded with `phoenix reload`, a rule saved to the policy file, the audit log with approver and no token, a restart keeping it all and undo after it | implemented |
| 31 | Single-machine install (`scripts/install-server.sh`): refused without a terminal; the previous release installed from a local release folder with a typed dashboard password; folders and files closed to an ordinary login, which cannot stop the service either; no token or password in the journal; `systemd-analyze security` 2.0 or less; restart, crash and HTTPS under the unit; an upgrade the new version's `--check-config` refuses changes nothing; the wall/label check for a plain, a `docker`-group and a passwordless-sudo login; upgrade to this build; a release whose server cannot start is rolled back (server, CLI, unit); a second run refused while one runs; `install.sh` leaves the service's server alone; the service cannot write `/tmp`, `/var/tmp`, `/etc/phoenix` or the programs; an install refused while something else answers on 9090, and an upgrade failing (not succeeding) while another program listens on `[::1]:9090`; `--uninstall` keeps the data and a new install uses it; `--purge` refused with a mount inside, then only after the typed confirmation, and refused with nothing installed; a first install of this build | implemented; exits 77 unless root **and** `PHOENIX_E2E_ALLOW_ROOT=1` with systemd running; needs port 9090 free, `script`, `flock` (util-linux), `ss` (iproute2) and `timeout`. CI job `e2e-install`. A real reboot is not part of it |
| 32 | Passkeys, server side: nothing changes before the first one; the first needs `phoenix-server --passkey-code` (only its hash on disk, made logged and pinged, wrong and used codes refused); a value then needs a tap tied to it (a tap used twice refused); the password fallback works, is audited as `password_fallback` and pinged; the Settings switch turns it off; a restart keeps it all. A software passkey (`fixtures/softpasskey`) stands in for the phone | implemented; another account's refusal to make a code is the unit test `TestWhoMayMakeAPasskeyCode` |
| 33 | Request-only secrets: adding `request_only` is live; `*:read_value` and `*:admin` refused with `REQUEST_ONLY` / `request_use` while other secrets read and the name lists; a request is filed although the ACL allows the read, the card says request-only with no Always; approved Once it reads once, then `GRANT_EXPIRED`; removal by `policy:admin` with live self-widening and a reload of a hand edit that drops it both wait for a person; request-only on a `deny_paths` path refused | implemented |
| 34 | Name discovery: an agent made without `--acl` lists names and descriptions and reads no value, one made with `--acl none` sees nothing; a `source_ip` rule leaves the name listed; `hidden` set live drops a secret from CLI and MCP lists and the count while a request for its exact path is filed and the dashboard shows it marked; a folder without its slash says how to list it | implemented |
| 35 | Use without seeing, as `--init` leaves it: an agent's `get`, `resolve`, `export` and raw API read answer `USE_OR_ASK` while `exec` works and the admin reads; a look approved on the dashboard shows the value once; `generate` prints only the path; switched off on the Settings page the agent reads again and `audit --would-refuse` names it | implemented |
| 36 | Recognizing a coding agent by program, login and folder. In a container without a network, the service and the part that looks at processes under logins of their own: two agents told apart, and refused: another login, a faked name, an agent inside another, `sudo` back to the same login, a replaced file, a fake in a private mount namespace and the same through `/proc/<pid>/root`, and an agent or root asking the privileged part. Then the real install with systemd: `doctor`, a rule by program and folder, a hardened unit by its name, the privileged part's permissions, off with a reason and back, the uninstall | implemented; the first half needs Docker (`PHOENIX_E2E_RECOGNIZE_IMAGE`, default `debian:12`), the second root **and** `PHOENIX_E2E_ALLOW_ROOT=1` with systemd on a machine that can be thrown away, and says so when it did not run |

Scenario 18 verifies that a session signed by the old server's random key is rejected after the upgrade, that the preserved role configuration can mint a new session, that the new session survives a restart (no token in `role-sessions.json`), and that the CLI replaces a dead cached role session once on its own.
