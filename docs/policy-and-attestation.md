# Phoenix Secrets — Policy and Attestation

Phoenix evaluates policy per path, on top of the ACL. Different secrets can
require different proof. Every check is one the server can make itself:
where the request came from (`source_ip`), how the value is delivered
(`require_sealed`), and whether only an approved request may read it
(`request_only`).

## Example: graduated security

```json
{
  "attestation": {
    "dev/**": {},
    "staging/**": {
      "source_ip": ["192.0.2.0/24"]
    },
    "production/**": {
      "source_ip": ["192.0.2.10", "192.0.2.11"],
      "require_sealed": true
    }
  }
}
```

- `dev/**` — any valid credential works
- `staging/**` — must come from the expected network
- `production/**` — must come from one of two hosts, and is only delivered sealed

Add the policy file in server config:

```json
{
  "policy": {
    "path": "/data/phoenix/policy.json"
  }
}
```

Check it before restarting: `phoenix-server --check-config --config <config>`
loads the policy file too. `--init` makes an empty one and sets the path.

Once the server has a policy file, rules change without a restart:
`phoenix policy set <path> ...`, `phoenix policy remove <path>`, and
`phoenix reload policy` after a hand edit. See
[Permission changes](permission-changes.md).

## Request-only secrets

Some secrets are too powerful for any agent to hold standing access, such as a
cloud token that can make other tokens. `request_only` makes them readable only
through an [access request](access-requests.md) a person approves, Once or for a
time:

```json
{
  "attestation": {
    "cloud/root-token": { "request_only": true }
  }
}
```

The name says what it does: the only way an agent reads it is a request.

- **No standing read.** No identity's own permission reads the value, not
  `*:read_value` and not `*:admin`; nor do role sessions, a machine's local
  service, or an Always answer. They get `REQUEST_ONLY`, the same from `GET
  /v1/secrets`, resolve, `phoenix exec`, MCP and the SDKs. `next_step` is
  `request_use` where the caller can ask from where it is, else `ask_user` (a
  machine's local service, access requests off, or an address rule blocking it).
- **A grant reads it,** and still passes the rule's other checks
  (`source_ip`, `require_sealed`). A request is filed even though the ACL
  allows `read_value`. The request card says "Request-only" and offers no
  Always.
- **Everything else is unchanged.** `list` still shows the name and
  description, so an agent can find it and ask. `write` and `delete` follow the
  ACL, so an admin can rotate it. A person on the dashboard opens it as before
  (passkey tap, or the password fallback).
- **Any matching rule counts.** Unlike the other fields, where the most
  specific rule wins, `request_only` holds when *any* rule matching the path sets
  it. A narrower rule without it (say `cloud/root-token` with only `source_ip`
  under a request-only `cloud/**`) does not open the secret again.
- **On its own it hides nothing.** A rule that says only `request_only` is never
  the "most specific" rule for the address and sealing checks, so putting one on
  `cloud/root-token` keeps the `source_ip` or `require_sealed` of a wider
  `cloud/*` rule. A rule that has `request_only` and other limits is an ordinary
  rule for those limits.
- **A pattern that would match nothing is refused.** A hand-written
  `request_only` rule on a pattern such as `cloud/*/token` (a wildcard in the
  middle, which the rules read literally) fails to load.
- **Adding it is an ordinary change; taking it off always needs a person.**
  `phoenix policy set <path> --request-only` (or the MCP tool
  `phoenix_policy_rule` with `request_only: true`, or `POST /v1/policy/rules`)
  applies at once for `admin` on `policy`, and waits for a person for `ask` or
  when the Settings page sends every change to a person. Removing the rule, setting it without the flag,
  undoing the change that added it, or `phoenix reload policy` of a hand-edited
  file that drops it always waits for a person on the Requests page, whatever
  the agent's `policy` right, `self_widen` or the Settings page say. An identity
  with neither `admin` nor `ask` on `policy` is refused. A restart loads the file
  as it is: whoever can edit the file and restart the server is a person at the
  machine.
- **No dead ends.** A path that is request-only and also in
  `access_requests.deny_paths` could never be read by an agent. That pair is
  refused when the rule is set, when `phoenix reload policy` loads it, and when
  the server starts or `--check-config` runs, naming both patterns. If access
  requests are switched off, request-only secrets are readable only on the
  dashboard until they are on again.

Make an existing secret request-only on a running server:

```bash
phoenix policy set cloud/root-token --request-only --reason "too powerful to hold"
```

`policy set` replaces the whole rule on that exact pattern, so repeat any
`--source-ip` or `--require-sealed` it already has (`phoenix policy show
cloud/root-token` lists them).

## Removed policy fields

A policy file that still uses a removed field fails to load, with one line
per field. They went because the server could not actually check them:

| Field | Why it went |
|---|---|
| `process` (`uid`, `binary_hash`), `require_fresh_attestation`, `credential_ttl` | The server believed process details the caller claimed |
| `allowed_tools`, `deny_tools` | They matched `X-Phoenix-Tool`, a header the caller sets itself |
| `require_nonce`, `nonce_max_age`, `require_signed` | Only `phoenix resolve --signed` with a client certificate could pass; `nonce_max_age` was never enforced |
| `require_mtls`, `cert_fingerprint`, `deny_bearer` | Client certificates (mTLS) were removed |
| `time_window`, `time_zone` | Unused |

Use `source_ip` and `require_sealed` instead.

The old file format, a top-level `rules` list with `allowed_ips`, also fails
to load. Move each rule under `attestation`:
`{"rules":[{"path":"p/**","allowed_ips":["10.0.0.5"]}]}` becomes
`{"attestation":{"p/**":{"source_ip":["10.0.0.5"]}}}`.

## Sealed policy controls

Sealed responses add per-path controls such as:
- `require_sealed`
- `allow_unseal`

Use them when you want agents to receive encrypted responses by default and avoid
plaintext MCP/tool output except where explicitly allowed.

See [Sealed Responses](sealed-responses.md) for rollout details.

## When a rule refuses a read

The denial names the kind of rule (`source_address`, `sealed_only`) and, for an
address rule, the caller's own address, never the allowed ones. A caller that
may change rules (`admin` or `ask` on `policy`) is also told the command that
lets its address in:

```bash
phoenix policy add-source-ip 'production/*' 192.0.2.44 --reason "new build box"
```

It adds that address to the rule and keeps the rest; with `ask` a person
approves it on the Requests page. An access request can't get around an address
rule: see [access-requests.md](access-requests.md#machine-rules-win-over-requests).

## See and test policies from the CLI

```bash
# The rule in force on the server for a path (needs admin or ask on "policy")
phoenix policy show production/db-password

# The same from a policy file, offline
phoenix policy show production/db-password --file /data/phoenix/policy.json

# Dry-run an attestation check against a policy file
export PHOENIX_POLICY="/data/phoenix/policy.json"
phoenix policy test --agent deployer --ip 192.0.2.10 production/db-password
```

`phoenix policy test` is a local approximation helper: it evaluates `source_ip`
for the `--ip` you give. It does not present a seal key, so a
`require_sealed` path reports FAIL. Both commands say when a path is
request-only, and which rule makes it so.

## Related docs

- [Authentication](authentication.md)
- [Sealed Responses](sealed-responses.md)
- [Threat Model](threat-model.md)
- [API Reference Index](api-reference-index.md)
