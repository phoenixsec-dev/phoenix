# Phoenix Secrets — Policy and Attestation

Phoenix evaluates policy per path, on top of the ACL. Different secrets can
require different proof. Every check is one the server can make itself:
where the request came from (`source_ip`) and how the value is delivered
(`require_sealed`).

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
`require_sealed` path reports FAIL.

## Related docs

- [Authentication](authentication.md)
- [Sealed Responses](sealed-responses.md)
- [Threat Model](threat-model.md)
- [API Reference Index](api-reference-index.md)
