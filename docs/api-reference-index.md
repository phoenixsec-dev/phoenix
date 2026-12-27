# Phoenix API Reference Index

Base path: `/v1`  
Content type: JSON  
Auth: bearer token or session token (`phxs_`).

This index is a concise map of currently implemented endpoints in `internal/api/api.go`.

## Health and status

| Method | Path | Purpose |
|---|---|---|
| GET | `/v1/health` | Basic server health + secret count ([hidden secrets](policy-and-attestation.md#hidden-secrets) are not counted, here and in the status) |
| GET | `/v1/status` | Status summary for `list` on exactly `status`, or admin there (uptime, policy summary, audit snapshot). `settings` lists every feature: on or off, why, where that comes from, and whether the dashboard can switch it |

## Secrets

| Method | Path | Purpose |
|---|---|---|
| GET | `/v1/secrets/{path}` | Read secret by path |
| GET | `/v1/secrets/` or `/v1/secrets/{prefix}/` | List visible paths under prefix |
| GET | `/v1/metadata/` or `/v1/metadata/{prefix}/` | Visible secrets with description, tags, username, link, times, authors; `?tag=` filters. Never values |
| GET | `/v1/metadata/{path}` | Same for one secret (`phoenix info`). Never the value |
| PATCH | `/v1/metadata/{path}` | Change description, tags, username or link of an existing secret (`phoenix describe`). Never the value |
| PUT | `/v1/secrets/{path}` | Create/update secret with `value`, optional `username` and `url`. With use without seeing on, agents get `409` for an existing path unless the body includes `"overwrite":true` |
| POST | `/v1/secrets/{path}` | Create only, same body: `409` if the secret exists, which is left as it is. Needs `write`, not `read_value` |
| POST | `/v1/generate/{path}` | Make a random value and store it; the answer has the path, never the value. Body, all optional: `length`, `characters` (`safe`, `alnum`, `symbols`, `hex`), `overwrite` (else `409` if the secret exists), `description`, `tags`, `username`, `url`; any other field is refused. Needs `write` |
| DELETE | `/v1/secrets/{path}` | Delete secret |
| POST | `/v1/resolve` | Batch resolve `phoenix://` refs |
| POST | `/v1/resolve-approved` | The same, but only what a human approved for the calling agent (a matching grant or an exact Always); never its other access, never a session |
| POST | `/v1/resolve-look` | Show values a human approved a look at (a `look` grant), each once; nothing else, never a session |

Both list routes show a path to a caller with `list` permission on it, unless a
rule [hides](policy-and-attestation.md#hidden-secrets) it. Rules about reading
(`source_ip`, `require_sealed`) do not matter here. The path of a folder without
its slash answers 404 with how to list it.

`/v1/metadata` is audited as `list` and never returns the value. (With the 1Password backend, finding the paths
reads the vault's items, exactly as the list route does.) Each entry has `path`, `description` (may be
empty), `tags`, `created`, `updated`, `created_by` and `updated_by` (who wrote
the current value; on secrets last written before it existed it is the same as
`created_by`), plus `username` and `url` when the secret has them. Those two are
never in a value read (`GET /v1/secrets/{path}`). A server without the route answers a plain-text 404; the CLI
then lists bare paths. `PUT /v1/secrets/{path}` returns `has_description`
(true or false, never the text) to callers who may list the path, so the CLI
can nudge when it is false, and `changed`, the metadata fields the write set.

`PATCH /v1/metadata/{path}` takes a JSON object with any of `description`,
`tags` (array), `username` and `url`. A field left out keeps what is stored, an
empty one clears it; `PUT` treats `username` and `url` the same way. It needs
`write` on the path (and passes the path's attestation rule), answers `404` for
a secret that does not exist and `400` for an unknown field, and is audited as
`describe` with the changed field names. The reply is `{"status", "path",
"changed"}`: no metadata, because `write` does not include `list`.

`POST /v1/resolve` request fields:
- `refs` (required): list of reference strings
- `all_or_nothing` (optional): if any ref is refused, deliver none and spend no use
- `purpose` (optional): `exec`, `verify` or `openclaw` for values that are used and not
  shown; anything else, or none without `all_or_nothing`, asks to see them, which [use without
  seeing](use-without-seeing.md#for-clients-of-the-api) refuses to agents. It is in the audit line as `read_as`

A body that still sends `nonce` or `signature` (nonce challenges and signed
resolve were removed) gets `400` saying so.

## Audit

| Method | Path | Purpose |
|---|---|---|
| GET | `/v1/audit` | Query audit entries (`list` on exactly `audit`, or admin there). Filters: `since`, `agent` (also finds the identity's former names), `who`, `host`, `authority`, `would_refuse=true` (reads that [use without seeing](use-without-seeing.md#turning-it-on) would refuse), `limit`. Each entry has `who`, `host`, `authority` (empty when not known) and `attested`. `identity_filters: true` says the server knows those filters |

Query params:
- `since` (RFC3339)
- `agent`
- `limit`

## Agent and ACL management

| Method | Path | Purpose |
|---|---|---|
| POST | `/v1/agents` | Create or update agent + permissions, and optionally `who`, `authority`, `kind`, `formerly` (admin-only) |
| GET | `/v1/agents` | `agents`: names. `identities`: each with its `who`, `authority`, `kind`, `formerly` (admin-only) |
| PATCH | `/v1/agents/{name}/identity` | Set any of `who`, `authority`, `kind` (text; `""` clears) and `formerly` (list of names). Fields left out (or `null`) stay; any other field is refused. Token, permissions and sessions are not touched (admin-only) |
| DELETE | `/v1/agents/{name}` | Delete an agent (admin-only) |

`POST /v1/agents` body (use `?force=true` to update an existing agent):
- `name` (required)
- `token`, or `"no_token": true` for an identity no token logs in as (one of
  the two, not both; `no_token` does not go with `?force=true`)
- `permissions` (array of `{path, actions[]}`; validated server-side). Left out,
  a new agent gets `*:list` (names and descriptions, no values); `[]` or
  `null` gives it nothing. With `?force=true` on an existing agent, left out means `[]`. The
  reply's `permissions` is what the agent has now
- any of `who`, `authority`, `kind`, `formerly`

Any other field, here or in a rule, is refused with 400, so a misspelled
`permissions` never makes an identity with no rules.

With `?force=true`, the permissions part changes only as a live change would
(see [Permission changes](permission-changes.md)): 403 where it would need a
person or leave nobody able to change permissions. It drops rules from Always
answers, as before. A rule change it makes is logged and recorded for undo.

For names in `access_requests.approvers`, `POST /v1/agents` (including
`?force=true`), `DELETE /v1/agents/<name>`, and both `/v1/agent-tokens/`
operations refuse changes with 403. See [Protecting API approvers](access-requests.md#protecting-api-approvers).

A token another identity already has is refused with 409, here and in
`POST /v1/agent-tokens/set`: one token never logs in as two identities. An
`acl.json` that gives two identities one token does not load, at a start or a
`phoenix reload acl`; the error names them.

Deleting an agent, or updating it with a different token, ends its role sessions
(see [Session identity](session-identity.md#ended-with-the-agents-token)).

## Live permission and rule changes

Admin routes (no session tokens). Who may: `admin` on `agents` / `policy` applies
at once; `ask` there files the change for a person (202). Details:
[Permission changes](permission-changes.md).

| Method | Path | Purpose |
|---|---|---|
| GET | `/v1/agents/{name}/permissions` | `permissions` (rules a change works on) and `always` (from Always answers). Own always; others with admin or ask on `agents`. In another agent's rules, a path that names a hidden secret reads `(hidden)` without admin |
| POST | `/v1/agents/{name}/permissions` | `{"op": "add"\|"remove"\|"set", "permissions": [{path, actions}], "reason": "..."}`. For remove, no actions removes the rule on that path. 200 `applied` (with `change`) or `unchanged`; 202 `asked` (with `request`) |
| GET | `/v1/policy/rules` | `rules` and the `file` they are saved to (admin or ask on `policy`; rules that name hidden secrets only with admin; without it `partial` is true, whether or not any were left out) |
| POST | `/v1/policy/rules` | `{"op": "set", "path": "app/*", "rule": {"source_ip": [...], "require_sealed": true, "allow_unseal": false, "request_only": false, "hidden": false}}` `{"op": "add_source_ip", "path": "app/*", "rule": {"source_ip": ["192.0.2.44"]}}` (adds to the rule on exactly that path, keeps the rest; refused where the rule has no address limit), or `{"op": "remove", "path": ...}`. Same answers. Taking `request_only` off (remove, or set without it) always waits for a person (202); `request_only` on a path in `access_requests.deny_paths` is refused (400) |
| GET | `/v1/changes?n=50` | `changes` (applied, newest first) and `requests`, at most n of each. Each shows only with admin or ask on its own area (agents or policy); your own requests always |
| GET | `/v1/changes/requests/{id}` | One request (`chr_...`): `pending`, `approved` (with `change_id`), `denied`, `expired` or `failed` |
| POST | `/v1/changes/{id}/undo` | Undo `chg_...`. 409 names what changed the same thing since |
| POST | `/v1/reload` | `{"file": "acl"\|"policy"}`: load a hand-edited file after the start-up check |

Refusals: 409 for a hand edit not loaded yet (names `phoenix reload`), for a
subject that changed since, and for a server without a policy file; 400 for a
change the next start would refuse or that leaves nobody able to change
permissions.

## Key management

| Method | Path | Purpose |
|---|---|---|
| POST | `/v1/rotate-master` | Rotate master key (admin-only, file backend) |

## Policy checks

| Method | Path | Purpose |
|---|---|---|
| GET | `/v1/policy/check` | Query server-authoritative policy for a path |

Query params:
- `path` (required): secret path to check
- `check` (required): policy check to perform (currently only `allow_unseal`)

The normal response for authenticated callers, including sessions, is `200`.
`allow_unseal` is `true` only when the caller can read the path without
grants (its ACL, or a session's scope + action + ACL) **and** the
path's policy sets `allow_unseal`. Unreadable and request-only paths return
`{"allowed": false}`.

With the 1Password backend, a positive answer also requires the read's
source address and seal key checks and a unique listed path. Send the same
`X-Phoenix-Seal-Key` as on the read. A session bound to a key must present
that key. A failed vault lookup returns `503`.

Response:
```json
{ "path": "myapp/key", "check": "allow_unseal", "allowed": true }
```

## Session identity

| Method | Path | Purpose |
|---|---|---|
| POST | `/v1/session/mint` | Mint session token for a role |
| POST | `/v1/session/renew` | Renew current session token |
| GET | `/v1/sessions` | List active sessions |
| GET | `/v1/sessions/{id}` | Get session details |
| POST | `/v1/sessions/{id}/revoke` | Revoke a session |

`POST /v1/session/mint` body:
- `role` (required): role name to mint
- `seal_public_key` (optional): base64-encoded X25519 public key

`GET /v1/sessions` query params:
- `role` — filter by role name
- `agent` — filter by agent name (admin only)

Session-token callers see only their own session. Bearer callers see
sessions for their agent. Admins see all.

## Removed routes

These answer `410 Gone` with a one-line reason, so an old client learns what
happened instead of getting a bare 404:

| Method | Path | Was | Use instead |
|---|---|---|---|
| POST | `/v1/token/mint` | Short-lived tokens | `POST /v1/session/mint` |
| POST | `/v1/challenge` | Nonce challenge | `source_ip` policy |
| POST | `/v1/proxy` | Never built (always 501) | — |
| POST | `/v1/certs/issue`, `/v1/certs/revoke` | Client certificates (mTLS) | Bearer tokens over HTTPS |
| GET | `/v1/approvals` | Step-up approvals | `GET /v1/access-requests` |
| any | `/v1/approval/...` | Step-up approvals | `/v1/access-requests/{id}` |

## Sealed responses

When a request includes the `X-Phoenix-Seal-Key` header (base64-encoded
X25519 public key), secret-returning endpoints respond with `sealed_values`
instead of `values`. Each value is a sealed envelope encrypted to the
provided public key using NaCl box (X25519 + XSalsa20-Poly1305).

Affected endpoints:
- `GET /v1/secrets/{path}` — returns `sealed_value` instead of `value`
- `POST /v1/resolve` — returns `sealed_values` map instead of `values`

`POST /v1/resolve?dry_run=true` always returns plaintext `"ok"` status
values regardless of seal key presence.

All secret-returning responses include `Cache-Control: no-store`.

See [Sealed Responses](sealed-responses.md) for the full guide.

## Operator dashboard

The dashboard is served at `/dashboard/` and is **not** part of the `/v1/` API.
It uses cookie-based auth (not bearer tokens) and returns HTML (not JSON).

Dashboard routes are only registered when `dashboard.enabled` is `true` in
config. They do not appear in the API mux otherwise.

See [Dashboard](dashboard.md) for the full reference.

## Access requests and grants

See [Access Requests](access-requests.md). Agent side uses the agent's own
identity (sessions get `403 SESSION_CANNOT_REQUEST`); approve/deny need an
identity listed in `access_requests.approvers`. New requests can also send
a notification to `access_requests.notify_url` (no endpoint; see
[Notifications](access-requests.md#notifications)).

| Method | Path | Purpose |
|---|---|---|
| POST | `/v1/access-requests` | Ask for temporary `read_value` on exact paths |
| GET | `/v1/access-requests` | Own requests (approvers: all) |
| GET | `/v1/access-requests/{id}` | One request with `next_step` |
| POST | `/v1/access-requests/{id}/approve` | Approve, optionally narrowing paths / TTL (approvers) |
| POST | `/v1/access-requests/{id}/approve-limited` | The same with a use limit (approvers) |
| POST | `/v1/access-requests/{id}/deny` | Deny with optional note (approvers) |
| GET | `/v1/grants` | Own grants (approvers: all) |
| POST | `/v1/grants/{id}/revoke` | Revoke (owner or approver) |
| GET | `/v1/whoami` | Caller identity (`agent`, `who`, `host`, `authority`, `kind`, `formerly`, `attested`), ACL rules, grants, pending requests |

## SSH certificates

See [ssh-certificates.md](ssh-certificates.md).

| Method | Path | Purpose |
|---|---|---|
| POST | `/v1/ssh/request` | Same body as an `ssh_login` access request. Returns the active or pending request (200) or a new one (201), without spending a use. After revocation ask the person before adding `?ask_again=true`, including on retries while pending |
| POST | `/v1/ssh/sign/{request_id}` | Same body as sign, only the approval for this request can be used. Older servers lack the route. Never retry without the id |
| POST | `/v1/ssh/sign` | Sign `{"host","public_key"}` with an active `ssh_login` grant on `ssh/<host>`. Own identity only, never a session |
| GET | `/v1/ssh/ca` | The CA's public key. No login |
| GET | `/v1/ssh/machines` | Machines this server can sign logins for: `{"agent","enabled","machines":[{"name","approved_until"?}]}`. `approved_until` appears where the caller's own approval (same agent, token and IP) is active. Never addresses or users. Any signed-in caller, sessions included (they never see an approval). With `ssh_ca` off: `enabled: false`, empty list and a `note`, still 200. Audited as `ssh.list` |
| GET | `/v1/ssh/window/{host}/{grant}` | `{"open":true/false}`: whether this approval is active for this machine. Anything unknown or switched off is false. No login; machines ask at every login and for each open session |

## Common error shape

Most failures return:

```json
{ "error": "message" }
```

Common status codes: `400`, `401`, `403`, `404`, `405`, `500`, `501`.

## Structured denials

Access control, attestation and session failures return machine-readable
denial responses with a `code` and a `next_step`. `POST /v1/resolve` reports
per-ref failures in `error_codes`. Full contract and client rules:
[denial-codes.md](denial-codes.md).

```json
{
  "error": "access_denied",
  "code": "SCOPE_EXCEEDED",
  "detail": "path \"prod/key\" is outside session scope for role \"dev\"",
  "remediation": "request a session with a role that includes this namespace",
  "next_step": "remint_session"
}
```

Denial codes:

| Code | HTTP | Meaning |
|------|------|---------|
| `ACL_DENIED` | 403 | ACL does not allow the action on this path |
| `ATTESTATION_REQUIRED` | 403 | Path attestation policy not met |
| `SEALED_REQUIRED` | 403 | Path is only served sealed; use `phoenix exec --redact-output` |
| `SESSION_EXPIRED` | 401 | Session TTL elapsed |
| `SESSION_REVOKED` | 401 | Session was explicitly revoked |
| `SESSION_INVALID` | 401 | Token malformed, signature invalid, or session ended because its agent was deleted or the agent's token was replaced |
| `SCOPE_EXCEEDED` | 403 | Path outside role's namespace scope |
| `ACTION_DENIED` | 403 | Action not permitted by role |
| `BOOTSTRAP_FAILED` | 403 | Auth method not accepted for this role |
| `ROLE_NOT_FOUND` | 404 | Requested role does not exist |
| `SEAL_KEY_REQUIRED` | 403 | Role requires seal key at mint |
| `SEAL_KEY_MISMATCH` | 403 | Seal key doesn't match session binding |
| `SESSION_REQUIRED` | 400 | Operation requires a session token |
| `ADMIN_AUTH_REQUIRED` | 403 | Session tokens cannot perform this action |
