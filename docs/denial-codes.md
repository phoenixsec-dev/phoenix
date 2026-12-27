# Denial Codes

Every access denial from the Phoenix API carries a stable `code` and a
`next_step`. Clients (the CLI, `phoenix exec`, the MCP server, the OpenClaw and
Hermes plugins) use them to tell an agent what to do next without parsing free
text.

## Response shape

Single-secret endpoints (`GET`, `PUT`, `DELETE /v1/secrets/...`, session and
approval endpoints) return:

```json
{
  "error": "access_denied",
  "code": "ACL_DENIED",
  "detail": "read_value is not allowed on this path for your identity",
  "remediation": "ask the Phoenix operator to grant access",
  "next_step": "ask_user"
}
```

`remediation` is free text for humans reading the raw API. Phoenix clients do
not display it.

`POST /v1/resolve` returns `200` even when some refs fail. Each failed ref
appears in `errors` (a human-readable string, unchanged from earlier releases)
and in `error_codes`:

```json
{
  "values": {"phoenix://test/ok": "..."},
  "errors": {"phoenix://other/hidden": "access denied: read_value permission required"},
  "error_codes": {"phoenix://other/hidden": {"code": "ACL_DENIED", "next_step": "ask_user"}}
}
```

A resolve body that still sends the removed `nonce` or `signature` fields
gets a single `400` saying nonce challenges and signed resolve were removed.

## Rules for clients

- `code` and `next_step` come from the closed lists below.
- **Treat any code or next step you do not recognize as `ask_user`.**
- Show your own text for each next step. Use the server's `next_step` only
  when both the code and the step are in the lists below; otherwise show the
  `ask_user` text.
- Do not display `remediation`.
- Treat `detail`, `error`, and resolve error-map keys as untrusted display
  text: strip control and Unicode format (bidi, zero-width) characters and cap
  the length. Drop a `code` that does not match `^[A-Z0-9_]{1,64}$`.
- `detail` never contains policy rules, other agents, or whether a secret
  exists. A policy denial names only the *kind* of rule and, for an address
  rule, the caller's own address, never the allowed ones. The full policy
  error is recorded in the audit log (metadata key `denial.detail`, capped at
  512 bytes) but not returned to the caller.

### Which rule refused it

A policy denial (`ATTESTATION_REQUIRED`, `SEALED_REQUIRED`, and
`ADDRESS_NOT_ALLOWED` on a request) and its `/v1/resolve` `error_codes` entry
carry these fields (the resolve `errors` string stays `attestation required`). Build your own words from them; check each part before you
show it.

| Field | When | Meaning |
|---|---|---|
| `rule` | always | `source_address` (only certain machine addresses may read the path), `sealed_only` (only sealed delivery), or `attestation` (any other) |
| `your_address` | always | The address the server saw the caller come from |
| `rule_pattern` | `source_address`, caller with `admin` or `ask` on `policy` | The rule's path pattern. Left out with only `ask` when the rule names a [hidden](policy-and-attestation.md#hidden-secrets) secret |
| `rule_change` | as `rule_pattern` | `at_once` or `ask`: whether a rule change by this caller applies now or waits for a person |

With `rule_pattern`, the phoenix CLI and MCP server suggest
`phoenix policy add-source-ip '<pattern>' <your_address> --reason "why"`
(MCP: `phoenix_policy_rule` `op=add_source_ip`), which adds that one address and
keeps the rest of the rule. The pattern is quoted as one shell argument, on a line
of its own. No command is given when the pattern starts with a dash or is one
the live change route would refuse (a space, a control or invisible character,
too long: a rule written into the policy file by hand); an operator changes
that rule in the file.

### USE_OR_ASK

The server has [use without seeing](use-without-seeing.md) on and the identity
counts as an agent. It may use the secret (`phoenix exec`), but not be shown it. Two
fields, in the denial or in the ref's `error_codes` entry, say what else it can do:

| Field | Meaning |
|---|---|
| `look_requestable` | `true`: a human can be asked for one look (`phoenix request <path> --look`) |
| `look_approved` | `true`: a look is approved and not used yet. Fetch it at `POST /v1/resolve-look`; the CLI and MCP server do that by themselves |

Neither is there when asking is not possible from here (access requests off, a path
on the never-ask list).

## Next steps

| `next_step` | Meaning |
|---|---|
| `request_use` | Ask a human for temporary use of this path (`POST /v1/access-requests`, see [access-requests.md](access-requests.md)) with the agent's own identity, never a session |
| `wait` | A human decision is pending; poll again |
| `use_exec` | Use the value through `phoenix exec` (with `--redact-output` for agents), which requests and decrypts sealed values |
| `remint_session` | Mint a new session, or one whose role covers this path and action |
| `ask_user` | Only a human can fix this |
| `none` | Not an access problem; retrying or asking will not help |

### When `request_use` is advertised

`request_use` is only sent when request-use grants are enabled
(`access_requests.enabled`), the action is grantable (`read_value`)
and the path does not match `access_requests.deny_paths`. Otherwise the same
denial says `ask_user` (or its usual step for session codes). This applies to
`ACL_DENIED`, `REQUEST_ONLY`, `GRANT_EXPIRED`, and to `SCOPE_EXCEEDED` / `ACTION_DENIED` on
reads: a session denial on a requestable path says `request_use`, and the
request and the use then go through the agent's own identity. A single-secret
`GET` and `/v1/resolve` give the same next step for the same path. It also
applies to `SESSION_CANNOT_REQUEST` and to the `next_step` in access-request
status views, which always reflect the settings at the time you ask.

A single-secret `GET` that names a folder is not a denial: when the caller can
see secrets below the path and none at it, the answer is a plain 404 that says to
end the path with a slash. With 1Password every name without a slash gets that
answer.

Precedence (first failure wins): authentication, session scope / action, ACL
or grant, sealed requirement, attestation. A grant never waives attestation.

## Codes

### Data access (get, set, delete, resolve)

| Code | HTTP | `next_step` | When |
|---|---|---|---|
| `ACL_DENIED` | 403 | `request_use` if requestable, else `ask_user` | The identity's ACL does not allow the action on this path and no grant covers it. On a single-secret `GET` the detail adds that the secret is there when the caller can list it; for a missing or [hidden](policy-and-attestation.md#hidden-secrets) one, and always with the 1Password backend (a refused read never asks the vault), it does not |
| `REQUEST_ONLY` | 403 | `request_use` if requestable, else `ask_user` | A policy rule makes the secret request-only (`request_only`), so the identity's own permission does not read it and no grant covers it. Ask with `phoenix request`. See [request-only secrets](policy-and-attestation.md#request-only-secrets) |
| `USE_OR_ASK` | 403 | `use_exec` | Agents use secrets without seeing them on this server, and this read asked to be shown the value ([below](#use_or_ask)) |
| `GRANT_EXPIRED` | 403 | `request_use` if requestable, else `ask_user` | A grant for this path ran out of time, or of uses, in the last 24h |
| `GRANT_REVOKED` | 403 | `ask_user` | A human revoked the grant for this path in the last 24h |
| `SSH_GRANT_REQUIRED` | 403 | `request_use` | `POST /v1/ssh/sign` with no approval for this machine. See [SSH certificates](ssh-certificates.md) |
| `ATTESTATION_REQUIRED` | 403 | `ask_user` | The path's policy was not met; `rule` says which kind ([below](#which-rule-refused-it)). For an address rule the detail names the caller's address |
| `SEALED_REQUIRED` | 403 | `use_exec` | The path (policy `require_sealed`) or the grant (`sealed_only`) is only served sealed and no valid seal key was presented |
| `SCOPE_EXCEEDED` | 403 | `remint_session` (`request_use` on a requestable read) | Path outside the session role's namespaces |
| `ACTION_DENIED` | 403 | `remint_session` (`request_use` on a requestable read) | Action not permitted by the session role |
| `NOT_FOUND` | resolve only | `none` | Secret not found (resolve per-ref) |
| `INVALID_REF` | resolve only | `none` | Malformed reference or invalid path (resolve per-ref) |
| `INTERNAL_ERROR` | resolve only | `ask_user` | Server error for this ref |

### Sessions

| Code | HTTP | `next_step` | When |
|---|---|---|---|
| `SESSION_EXPIRED` | 401 | `remint_session` | Session TTL elapsed |
| `SESSION_INVALID` | 401 | `remint_session` | Token malformed, signature invalid, or session ended because its agent was deleted or the agent's token was replaced |
| `SESSION_REVOKED` | 401 | `ask_user` | Session was revoked |
| `SESSION_REQUIRED` | 400 | `none` | Operation requires a session token |
| `SEAL_KEY_MISMATCH` | 400/403 | `remint_session` | Seal key does not match the session binding |
| `SEAL_KEY_REQUIRED` | 400 | `ask_user` | Role requires a seal key at mint |
| `ROLE_NOT_FOUND` | 403/404 | `ask_user` | Requested role does not exist |
| `BOOTSTRAP_FAILED` | 403 | `ask_user` | Auth method not in the role's `bootstrap_trust`, or minting with a session token |
| `ADMIN_AUTH_REQUIRED` | 403 | `ask_user` | Session tokens cannot perform this action |

Approval-side validation codes returned to approvers (for example
`ROLE_CHANGED`) use `ask_user`.

### Machines and their sockets

Answers to a machine's key, to enrolment, and to the admin who manages
machines. All of them say `ask_user`, except `NOT_FOUND` (`none`) for a socket
that is not there. Refusals of a machine key also carry the
header `X-Phoenix-Denial-Origin: machine-gate`, and from the key check on a
`ref` that leads to the audit line (action `machine.auth`). A caller on a
socket never sees those: the [local service](local-service.md#when-something-is-wrong) answers it in its own words. It passes
through handler responses, including `IDENTITY_CHANGED` if the binding changed
after the gate let the request in.

| Code | HTTP | When |
|---|---|---|
| `SESSIONS_OFF` | 401 | Agent sessions are switched off on the dashboard's Settings page. The session is not revoked: it works again once they are on. Minting and renewing answer 501 meanwhile |
| `LOCAL_SERVICE_OFF` | 503 / 401 | The local service is switched off on the dashboard's Settings page. Every machine gets this until it is switched on again |
| `MACHINE_TLS_REQUIRED` | 400 | A machine key or enrolment sent without HTTPS. Nothing was looked up |
| `MACHINE_REQUEST_INVALID` | 400 | More than one credential, or a malformed body, name, address or code |
| `CALLER_FACTS_INVALID` | 400 | What the local service said about the caller is malformed |
| `MACHINE_UNKNOWN` | 401 | Wrong key, or the machine was removed or given a new key |
| `MACHINE_NOT_CONFIRMED` | 403 / 409 | The key is enrolled but no admin confirmed it yet. 409 when adding a rule to such a machine |
| `MACHINE_ADDRESS` | 403 | The key is not accepted from this address (`phoenix machine addresses`) |
| `NOT_RECOGNIZED` | 403 | The socket is not mapped to an identity on this machine, or no [rule](local-service.md#recognize-a-coding-agent) applies to a caller on the common socket |
| `CALLER_UNCLEAR` | 403 | A rule asks for something about the caller that cannot be told. The detail says what; it reaches the caller |
| `AGENT_IN_AGENT` | 403 | A known agent was started by another that is a different identity, or none. The detail names both; it reaches the caller |
| `IDENTITY_CHANGED` | 403 | The socket, machine enrolment or identity changed. Check `phoenix whoami`. An admin must repeat `phoenix machine allow` for a replaced identity, or for a rule `phoenix machine forget` and `recognize` |
| `OPERATION_NOT_AVAILABLE` | 403 | Not one of the operations a machine may ask for |
| `MACHINE_RATE_LIMITED` | 429 | Too many wrong machine keys or codes from this address. Separate from token logins |
| `ENROL_CODE_INVALID` | 403 | Wrong or expired enrolment code |
| `ENROL_CODE_USED` | 403 | The code was already redeemed with another key |
| `ENROL_FINGERPRINT_MISMATCH` | 403 | The confirmation string is not the waiting enrolment's |
| `ENROL_NOT_PENDING` | 409 | No enrolment with that confirmation string is waiting |
| `ENROL_ADDRESS_NEW` | 409 | The machine enrolled from a new address; confirm with `--new-address` to accept it |
| `MACHINE_EXISTS` | 409 | There is already a machine of that name |
| `MACHINE_ID_MISMATCH` | 409 | The name now belongs to a different machine |
| `MACHINE_NOT_FOUND`, `IDENTITY_NOT_FOUND` | 404 | No such machine, or no such identity |
| `RULE_INVALID` | 400 | A rule without a login, or with a program, folder or unit that is not one |
| `RULE_EXISTS` | 409 | The machine has a rule with exactly these conditions |
| `RULE_NOT_FOUND` | 404 | The machine has no rule with that id |
| `SAVE_FAILED` | 500 | The change could not be saved; nothing happened |

### Access requests and grants

Returned by `/v1/access-requests*` and `/v1/grants*` (see
[access-requests.md](access-requests.md)). Every `429` carries `Retry-After`
(seconds).

| Code | HTTP | `next_step` | When |
|---|---|---|---|
| `SESSION_CANNOT_REQUEST` | 403 | `request_use` if the request could succeed under the current settings, else `ask_user` | Sent with a `phxs_` session token; resend with the agent's own bearer token |
| `REQUESTS_DISABLED` | 501 | `ask_user` | The feature is off in the config or on the Settings page (or this server has no grant store) |
| `REQUESTS_DEGRADED` | 503 | `ask_user` | The grants file could not be saved or was quarantined |
| `NOT_REQUESTABLE` | 403 | `ask_user` | For a secret, a path matches `deny_paths` (the never-ask list). For an SSH login, logins are off, or the request does not name exactly one configured machine and nothing else. Also re-checked at approval |
| `ADDRESS_NOT_ALLOWED` | 403 | `ask_user` | A path's policy rule (`source_ip`) does not allow the address the request comes from, so no approval could make it work; nobody is asked. Also re-checked at approval, against the address that asked |
| `ALREADY_ALLOWED` | 409 | `none` | The ACL already allows every requested path |
| `SEAL_KEY_NOT_REGISTERED` | 400 | `ask_user` | `require_sealed` is on, the agent has no registered seal key and the request brought none |
| `SEAL_KEY_EXISTS` | 409 | `ask_user` | The request brings a key but the agent has a different one. A request never replaces a key; an admin can (`phoenix keypair generate <agent> --force`). Re-checked at approval |
| `SEAL_KEY_CONFLICT` | 409 | `ask_user` | The same token has a request waiting that brings a different key. It is noted on the card; when that could not be saved the detail says so, it is tried again every 30 seconds while that request waits, until a restart (the audit log has the attempt, unless it could not be written either) |
| `SEAL_KEY_NOT_SHOWN` | 409 | `none` | Approval refused: a yes would register a new key, and the answer did not say it was shown that key (`seal_public_key`) or, when another key was refused meanwhile, that (`other_key_seen`) |
| `ACTION_NOT_GRANTABLE` | 400 | `ask_user` | Only `read_value` can be requested |
| `INVALID_REQUEST` | 400 | `none` | Bad body, path (wildcards, control/bidi/zero-width characters, more than 10), reason or TTL |
| `TOO_MANY_PENDING` | 429 | `wait` | 3 pending per agent or 50 in total |
| `RATE_LIMITED` | 429 | `ask_user` | More than 10 requests created by this agent in the last hour |
| `REQUEST_COOLDOWN` | 429 | `ask_user` | A human denied one of these paths in the last 10 minutes |
| `APPROVER_REQUIRED` | 403 | `ask_user` | Approve/deny (or listing other agents) by an identity not in `access_requests.approvers`, or by a session |
| `SELF_APPROVAL` | 403 | `ask_user` | An agent tried to decide its own request |
| `WIDENING_NOT_ALLOWED` | 400 | `none` | Approval added a path or lengthened the TTL |
| `EMPTY_GRANT` | 400 | `none` | Approval removed every path |
| `NOT_PENDING` | 409 | `none` | The request was already decided (repeating the same decision returns the original result) |
| `GRANT_LIMIT` | 409 | `ask_user` | The agent already has 10 active grants; the request stays pending |
| `UNKNOWN_AGENT` | 403 | `ask_user` | The requesting agent is no longer in the ACL |
| `NOT_FOUND` | 404 | `none` | No such request or grant visible to this identity |
| `AUDIT_WRITE_FAILED` | 500 | `ask_user` | The audit log refused the "attempt" line; nothing changed |
| `STORE_WRITE_FAILED` | 500 | `ask_user` | The grants file could not be saved; nothing changed |
| `REVOKE_NOT_DURABLE` | 500 | `ask_user` | Revoked in memory (denies at once) but not saved; fix the disk, retry, or rotate the secret |
| `CREDENTIAL_CHANGED` | 409 | `ask_user` | The token, identity, machine enrolment, socket mapping or caller rule changed after the request |
| `ALWAYS_NOT_ALLOWED` | 400 | `none` | "Always" for a request that has none (an SSH login), or while Always is switched off on the Settings page |
| `ACL_WRITE_FAILED` | 500 | `ask_user` | The agent's access list could not be saved; nothing changed |
| `AGENT_DELETE_ACL_FAILED` | 500 | `ask_user` | Agent delete revoked the grants but could not remove the ACL entry |

## Compatibility

- Before this contract, ACL and attestation denials on single-secret endpoints
  returned only `{"error": "..."}` with free text. They now use the structured
  shape above; `error` is `"access_denied"`.
- Resolve `errors` strings are unchanged; `error_codes` is additive.
- `APPROVAL_REQUIRED`, `STEP_UP_REAPPROVAL_REQUIRED` and `ROLE_NOT_ALLOWED`
  were removed with step-up approvals; servers no longer send them. Clients
  that still know them do no harm.
- `ATTESTATION_FAILED` (session mint and renew) went with the role
  `attestation` list; servers no longer send it. Clients that still know it
  do no harm.
- The audit `reason` for attestation denials is still `attestation`.
- With request-use grants, `ACL_DENIED` (and session scope/action denials on
  reads) may now say `request_use` instead of `ask_user`. Servers with no
  `access_requests` block (every upgraded install) never send it.
