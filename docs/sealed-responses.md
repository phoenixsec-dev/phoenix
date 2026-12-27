# Sealed Responses

Sealed responses add end-to-end encryption between the Phoenix server and
individual agents. When sealed mode is enabled, secret values are encrypted
with NaCl box (X25519 + XSalsa20-Poly1305) to the requesting agent's public
key before leaving the server. Only the agent holding the corresponding
private key can decrypt.

## What sealed responses protect

- **Network observers** cannot read secret values, even with TLS terminated
  at a reverse proxy.
- **Shared-host agents** on the same machine each get values encrypted to
  their own key pair — one agent cannot read another's responses.
- **MCP tool output** contains opaque `PHOENIX_SEALED:...` tokens instead
  of plaintext, so values are not exposed in tool response text. Two things put a
  value there on purpose: `phoenix_unseal` where a rule has `allow_unseal`, and
  [a look](use-without-seeing.md#asking-for-a-look) a person approved.

## What sealed responses do NOT protect

- If an agent's seal private key is compromised, all sealed values sent to
  that key are compromised.
- Sealed mode does not protect against a compromised agent process — once
  decrypted, the agent holds plaintext in memory.
- Server-side encryption at rest is unchanged. Sealed responses are a
  transport-layer control, not a storage control.

---

## Where the key comes from

An agent that uses [access requests](access-requests.md) needs no setup: its
first request makes the pair on its machine and brings the public half, a yes
registers it, and the CLI then uses it by itself. Where it is kept and the rules
are under [The agent's key](access-requests.md#the-agents-key).

For anything else (MCP tools that return sealed tokens, the SDKs, agents that
never ask), or to replace a key, an admin makes the pair.

## Key pair generation

Generate an X25519 key pair per agent (admin token required):

```bash
phoenix keypair generate myagent
```

The CLI makes the key pair on your machine and registers only the public key
with the server (`POST /v1/keypair` with `agent_name` and `seal_public_key`).
The server never sees or returns the private key.

This writes one file:
- `myagent.seal.key` (private key, base64-encoded 32 bytes, mode `0600`),
  by default under `~/.config/phoenix/keys/`

The public key is printed to stdout for reference. It is not written to a
file.

Override the output file path:

```bash
phoenix keypair generate myagent -o /etc/phoenix/keys/myagent.seal.key
```

Run it on the machine where the agent will use the key, or copy the file
there over a secure channel.

### Rotation

Run `phoenix keypair generate <agent> --force` to replace the registered
public key, then reconfigure the agent. Old sealed responses
cannot be decrypted with the new key, but that is by design — sealed
responses are ephemeral transport encryption, not archival.

---

## Configuring sealed mode

### CLI

A key the agent's request brought is used without any setting. Otherwise set
`PHOENIX_SEAL_KEY` to the path of the agent's private key file:

```bash
export PHOENIX_SEAL_KEY="/etc/phoenix/keys/myagent.seal.key"
```

When set, `phoenix get`, `phoenix resolve`, and `phoenix exec` automatically:
1. Derive the public key from the private key.
2. Send the public key in the `X-Phoenix-Seal-Key` request header.
3. Receive sealed envelopes instead of plaintext values.
4. Decrypt locally before returning to the caller.

`set`, `generate`, `delete`, imports and `phoenix_generate` also send the public
key. Writes return no secret. Upgrade clients that write with key-bound role
sessions before upgrading the server. On all paths, a bound session requires
its matching key and the server checks any key you supply. If you change
identities, change `PHOENIX_SEAL_KEY` too, or unset it if the new identity
has no configured key.

### MCP server

```json
{
  "mcpServers": {
    "phoenix": {
      "command": "phoenix",
      "args": ["mcp-server"],
      "env": {
        "PHOENIX_SERVER": "https://phoenix:9443",
        "PHOENIX_CA_CERT": "/etc/phoenix/certs/ca.crt",
        "PHOENIX_TOKEN": "...",
        "PHOENIX_SEAL_KEY": "/etc/phoenix/keys/myagent.seal.key"
      }
    }
  }
}
```

When `PHOENIX_SEAL_KEY` is set in MCP mode:
- `phoenix_resolve` and `phoenix_get` return `PHOENIX_SEALED:<base64>`
  opaque tokens instead of plaintext. (Where [agents use secrets without seeing
  them](use-without-seeing.md) they refuse instead, and `phoenix_unseal` opens nothing.
  A look a person approved is shown as plaintext, whatever `allow_unseal` says.)
- `phoenix_unseal` is added to the tool list, allowing the agent to
  explicitly decrypt a sealed token when policy permits.

### SDKs

**Go:**
```go
client := phoenix.New("https://phoenix:9443", "token")
client.SetSealKey("/path/to/agent.seal.key")

// Transparent — returns plaintext after local decryption
val, err := client.Resolve("phoenix://myapp/api-key")
```

**Python:**

> `phoenix-secrets` is not yet published to PyPI. Use the source SDK
> at `sdk/python/` or the API directly for now.

```python
from phoenix_secrets import PhoenixClient

client = PhoenixClient(seal_key_path="/path/to/agent.seal.key")
# or: client = PhoenixClient()  # reads PHOENIX_SEAL_KEY from env

val = client.resolve("phoenix://myapp/api-key")
```

**TypeScript:**

> `phoenix-secrets` is not yet published to npm. Use the source SDK
> at `sdk/typescript/` or the API directly for now.

```javascript
const { PhoenixClient } = require("phoenix-secrets");

const client = new PhoenixClient({
  sealKeyPath: "/path/to/agent.seal.key",
});
const val = await client.resolve("phoenix://myapp/api-key");
```

All SDKs handle sealed responses transparently — callers see plaintext
values without code changes.

---

## Policy controls

### `require_sealed`

Force agents to use sealed mode for specific paths. Requests without a
valid `X-Phoenix-Seal-Key` header are denied:

```json
{
  "attestation": {
    "production/**": {
      "require_sealed": true
    }
  }
}
```

### `allow_unseal`

Control whether the MCP `phoenix_unseal` tool can decrypt sealed tokens
for a given path. When `false` (default), sealed tokens stay opaque to the
agent. To use the value, run the command through `phoenix exec` with a
`phoenix://` reference (not the token): exec resolves the path sealed and
decrypts it in its own process, then injects it into the child:
`phoenix exec --redact-output --env NAME=phoenix://<path> -- <command>`.

```json
{
  "attestation": {
    "production/**": {
      "require_sealed": true,
      "allow_unseal": false
    },
    "dev/**": {
      "allow_unseal": true
    }
  }
}
```

The `allow_unseal` check is server-authoritative — the MCP client queries
`GET /v1/policy/check?path=<path>&check=allow_unseal` before decrypting.
It is caller-aware: the answer is `true` only when the caller can read the
path through its ACL (or session scope) right now **and** the rule allows
unsealing. Access that comes only from a temporary grant
([Access Requests](access-requests.md)) never unseals, so an envelope cached
while a grant was active cannot be opened after it ends.

With 1Password, the server also checks the source address, any required
seal key and the exact listed path. The MCP client sends its seal public
key with the check. If Phoenix cannot verify the field, unsealing fails
even for a previously cached envelope.

---

## Wire format

When `X-Phoenix-Seal-Key` is present, the server returns `sealed_values`
instead of `values`:

```json
{
  "sealed_values": {
    "phoenix://myapp/api-key": {
      "version": 1,
      "algorithm": "x25519-xsalsa20-poly1305",
      "path": "myapp/api-key",
      "ref": "phoenix://myapp/api-key",
      "ephemeral_key": "<base64>",
      "nonce": "<base64>",
      "ciphertext": "<base64>"
    }
  }
}
```

Each envelope uses a fresh ephemeral key pair (forward secrecy). The
decrypted payload contains:

```json
{
  "path": "myapp/api-key",
  "ref": "phoenix://myapp/api-key",
  "value": "sk-live-abc123",
  "issued_at": "2026-03-08T12:00:00Z"
}
```

Inner `path` and `ref` fields are validated against the outer envelope to
prevent relabeling attacks.

### Dry-run behavior

`POST /v1/resolve?dry_run=true` always returns plaintext `values` with
`"ok"` status strings regardless of seal key presence. Dry-run never
returns sealed envelopes.

---

## MCP sealed token format

In MCP mode, sealed values are returned as opaque tokens (an approved look is not:
it is there to be seen):

```
PHOENIX_SEALED:eyJ2ZXJzaW9uIjoxLC...
```

The token is the base64-encoded JSON sealed envelope. This format is:
- Safe to store in environment variables
- Not parseable without the private key

`phoenix exec --env` does not accept these tokens; give it a `phoenix://`
reference and it fetches and decrypts the value itself.

---

## Migration from plaintext to sealed

1. Generate key pairs for each agent: `phoenix keypair generate <name>`
2. Set `PHOENIX_SEAL_KEY` in each agent's environment.
3. Test: `phoenix exec --env V=phoenix://test/secret -- true` should work unchanged.
4. Optionally add `require_sealed: true` to policy for sensitive paths.
5. Leave `allow_unseal` off (the default) where agents must not open sealed
   tokens in MCP. A person can still approve a look at such a path; `deny_paths` in
   `access_requests` rules that out too.
