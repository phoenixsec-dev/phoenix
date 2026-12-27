# Phoenix Secrets — Multi-Agent Setup

Running multiple AI agents on the same host, each with isolated access and
sealed key pairs so one agent cannot read another's secrets.

## Scenario

Two agents — `builder` and `deployer` — run on the same machine and share
a Phoenix server. Each should only see its own secrets, and secret values
should be encrypted per-agent even in transit.

## Setup

### 1. Create agents with scoped ACLs

```bash
# Each token goes to its agent's machine; delete the file here afterwards.
(umask 077; set -C; openssl rand -hex 32 > builder.token) &&
phoenix agent create builder --token-stdin \
  --acl "build/**:list,read_value" < builder.token

(umask 077; set -C; openssl rand -hex 32 > deployer.token) &&
phoenix agent create deployer --token-stdin \
  --acl "deploy/**:list,read_value;infra/**:list,read_value" < deployer.token
```

### 2. Generate sealed key pairs

Generate a key pair per agent so each gets encrypted responses only it can
decrypt. See [Sealed Responses](sealed-responses.md) for how this works.

```bash
phoenix keypair generate builder -o /etc/phoenix/keys/builder.seal.key
phoenix keypair generate deployer -o /etc/phoenix/keys/deployer.seal.key
```

### 3. Configure policy

```json
{
  "attestation": {
    "build/**": {
      "require_sealed": true,
      "allow_unseal": true
    },
    "deploy/**": {
      "require_sealed": true,
      "allow_unseal": false
    },
    "infra/**": {
      "require_sealed": true,
      "allow_unseal": false
    }
  }
}
```

- `build/**` allows MCP unseal (builder may need values in tool output)
- `deploy/**` and `infra/**` deny unseal — values can only be consumed via
  `phoenix exec`

See [Policy and Attestation](policy-and-attestation.md) for the full policy
reference.

### 4. Configure each agent's environment

**Builder (e.g., Claude Code):**

```bash
export PHOENIX_SERVER="https://phoenix:9443"
export PHOENIX_CA_CERT="/etc/phoenix/certs/ca.crt"
export PHOENIX_TOKEN="<builder-token>"
export PHOENIX_SEAL_KEY="/etc/phoenix/keys/builder.seal.key"
```

**Deployer (e.g., systemd service):**

```ini
Environment=PHOENIX_SERVER=https://phoenix:9443
Environment=PHOENIX_CA_CERT=/etc/phoenix/certs/ca.crt
Environment=PHOENIX_TOKEN=<deployer-token>
Environment=PHOENIX_SEAL_KEY=/etc/phoenix/keys/deployer.seal.key
```

(`https://` needs `https_listener` turned on; `--init` writes it with port 9443,
see [HTTPS](lan-deployment.md). `PHOENIX_CA_CERT` points at the Phoenix CA so the
internal certificate validates. On a single machine, `http://127.0.0.1:9090`
without a CA certificate is the expected setup.)

For MCP configuration, add the same env vars to the agent's MCP server
config. See [Integrations](integrations.md) for the config format.

Then paste the lines from [Teach your agents Phoenix](agents.md) into each agent's
instructions, and install the skill.

## What this gives you

- Each agent's responses are encrypted to its own key pair
- Agents on the same server cannot decrypt each other's sealed responses
- ACLs restrict which paths each agent can access at all
- `require_sealed` ensures no agent can fetch plaintext over the wire
- `allow_unseal` controls whether an agent may open sealed tokens in MCP (a person can
  also approve [one look](use-without-seeing.md#asking-for-a-look))

## Verification

```bash
# Sealed mode works — the value is decrypted locally and handed to the command
PHOENIX_SEAL_KEY=/etc/phoenix/keys/builder.seal.key \
  phoenix exec --env KEY=phoenix://build/api-key -- sh -c 'echo "${#KEY} characters"'

# Cross-agent access denied
PHOENIX_TOKEN=<deployer-token> phoenix exec --env KEY=phoenix://build/api-key -- true
# Expected: 403 denied
```

## Related docs

- [Sealed Responses](sealed-responses.md) — how sealed delivery works
- [Authentication](authentication.md) — bearer tokens and session roles
- [LAN Deployment](lan-deployment.md) — multi-host variant of this pattern
