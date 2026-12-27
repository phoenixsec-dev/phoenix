<p align="center">
  <img src="docs/branding/phoenix-v0-w-name-H-E-unique.svg" alt="Phoenix Secrets logo" width="420"/>
</p>

<p align="center">
  <strong>Context-safe secrets management for AI agents.</strong><br/>
  <em>Agents see references. Never raw values.</em>
</p>

[![CI](https://github.com/phoenixsec-dev/phoenix/actions/workflows/ci.yml/badge.svg)](https://github.com/phoenixsec-dev/phoenix/actions/workflows/ci.yml)

---

# Phoenix Secrets

Phoenix Secrets is a self-hosted secrets manager built for AI agent workflows.

Agents are taking on real work — running tools, installing skills from marketplaces, calling APIs with keys that cost real money. But the security story hasn't caught up. Frameworks like OpenClaw give agents serious capabilities while their credentials sit in plaintext environment variables and config files, readable by every skill and tool in the stack. Making agents smarter does not make them security-conscious. That gap is what Phoenix was built to close.

Phoenix introduces what we call **context-safe** secrets management: an agent can use a secret to do its job without the raw value ever appearing in prompts, tool responses, logs, or the model's context window. When a secret enters an LLM's context — through any of those paths — you are trusting the model provider's entire infrastructure with that value. You have no visibility into that chain of custody and no way to revoke it after the fact. No other secrets tool treats keeping values out of model context as a design goal.

Traditional managers like Vault and SOPS assume the consumer is a trusted process. Framework features like OpenClaw's SecretRef solve config hygiene — keeping values out of config files — but not out of model context. Phoenix is the security layer underneath.

**The OpenClaw problem:** OpenClaw came out of nowhere and changed the way the world thinks about using agents in their daily lives. But it also introduced significant security risks. Skills run with the same privileges as the agent — any skill, including ones downloaded from a marketplace, can read your environment variables and config files. If your API keys are in the environment, every skill you install has access to all of them. OpenClaw's own threat model calls this out as a critical open risk, and there is no sandboxing or credential isolation for skills today. Phoenix was built to close that gap — not just context-safety, but encrypted storage, per-agent access control, audit logging, and credential isolation that OpenClaw doesn't have on its own. See [Integrations](docs/integrations.md) for the full OpenClaw setup.

```bash
# Store a secret
phoenix set myapp/api-key -d "OpenAI API key"   # prompts for the value, input hidden

# Run a command with secrets injected — context-safe, no raw values in agent context
phoenix exec --env OPENAI_KEY=phoenix://myapp/api-key -- python app.py

# Resolve a reference directly (plaintext output for manual/debug use)
phoenix resolve phoenix://myapp/api-key
```

---

## Why Phoenix Secrets?

You know your setup is sketchy. Raw API keys in `.env` files, pasted into prompts, passed through scripts, scattered across agent configs. If you're running an agent framework like OpenClaw, every skill you install gets the same access to those credentials that your agent has — and the ecosystem is moving fast enough that nobody has stopped to fix that yet. Secret management shouldn't become a full-time job, but ignoring it isn't an option anymore either. Enterprise platforms like Vault are overkill for a team of five.

Phoenix is built for the people actually running agents today — self-hosted, homelab, small-team, and internal deployments where you want real controls without the overhead. No database, no cloud account, no external service required — and your agent can help you set the whole thing up:

- **Context-safe delivery** — secrets stay out of agent prompts, tool output, and logs
- **Encrypted storage** — AES-256-GCM envelope encryption with per-namespace keys
- **Per-agent access control** — each agent only reads the paths you allow; by default it sees names and descriptions, so it knows what to ask for
- **Sealed responses** — end-to-end encrypted delivery per agent, even on shared hosts
- **Attestation and policy** — per-path requirements like IP binding and sealed delivery
- **Audit trail** — every access, denial, and resolution attempt is logged (secret values are never written to the log)
- **Reference-first workflows** — `phoenix://` URIs replace raw values in configs and scripts
- **Exec credential stripping** — `phoenix exec` injects secrets and strips broker credentials from the child process
- **Works with existing setups** — `phoenix import` pulls from `.env` files in one command; 1Password users can migrate secrets or broker reads at runtime without moving anything
- **Agent-native integrations** — built-in MCP server for Claude Code / Claude Desktop, Python/Go/TypeScript SDKs, OpenClaw SecretRef exec provider and [openclaw-phoenix](https://github.com/phoenixsec-dev/openclaw-phoenix) runtime plugin, direct HTTP API
- **Emergency offline access** — break-glass secret retrieval directly from disk when the server is down

Two binaries (`phoenix` client + `phoenix-server`) and, for Linux machines that want it, `phoenix-local`. Single codebase, no external runtime dependencies.

**Sealed responses** mean one agent cannot read another agent's secrets, even on the same machine. The server encrypts each response to a specific agent's key pair, so intercepting the response is useless without the matching private key. In MCP mode, tool output contains opaque tokens instead of plaintext — the raw value stays out of the model's context unless a person approves a look at it, or a rule lets the agent open the token (`allow_unseal`). Under the hood this is X25519 key agreement with per-response encryption. See [Sealed Responses](docs/sealed-responses.md).

Because "just trust the model stack with your secrets" is not a serious security plan.

|  | `.env` files | OpenClaw SecretRef | Phoenix Secrets |
|---|---|---|---|
| Secrets out of config files | No | Yes | Yes |
| Secrets out of model context | No | No | Yes |
| Encrypted at rest | No | No | Yes (AES-256-GCM) |
| Per-agent access control | No | No | Yes |
| Identity attestation | No | No | Yes (IP binding + policy) |
| Runtime audit trail | No | No | Yes |
| Credential stripping | No | No | Yes |
| Key rotation | No | No | Yes |

---

## Quick Start

**Pick the setup first.** Agents, and the person setting this up: decide here.

| Where Phoenix runs | Install | |
|---|---|---|
| **The same machine as your agents** (Linux with systemd) | `scripts/install-server.sh` | **Recommended** |
| A separate machine | Binaries or Docker, steps 1–4 below | |

Why: your agents run as your login, so they can read whatever your login owns.
`install-server.sh` puts Phoenix's key and secrets under its own `phoenix` login,
which agents can't read: a wall, not a label. Docker on the same machine is not
that wall (whoever can use Docker can become root); on a separate machine it's fine.

### Same machine: install-server.sh

Run it yourself, in your own terminal, not through an agent:

```bash
sudo curl -fsSLo /root/install-server.sh https://raw.githubusercontent.com/phoenixsec-dev/phoenix/main/scripts/install-server.sh
sudo bash /root/install-server.sh
```

It goes to `/root` because it runs as root, where your agents can't change it. It
installs checked release binaries, asks you for the dashboard password, shows
the admin token once (save it in a password manager), and starts a hardened
`phoenix` service. Then it prints exactly what to do next: sign in to the
dashboard and store a first secret. Full guide, with upgrades, uninstalling and
your agents' tokens: [Single machine](docs/single-machine.md).

### Separate machine (or just trying it)

On the same machine as your agents, these steps leave Phoenix's files readable by
your agents: fine for a try-out, a label rather than a wall.

#### 1. Install

```bash
curl -fsSL https://raw.githubusercontent.com/phoenixsec-dev/phoenix/main/scripts/install.sh | sh

# Or build from source:
git clone https://github.com/phoenixsec-dev/phoenix.git && cd phoenix
go build -o bin/ ./cmd/...
```

#### 2. Initialize

```bash
phoenix-server --init ~/.phoenix
```

It asks for a dashboard password (Enter generates one and shows it) and whether
the dashboard may show secrets (Enter means no), and prints the admin token. What it prints is shown only once, so save it immediately. Run
it yourself, not through an agent.

#### 3. Start the server

```bash
phoenix-server --config ~/.phoenix/config.json
```

#### 4. Store and use a secret

In a second terminal:

```bash
export PHOENIX_SERVER=http://127.0.0.1:9090      # this server, whatever else is set
read -rs PHOENIX_TOKEN && export PHOENIX_TOKEN   # paste the admin token, then Enter

phoenix set myapp/api-key -d "API key"   # paste at the hidden prompt
phoenix exec --env API_KEY=phoenix://myapp/api-key -- sh -c 'echo "API_KEY has ${#API_KEY} characters"'
```

Answer agents' requests at `http://127.0.0.1:9090/dashboard/`, signed in with the
dashboard password.

### Then tell your agents

With either setup, an agent uses Phoenix only if it knows about it.
[Teach your agents Phoenix](docs/agents.md) has five lines to paste into any agent's
instructions, and the skill to install.

Prefer Docker? See [Quickstart](docs/quickstart.md) for the two-minute
Docker path (`docker run ... --init /data --https`, then `docker exec`).

> The default server config listens on `127.0.0.1:9090` over plain HTTP.
> That is the supported default — loopback traffic never touches the network.
> The moment other machines need access, set `"https_listener": {"enabled": true}`
> (one line; `--init` already wrote its certificate and `0.0.0.0:9443`) — see
> [LAN Deployment](docs/lan-deployment.md). The server warns loudly at
> startup if its plain HTTP address is ever bound to a non-loopback address.
>
> **Deployment envelope:** Phoenix is LAN-scoped by design. A single machine
> or a local network you operate is the supported territory; exposing Phoenix
> to the internet (port forwarding, public ingress) is out of scope and
> unsupported. See [Threat Model](docs/threat-model.md).

For the full first-run walkthrough, see [Getting Started](docs/getting-started.md).

---

## Documentation

| Topic | Guide |
|-------|-------|
| Phoenix on the same machine as your agents (recommended there) | [Single machine](docs/single-machine.md) |
| First secret in 2 minutes (binary or Docker) | [Quickstart](docs/quickstart.md) |
| First install and setup | [Getting Started](docs/getting-started.md) |
| CLI commands and workflows | [CLI Usage](docs/cli-usage.md) |
| Auth and identity | [Authentication](docs/authentication.md) |
| Session tokens and role-based access | [Session Identity](docs/session-identity.md) |
| Opt-in phone notifications | [Web Push](docs/web-push.md) |
| Operator dashboard (browser UI) | [Dashboard](docs/dashboard.md) |
| Per-path policy and attestation | [Policy and Attestation](docs/policy-and-attestation.md) |
| Changing permissions and rules without a restart | [Permission Changes](docs/permission-changes.md) |
| Tell your agents about Phoenix: snippet and skill | [Teach Your Agents](docs/agents.md) |
| Agents use secrets without seeing them | [Use Without Seeing](docs/use-without-seeing.md) |
| Sealed responses and multi-agent | [Sealed Responses](docs/sealed-responses.md) / [Multi-Agent Setup](docs/multi-agent-setup.md) |
| MCP, SDKs, OpenClaw, API | [Integrations](docs/integrations.md) |
| Key rotation and emergency access | [Key Management](docs/key-management.md) |
| Server config and Docker | [Configuration](docs/configuration.md) |
| LAN and multi-host deployment | [LAN Deployment](docs/lan-deployment.md) |
| Containers and services without a token | [Local service](docs/local-service.md) |
| Migrating from `.env` files | [Migration Guide](docs/migration-env-to-phoenix.md) |
| Threat model and security boundaries | [Threat Model](docs/threat-model.md) |
| API endpoint reference | [API Reference](docs/api-reference-index.md) |
| Admin token lifecycle | [Admin Token Lifecycle](docs/admin-token-lifecycle.md) |
| Roadmap | [Roadmap](docs/roadmap.md) |

---

## Security Model

**Phoenix helps with:**
- keeping secret values out of model context, prompts, and tool responses
- per-agent authorization and scoped access control
- sealed-response key pairs, so only the intended agent can open a value
- audit visibility for every read, deny, and resolution attempt
- safer multi-agent operation on shared hosts with separated identities

**Phoenix does not solve:**
- root/kernel compromise on the host
- malicious admins with direct file access
- every possible plaintext path without policy and deployment discipline

See the full [Threat Model](docs/threat-model.md).

---

## Development

```bash
go test ./... -count=1        # run all tests
go build -o bin/ ./cmd/...    # build the binaries
```

Direct dependencies include `golang.org/x/crypto`, `golang.org/x/term` and `github.com/SherClockHolmes/webpush-go`. See [Web Push licenses](docs/web-push-licenses.txt).

---

## License

MIT
