# Phoenix Public Roadmap

> This roadmap is directional and may change based on user feedback.
> It is not a contractual delivery commitment.

## Shipped (through v0.15)

- Encrypted secret storage (AES-256-GCM envelope encryption)
- Per-agent ACL with namespace isolation and glob matching
- Bearer token authentication
- Sealed responses (per-agent X25519 transport encryption)
- MCP server (stdio)
- `phoenix exec` with credential stripping
- Attestation policy engine (IP binding, sealed requirements)
- Session identity — role-based, short-lived session tokens with auto-renewal
- Access requests and grants — an agent asks, a human approves exact paths for a limited time
- Operator dashboard — browser-based secrets, approval, session, audit, and role management
- Go SDK with session support
- 1Password broker backend (read-only)
- Import from `.env` files and 1Password
- Emergency offline access (break-glass)
- Master key passphrase protection and rotation
- Internal CA for the HTTPS server certificate
- OpenClaw SecretRef exec provider (`phoenix openclaw-exec-provider`)
- Local service (`phoenix-local`): containers and services read secrets through a socket of their own, without a token

## Planned (Near-Term)

### Reference-Only Enforcement

Policy-driven controls to restrict plaintext-return paths per identity and path.
Operators will be able to deny `get` and `resolve` operations for selected
namespaces, pushing agents toward `phoenix exec` as the only consumption path.

See `docs/reference-only-enforcement-design.md` for the design RFC.

### Server Certificate SAN Management

CLI support for re-issuing the server TLS certificate with custom SANs
(LAN IPs, hostnames), simplifying multi-host deployment without external
certificate tooling.

### Local Service: More Callers

Agents through the [local service](local-service.md): reading one secret, listing,
writing, MCP and access requests, and recognizing a caller by its login.

### SDK Publishing

Python (`phoenix-secrets`) and TypeScript (`phoenix-secrets`) SDK packages
on PyPI and npm respectively.

## Exploring (Post-Launch)

These are under consideration and will be prioritized by real-world usage:

- Multi-user/team workflows with per-operator identity
- Rotation automation and lifecycle UX improvements
- Advanced policy simulation and dry-run tooling
- Additional secret backends (Bitwarden, AWS Secrets Manager)
- Enterprise deployment and distribution options

---

Last updated: 2026-06-14
