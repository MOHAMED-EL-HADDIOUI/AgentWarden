# AgentWarden

Security and policy platform for the MCP (Model Context Protocol) and AI-agent ecosystem.

**Scanner** + **GitHub Action** + **policy engine** + **runtime gateway** that audits MCP servers and agent configurations against the OWASP MCP Top 10, pins tool definitions against rug-pull attacks, and enforces per-tool runtime policy with human-in-the-loop approval and an immutable audit trail.

## Quickstart (5 minutes)

```bash
# 1. Clone
git clone https://github.com/wardensecurity/agentwarden.git
cd agentwarden

# 2. Start the dev stack (PostgreSQL, Redis, ClickHouse, OPA, API)
docker compose up -d

# 3. Install the CLI
pip install -e packages/warden-cli

# 4. Scan a project
warden scan ./my-mcp-project
```

## What it does

- `warden scan` — static analysis of MCP configs, agent configs, and server packages against the OWASP MCP Top 10.
- `warden redteam` — probes MCP servers with a curated attack suite.
- `warden gateway run` — HTTP proxy + STDIO sidecar with allowlists, egress control, HITL approvals, audit log.
- GitHub Action `wardensecurity/warden-scan@v0` — PR checks, SARIF upload, PR comments, rug-pull pinning.

See `docs/` for architecture, threat model, rule catalog, and quickstart guides.

## Repository layout

See the build prompt §6 — monorepo with `packages/` (Python: warden-core, warden-cli, warden-gateway, warden-api, warden-action), `apps/web/` (Next.js dashboard), `policies/` (Rego packs), `attacks/` (red-team suite), `fixtures/`, `intel/`, `prompts/`, `docs/`, `scripts/`.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security issues: see [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
