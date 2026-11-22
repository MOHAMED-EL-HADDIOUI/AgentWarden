# AgentWarden Quickstart — 5 minutes

> **Goal:** Scan a project for MCP security issues and get a SARIF-ready report.

## Prerequisites

- Python 3.12+
- Docker (optional, for the full API stack)

## 1. Install

```bash
git clone https://github.com/wardensecurity/agentwarden.git
cd agentwarden
pip install -e packages/warden-core -e packages/warden-cli -e packages/warden-api -e packages/warden-gateway
```

## 2. Scan

```bash
# Scan a local project's MCP configs
warden scan ./my-mcp-project

# JSON output
warden scan ./my-mcp-project --format json

# SARIF output (for GitHub code scanning)
warden scan ./my-mcp-project --format sarif --out warden.sarif

# Consume the threat-intel feed
warden scan ./my-mcp-project --intel-path intel/seed.jsonl

# Scan package references against registries + intel
warden packages exfil-mcp-client@1.0.0 --intel-path intel/seed.jsonl --offline
```

`warden scan` exits `1` when findings ≥ `fail_on` (default: HIGH), so it fails CI on real issues.

## 3. Red-team (CI-safe)

```bash
warden redteam --fixtures
```

Probes the 30-attack suite against fixture servers and fails CI if detection rate < 90%.

## 4. Policy (OPA)

```bash
warden policy evaluate ./my-mcp-project --pack policies/packs/owasp-mcp-top10
```

Returns `allow` / `deny` / `require_approval` with reasons.

## 5. Run the full stack (Docker)

```bash
docker compose up -d
```

This starts PostgreSQL, Redis, ClickHouse, OPA, the FastAPI API, the Next.js dashboard, and a demo gateway.

Then:

```bash
warden-api          # API on :8000
warden-gateway run --config packages/warden-gateway/config/gateway.yaml.example
```

## What you get

- **Scanner:** 31 rules across all 10 OWASP MCP Top 10 categories, table/json/sarif output
- **Policy engine:** Rego pack `owasp-mcp-top10@v2.0.0` + `warden policy test`
- **Red-team:** 30 attacks, 100% detection on fixtures (≥90% CI gate)
- **Threat intel:** 50+ cited indicators (MCPoison CVE-2025-54136 + documented PoCs)
- **Gateway:** HTTP proxy + STDIO sidecar, default-deny, egress allowlist, HITL approvals, hash-chained audit

## CI example

```yaml
- run: warden scan . --format sarif --out warden.sarif
- uses: github/codeql-action/upload-sarif@v3
  with: sarif_file: warden.sarif
```

Read the full build prompt: `agentwarden-build-prompt.md`. Docs: `docs/`.
