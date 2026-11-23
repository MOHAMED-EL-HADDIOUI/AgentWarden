# AgentWarden Architecture (C4-lite)

## Context

```
+----------------+      scan      +---------------------+
|   Developer    | <------------> |  warden scan (CLI)  |
+----------------+                +---------------------+
                                         |
                                         v
                                +---------------------+
                                |   warden-core       |
                                | (parsers, rules)    |
                                +---------------------+
```

The platform has five actors: platform/security engineer, MCP server author, SRE/platform lead, compliance/OSS consumer, and the red-team harness.

## Containers

```
+----------------+      HTTPS     +----------------+      OPA      +----------------+
| GitHub Action  | <------------> |   warden-api   | <-----------> |    OPA (Rego)  |
+----------------+  (webhooks)   +----------------+               +----------------+
        |                               |
        | scan results                  | REST (root-level routes)
        v                               v
+----------------+              +----------------+      PG        +----------------+
|   Dashboard    | <-----------> |  Next.js web   | <-----------> |  PostgreSQL    |
+----------------+   (SSE/poll)  +----------------+               +----------------+
                                                                       |
                                                                   +---v---+
                                                                   | Redis |
                                                                   +-------+
```

## Components

- `warden-core` — Python library: config parsers (mcp.json, YAML manifests, lockfiles), finding schema, rule registry, registry clients (PyPI/npm) with offline mode.
- `warden-cli` — Click CLI: `scan`, `inventory`, `policy`, `redteam`, `audit`, `approvals`.
- `warden-gateway` — HTTP reverse proxy + STDIO sidecar, OPA policy evaluation per `tools/call`, egress allowlist, HITL approvals, redaction, hash-chained audit log.
- `warden-api` — FastAPI service: scans, inventory, policies/evaluate, approvals, audit, intel feed, GitHub webhooks.
- `warden-action` — GitHub Action wrapping the CLI; SARIF upload + in-place PR comment.
- `apps/web` — Next.js 15 dashboard (inventory, scans, approvals, audit, settings).
- `policies/` — Rego packs (owasp-mcp-top10, org-default).
- `attacks/` — red-team YAML attack suite.
- `fixtures/` — malicious + benign configs.
- `intel/` — threat-intel entries.

## Data flow (scan)

1. CLI loads `warden.yaml` (rules, fail-on threshold, ignore entries).
2. Parser discovers MCP server definitions across formats.
3. Each enabled rule runs; findings carry rule ID, severity, evidence (file/line/quote), OWASP mapping, remediation, fingerprint.
4. Output: table / JSON / SARIF 2.1.0. Exit 1 when findings ≥ fail_on threshold (default HIGH).
5. LLM analysis (flag `llm.enabled`) adds findings only, never removes; marked `source: llm`, severity-capped, evidence-verified, deduped. Provider calls are redacted, budgeted, and degrade to static-only on failure (see `docs/llm-analysis.md`).

## Security boundaries

- Scanner never executes scanned content (static + registry APIs only) — SR-2.
- Gateway default-deny for unknown tools (FR-31).
- Audit log append-only, hash-chained, DB role lacks UPDATE/DELETE (FR-34).
- Evidence rendered as text, sanitized against XSS (SR-1).
