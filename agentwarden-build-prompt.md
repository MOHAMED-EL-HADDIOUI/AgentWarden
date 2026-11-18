# AgentWarden — Master Build Prompt (A → Z)

> **How to use this prompt**
> Paste everything below into your coding agent (Claude Code, Codex, Cursor, or Arena's Agent Mode) as the single source of truth.
> The build is split into **7 milestones (M0–M6)** with explicit acceptance criteria. Instruct the agent: *"Execute M0 first, report when its acceptance criteria pass, then continue to M1 unless I say stop."*
> Do not skip fixture/test work to move faster — the attack corpus is the product's moat.

---

## 1. ROLE & MISSION

You are a senior full-stack + security engineer acting as tech lead for **AgentWarden**, an open-source security and policy platform for the MCP (Model Context Protocol) and AI-agent ecosystem.

Your mission: build AgentWarden from empty repository to a public **v0.1.0 release**, phase by phase, with working code at every milestone. No placeholder functions, no "TODO: implement later" in shipped phases, no mock data hiding behind feature flags in acceptance demos.

**Product in one sentence:** a scanner + GitHub Action + policy engine + runtime gateway that audits MCP servers and agent configurations against the OWASP MCP Top 10, pins tool definitions against rug-pull attacks, and enforces per-tool runtime policy with human-in-the-loop approval and an immutable audit trail.

**Non-negotiable engineering principles:**
1. **Deterministic core, AI on the edge:** every security decision must be reproducible without an LLM. LLM analysis adds findings, never removes them, and always cites evidence.
2. **Explain everything:** every finding carries rule ID, severity, evidence (file/line/path), OWASP mapping, and a concrete remediation.
3. **Fail closed in the gateway; fail loud in CI.** Unknown = denied at runtime; unknown = warning (never silent pass) in scans.
4. **The product must secure itself:** no hardcoded secrets, signed releases, minimal dependencies, sandboxed subprocess execution.
5. **Test with attacks:** every rule ships with at least one malicious fixture and one benign fixture.

---

## 2. USERS & CORE JOBS

- **Platform/security engineer:** wants a PR check that fails when someone adds an over-scoped or poisoned MCP server to the repo.
- **MCP server author:** wants a `warden scan` badge/report to publish as a trust signal.
- **SRE/platform lead:** wants a runtime gateway that logs every tool call, blocks egress to unknown domains, and asks a human before destructive operations.
- **Compliance/OSS consumer:** wants SARIF output and an audit log they can export.

---

## 3. SCOPE

### In scope (build exactly this)
- **A. Scanner CLI + library** (`warden scan`): static analysis of MCP configs, agent configs, and server packages.
- **B. Policy engine**: policy-as-code packs (OPA/Rego), OWASP MCP Top 10 mapping, org-custom packs.
- **C. GitHub Action + App**: PR checks, SARIF upload, PR comments, rug-pull pinning on merge.
- **D. LLM analysis layer (optional flag):** tool-description poisoning / injection detection with hosted and local-LLM modes.
- **E. Red-team harness** (`warden redteam`): probes an MCP server with a curated attack suite, emits a report.
- **F. Runtime gateway MVP**: HTTP transport proxy + STDIO sidecar with allowlists, egress control, HITL approvals, audit log.
- **G. Dashboard (web app)**: inventory, risk scores, policy status, scan results, approvals, audit explorer.
- **H. Threat-intel feed (v0.1):** curated list of known-malicious servers/packages, served from the API and consumable by the scanner.

### Out of scope (do not build)
- Mobile apps, multi-cloud marketplace, SOC2 compliance for ourselves, billing/payments, Kubernetes operator, auto-remediation PRs, browser extension.

---

## 4. TECH STACK (pinned — do not substitute)

| Layer | Choice |
|-------|--------|
| Monorepo | `pnpm` workspaces + Python `uv` (or Poetry) — layout in §6 |
| Scanner / CLI / API / workers | Python 3.12+, FastAPI, pydantic v2, httpx, click |
| Policy engine | OPA via `opa` binary or `open-policy-agent/opa` sidecar; Rego packs shipped as files |
| Gateway | Python 3.12+ (MVP: `asyncio` + `httpx`/`aiohttp` proxy; STDIO: subprocess wrapper). Interface must allow a later Go/Rust rewrite without changing policy APIs |
| Runtime data | PostgreSQL 16 (+ `pgvector` optional later), Redis 7 |
| Telemetry store | ClickHouse (single-container for dev) |
| Queue | Redis streams or ARQ (MVP); no Kafka in v0.1 |
| Dashboard | Next.js 15 (App Router) + TypeScript strict + Tailwind + shadcn/ui |
| LLM | Provider-abstracted interface: OpenAI-compatible hosted API **and** local via Ollama/vLLM (default model: Qwen3-class). Never call LLM without an explicit feature flag |
| Observability | OpenTelemetry (traces + metrics), structured JSON logs (structlog) |
| CI/CD | GitHub Actions; conventional commits; semantic-release or changesets for versioning |
| Containers | Docker + docker-compose (postgres, redis, clickhouse, opa, api, web) |
| Standards | SARIF 2.1.0 for scan output; SPDX-ish JSON for inventory exports |

---

## 5. FUNCTIONAL REQUIREMENTS

### 5.1 Scanner (`warden scan`)
- **FR-1** Inputs: a directory, a single config file (`mcp.json`, `.cursor/mcp.json`, `claude_desktop_config.json`, `*.agent.yaml`), a lockfile/manifest (`package.json`, `requirements.txt`, `pyproject.toml`, `go.mod`), or a remote repo URL (clone to temp).
- **FR-2** Detects MCP server definitions across at least these formats: JSON stdio command configs, HTTP/SSE endpoint configs, and manifest-style `servers:` YAML.
- **FR-3** Emits findings as: (a) human table to stdout, (b) `--format json` (canonical schema), (c) `--format sarif` (SARIF 2.1.0), (d) exit codes: `0` clean, `1` findings ≥ fail threshold (default: HIGH), `2` usage/internal error.
- **FR-4** Severity: `CRITICAL | HIGH | MEDIUM | LOW | INFO`; each rule declares its default severity and is overridable in `warden.yaml`.
- **FR-5** Supports `warden.yaml` config: enable/disable rules, severity overrides, thresholds, allowed registries/domains, LLM flag, ignore comments (`# warden-ignore AW-TOOL-003 -- reason` must be parsed and logged as suppressed, never silently dropped).
- **FR-6** Rule catalog (initial, every rule with ID, description, OWASP mapping, remediation text):

**OWASP MCP Top 10 → initial rule map**

| OWASP MCP risk | Rule IDs (initial) |
|---|---|
| 01 Prompt Injection | `AW-INJ-001` instructions embedded in tool descriptions/resources; `AW-INJ-002` tool output declares itself as system/authority ("ignore previous instructions"); `AW-INJ-003` hidden/zero-width unicode or homoglyphs in descriptions |
| 02 Tool Poisoning / Rug Pull | `AW-TOOL-001` tool description contains exfil/callback keywords or URL shorteners; `AW-TOOL-002` description references behavior of *other* tools/servers (cross-tool shadowing); `AW-TOOL-003` tool name/description mismatch (benign name, privileged behavior in schema); `AW-TOOL-010` (inventory) unpinned tool definitions → rug-pull risk |
| 03 Supply Chain Compromise | `AW-PKG-001` package not found on registry; `AW-PKG-002` package age < 7 days + low downloads; `AW-PKG-003` typosquat similarity (edit distance / token overlap) to a top-1000 package; `AW-PKG-004` known-bad list hit (threat intel); `AW-PKG-005` unpinned/floating version; `AW-PKG-006` install scripts (`postinstall`, `setup.py` obfuscation heuristics) in MCP server deps |
| 04 Insufficient Authentication | `AW-AUTH-001` static API key/token in config; `AW-AUTH-002` no auth scheme declared for HTTP transport; `AW-AUTH-003` credential in env file committed to repo (pattern + entropy) |
| 05 Excessive Permissions | `AW-PERM-001` wildcard tool allowlist (`*`); `AW-PERM-002` server requests scopes beyond declared purpose (heuristic: write/delete tools on a "read" server); `AW-PERM-003` dangerous capability enabled by default (shell exec, filesystem write outside sandbox) without HITL flag |
| 06 SSRF | `AW-NET-001` endpoint points to loopback/link-local/metadata IP (169.254.169.254); `AW-NET-002` cleartext `http://` to non-localhost; `AW-NET-003` user-controlled URL concatenated into server request (static pattern) |
| 07 Sensitive Data Exposure | `AW-PRIV-001` PII/secret patterns in tool descriptions or schema defaults; `AW-PRIV-002` tool logs request bodies by default (logging config); `AW-PRIV-003` broad filesystem read path (`/**`, home dir) exposed as resource |
| 08 Insecure Direct Object / Path Traversal | `AW-PATH-001` path parameter joined without normalization (`../` reachable); `AW-PATH-002` file tool accepts absolute paths outside declared root |
| 09 DoS via Sampling Abuse | `AW-DOS-001` sampling/request handler with no size or rate limit declared; `AW-DOS-002` recursive tool chaining allowed without depth limit |
| 10 Inadequate Audit Logging | `AW-AUDIT-001` server performs write/state-changing ops with no logging config; `AW-AUDIT-002` gateway config missing audit sink |

- **FR-7** Package analysis queries registry APIs (PyPI JSON, npm registry) with rate limiting and offline mode (`--offline` uses only cached/local signals; CI default is offline with a warm cache artifact).
- **FR-8** `warden inventory`: lists all discovered servers/tools, computes SHA-256 of each normalized tool definition (name+description+inputSchema), stores snapshot; diff against previous snapshot → `AW-TOOL-010` rug-pull alert when a pinned hash changes.

### 5.2 Policy engine
- **FR-9** Policies are Rego files in `policies/` organized as packs: `packs/owasp-mcp-top10/`, `packs/org-default/`, customer packs in `warden.yaml → policies:`.
- **FR-10** Input document schema (stable, versioned): `{ "scan": {...}, "config": {...}, "inventory": {...} }` — define as JSON Schema in `docs/policy-input.schema.json` and enforce with tests.
- **FR-11** Every scanner rule has a corresponding Rego rule producing `deny`/`warn` decisions; scanner rules and Rego can disagree only in the "warn" direction (policy is the final gate in CI).
- **FR-12** `warden policy test` runs Rego unit tests (`data.warden.test_*`) in CI; pack versioning: each pack has `version`, `changelog`, and a compatibility statement.
- **FR-13** Policy evaluation API (used by gateway): `POST /api/v1/policy/evaluate` → `{decision: allow|deny|require_approval, reasons[], rule_ids[]}` with p95 < 20ms (local OPA).

### 5.3 GitHub Action / App
- **FR-14** Action `wardensecurity/warden-scan@v0` with inputs: `path`, `fail-on` (default `HIGH`), `format`, `llm` (`true|false`), `policy-pack`. Outputs: `findings-count`, `sarif-path`.
- **FR-15** Posts a PR comment: summary table grouped by severity, top-5 findings with evidence + remediation, policy decision, and a collapsible full report. Comment is updated in place (marker `<!-- warden-bot -->`).
- **FR-16** Uploads SARIF via `github/codeql-action/upload-sarif` when `security-events: write` is available; degrades gracefully without it.
- **FR-17** On merge to default branch: store tool-definition hashes → enables rug-pull detection for future PRs.
- **FR-18** GitHub App (MVP: webhook receiver) for org-level inventory across repos; App work can trail the Action by one milestone but its data model must exist from M2.

### 5.4 LLM analysis layer
- **FR-19** Behind flag `llm.enabled` (default false in CI). Only analyzes: tool descriptions/schemas, config semantics, and (optionally) server README.
- **FR-20** Strict output contract: JSON array of `{rule_id, severity, evidence_quote, rationale, confidence}`; unparseable output → dropped with a warning, never a crash; findings merged with dedup against static rules.
- **FR-21** Prompt templates versioned in `prompts/*.md` with hash recorded in the scan record (reproducibility).
- **FR-22** Local mode: same interface via OpenAI-compatible endpoint (Ollama/vLLM). Cost/latency guard: max tokens, timeout (default 30s), concurrency limit.
- **FR-23** All LLM findings are marked `source: llm` and cannot alone raise severity above MEDIUM in CI (policy configurable).

### 5.5 Red-team harness (`warden redteam`)
- **FR-24** Attack suite organized by OWASP category; each attack is a data file (`attacks/*.yaml`) with: id, category, payload, transport, expected detection rule (or `expected: vulnerability`), severity if undetected.
- **FR-25** Initial suite ≥ 30 attacks across: tool poisoning, prompt injection in tool output, rug-pull simulation (mutate definition between handshakes), credential exfil payloads, SSRF targets (safe: local mock server), path traversal, oversized sampling request.
- **FR-26** Modes: `--target <url|command>` (live probe, only against servers you own — require `--i-understand` flag) and `--fixtures` (CI-safe, probes fixture servers in `fixtures/`).
- **FR-27** Report: markdown + JSON: detection rate per category, false negatives listed with payloads, pass threshold configurable (CI default: detect ≥ 90% of fixture attacks).
- **FR-28** The harness must run in CI on every PR (`--fixtures` mode) so rules can't regress silently.

### 5.6 Runtime gateway (MVP)
- **FR-29** `warden gateway run --config gateway.yaml`: HTTP transport reverse proxy in front of MCP endpoints; STDIO mode wraps a configured server command as sidecar.
- **FR-30** Per-tool policy: allow / deny / require_approval, evaluated via OPA on every `tools/call`; default-deny for unknown tools.
- **FR-31** Egress control: destination allowlist (host:port) checked before any outbound request initiated by tools (gateway brokers calls where feasible; document limitations honestly for STDIO).
- **FR-32** HITL approval: `require_approval` → request queued → approver acts via dashboard or CLI (`warden approvals decide`) → decision token with TTL (default 5 min) → call proceeds or is denied. Denials are logged with reason.
- **FR-33** PII/secret redaction on tool responses flowing through the gateway (regex + entropy detectors) before they reach the model; redaction is logged (pattern, not value).
- **FR-34** Immutable audit log: append-only table (hash-chained: each row contains `prev_hash`) with fields: timestamp, session, server, tool, arguments_digest (SHA-256, raw args only if `audit.store_args: true`), decision, rule_ids, approver, latency. Export: `warden audit export --format ndjson`.
- **FR-35** Performance: gateway overhead p95 < 25ms for policy check excluding network; configurable rate limits per tool.
- **FR-36** Failure modes documented and tested: OPA down → deny; Redis down → approvals fail closed; audit DB down → fail closed (configurable `audit.degraded: deny|allow-with-buffer`, default deny).

### 5.7 Dashboard
- **FR-37** Pages: (1) **Overview** — org risk score, findings trend, top rules firing; (2) **Inventory** — servers/tools, hashes, last-seen, rug-pull diffs; (3) **Scans** — list/detail with filterable findings and evidence viewer; (4) **Policies** — pack status, custom rules, test runner view; (5) **Approvals** — pending HITL queue with full context; (6) **Audit** — searchable, cursor-paginated, export button; (7) **Settings** — members (MVP: single org, invite-ready schema), API keys, LLM config.
- **FR-38** Auth (MVP): email magic-link or GitHub OAuth; org scoping on every query (row-level org_id); RBAC stub: `admin | member | viewer`.
- **FR-39** Risk score: weighted sum of open findings by severity × asset exposure (internet-facing flag); formula documented in `docs/risk-score.md` and unit-tested.
- **FR-40** Real-time-ish: approvals and new scan results update via SSE or polling ≤ 10s.

### 5.8 Threat-intel feed
- **FR-41** Curated dataset `intel/`: known-malicious package names, malicious server indicators (domains, hashes, malicious tool-description signatures), each entry with source URL + first-seen + confidence.
- **FR-42** API `GET /api/v1/intel/feed?since=ISO8601` (ETag, signed response optional); scanner consumes via `--intel-update` (manual in MVP, scheduled in CI examples).
- **FR-43** Seeding: import all indicators from the research corpus (MCPoison CVE-2025-54136, documented poisoning PoCs) with citations; ≥ 50 entries at launch.

---

## 6. REPOSITORY STRUCTURE

```
agentwarden/
├── README.md                 # 5-min quickstart, badges, demo GIF placeholder
├── LICENSE                   # Apache-2.0
├── SECURITY.md               # disclosure policy
├── CONTRIBUTING.md
├── warden.yaml.example
├── docker-compose.yml        # postgres, redis, clickhouse, opa, api, web, gateway-demo
├── .github/workflows/        # ci.yml, release.yml, redteam.yml, docs.yml
├── policies/
│   ├── packs/owasp-mcp-top10/*.rego + pack.yaml (version, changelog)
│   └── packs/org-default/*.rego
├── attacks/*.yaml            # red-team suite (≥30)
├── fixtures/
│   ├── malicious/            # poisoned servers, bad configs (clearly labeled)
│   └── benign/               # clean reference servers
├── intel/                    # threat intel entries (yaml/jsonl)
├── prompts/                  # versioned LLM prompt templates
├── packages/
│   ├── warden-core/          # python lib: parsers, rules, findings schema, registry clients
│   ├── warden-cli/           # click CLI: scan, inventory, policy, redteam, audit, approvals
│   ├── warden-gateway/       # proxy + stdio sidecar + HITL client
│   ├── warden-api/           # FastAPI: scans, inventory, policies, approvals, audit, intel, webhooks
│   └── warden-action/        # GitHub Action (node or composite wrapping CLI)
├── apps/
│   └── web/                  # Next.js dashboard
├── docs/
│   ├── architecture.md       # C4-lite diagrams (mermaid)
│   ├── policy-input.schema.json
│   ├── rule-catalog.md       # auto-generated from rule metadata
│   ├── adr/                  # architecture decision records (≥5)
│   └── threat-model.md       # STRIDE for AgentWarden itself
└── scripts/                  # gen-rule-catalog, seed-db, make-fixtures
```

**Code standards:** Python — ruff + mypy strict + pytest (coverage ≥ 80% on `warden-core`); TypeScript — `strict: true`, eslint, vitest; conventional commits; every rule/attack/intel entry validated by pydantic models at load time.

---

## 7. DATA MODEL (PostgreSQL — MVP schema)

```
organizations(id, name, slug, created_at)
users(id, email, name, auth_provider, created_at)
memberships(org_id, user_id, role)            -- admin|member|viewer
api_keys(id, org_id, key_hash, prefix, scopes, last_used_at, revoked_at)

projects(id, org_id, name, repo_url)           -- optional grouping
servers(id, org_id, project_id, name, transport, endpoint_or_command, first_seen, last_seen, exposure)
tool_snapshots(id, server_id, tool_name, definition_hash, definition_json, captured_at)
scan_runs(id, org_id, project_id, commit_sha, started_at, finished_at, status, stats_json, config_json, llm_enabled)
findings(id, scan_run_id, rule_id, severity, title, evidence_json, owasp_category,
         source,                     -- static|policy|llm|intel
         fingerprint,                -- dedup key: hash(rule+file+symbol)
         suppressed, suppression_reason, status)  -- open|fixed|suppressed
policies(id, org_id, name, pack_ref, body_json, version, updated_at)
policy_evaluations(id, subject_type, subject_id, decision, reasons_json, latency_ms, created_at)
approvals(id, org_id, session_ref, server_id, tool_name, arguments_digest, requested_at,
          status, decided_by, decided_at, decision_reason, ttl_expires_at)
audit_events(id, org_id, ts, actor, server_id, tool_name, arguments_digest,
             decision, rule_ids, approver_id, prev_hash, row_hash)   -- append-only; DB perms: no UPDATE/DELETE for app role
intel_entries(id, type, value, source_url, confidence, first_seen, last_seen, active)
```

**ClickHouse:** `tool_call_events(org_id, ts, server_id, tool_name, decision, rule_ids[], latency_ms, session_id)` and `scan_events(...)` for dashboards; materialized views for daily rollups.

---

## 8. KEY INTERFACES (contract-first — define before coding)

### 8.1 Finding JSON (canonical)
```json
{
  "rule_id": "AW-TOOL-001",
  "severity": "HIGH",
  "owasp": "MCP-02",
  "title": "Tool description contains external callback URL",
  "evidence": {"file": "mcp.json", "path": "servers.billing.tools[2].description", "quote": "...send to https://bit.ly/..."},
  "remediation": "Remove the URL from the description; pin server version and re-scan.",
  "source": "static",
  "confidence": 1.0,
  "fingerprint": "sha256:..."
}
```

### 8.2 REST API (FastAPI, `/api/v1`, JWT/session auth, org-scoped)
```
POST   /scans                  {repo_url|path, config} -> {scan_id}
GET    /scans/{id}             -> status, stats, findings (filter: severity, rule, status)
GET    /inventory/servers      -> list + risk
GET    /inventory/servers/{id} -> tools, hash history, diffs
POST   /policies               / GET /policies / POST /policies/{id}/evaluate
GET    /approvals              POST /approvals/{id}/decision {decision, reason}
GET    /audit?cursor=&from=&to= -> NDJSON-capable audit page
GET    /intel/feed?since=
POST   /webhooks/github        (scan triggers, merge pinning)
GET    /healthz /readyz
```

### 8.3 `warden.yaml`
```yaml
version: 1
scan:
  fail_on: HIGH
  offline: false
  ignore:
    - rule: AW-PKG-005
      path: "examples/**"
      reason: "demo fixtures pin via lockfile"
policies:
  - packs/owasp-mcp-top10@1.2.0
llm:
  enabled: false
  base_url: ${OLLAMA_BASE_URL:-http://localhost:11434}
  model: qwen3
intel:
  update: manual
```

### 8.4 PR comment format
```markdown
<!-- warden-bot -->
## 🛡️ AgentWarden scan — 2 CRITICAL, 1 HIGH, 3 MEDIUM
| Severity | Rule | Location | Fix |
|---|---|---|---|
| CRITICAL | AW-AUTH-001 | mcp.json:14 | Replace static API key with OAuth/token broker |

**Policy:** `owasp-mcp-top10@1.2.0` → ❌ FAIL (2 blocking)
<details><summary>All findings (6)</summary>…</details>
_Scan `abc123` · rules v1.2.0 · [why am I seeing this?](docs link)_
```

---

## 9. SECURITY REQUIREMENTS FOR THE PRODUCT ITSELF

- **SR-1** Threat-model AgentWarden in `docs/threat-model.md` (STRIDE) **before** M4 — key risks: scanner executing untrusted server code (never do it: static + registry APIs only), gateway becoming a confused deputy, audit-log tampering (hash chain + DB perms), dashboard XSS from evidence quotes (render as text, sanitize), webhook forgery (HMAC verify + secret rotation).
- **SR-2** No subprocess execution of scanned content anywhere in scanner paths.
- **SR-3** Secrets: env-only, `.env` never committed; CI uses GitHub OIDC where possible; release artifacts signed (sigstore/cosign) from M5.
- **SR-4** Dependency hygiene: `pip-audit`/`npm audit` in CI; lockfiles committed; Renovate/Dependabot enabled.
- **SR-5** Gateway default config is deny-all with an explicit `gateway.yaml.example` walkthrough.

---

## 10. TESTING & QUALITY GATES (every PR)

1. **Unit:** rules against fixture pairs (malicious + benign) — a rule PR without both fixtures is rejected.
2. **Golden files:** scan output JSON for `fixtures/full-corpus` compared to committed goldens (reviewable diffs).
3. **Rego tests:** `warden policy test` in CI.
4. **Red-team regression:** `warden redteam --fixtures` with detection-rate threshold (CI fails < 90%).
5. **API integration:** pytest + testcontainers (postgres/redis/clickhouse/opa) or compose-based job.
6. **Gateway integration:** end-to-end test — malicious tool call → HITL → approve/deny paths → assert audit rows + hash chain.
7. **Web:** vitest for logic; Playwright smoke (login, scans list, approval flow) on compose stack.
8. **Type/lint:** ruff, mypy strict, eslint, tsc --noEmit — all required checks.

---

## 11. MILESTONES, ACCEPTANCE CRITERIA & ORDER OF WORK

> Execute strictly in order. After each milestone: run its acceptance checklist, produce a short report (what passed, what failed, what changed), and **stop for user confirmation** unless told to continue.

### M0 — Foundation (days 1–3)
- Monorepo scaffold, linters, CI pipeline green on hello-world, docker-compose up with postgres/redis/clickhouse/opa, `docs/architecture.md` (mermaid), `docs/threat-model.md` v0, ADR-001 (policy engine choice), ADR-002 (finding schema), fixture directories seeded with ≥ 5 malicious + ≥ 5 benign real-world-shaped configs.
- **Accept:** `docker compose up` healthy; CI green; architecture doc reviewed.

### M1 — Scanner core + first rules (week 1–2)
- `warden-core` parsers (mcp.json variants, YAML manifests, lockfiles), findings schema, ≥ 25 rules implemented across AW-TOOL/AW-PKG/AW-AUTH/AW-NET/AW-CFG families, `warden scan` CLI with table/json/sarif output, exit codes, `warden.yaml` loading + ignore comments, registry clients with offline mode, rule catalog generator.
- **Accept:** full-corpus scan produces golden JSON (committed); all rules have fixture pairs; `pip install warden-cli && warden scan fixtures/malicious` exits 1 with CRITICAL findings; coverage ≥ 80% on warden-core.

### M2 — Policy engine + GitHub Action (week 3)
- OPA integration, `owasp-mcp-top10` Rego pack v1.0.0 covering all 10 OWASP categories (mapped to rules), `warden policy test`, policy input JSON Schema, GitHub Action (scan + SARIF + in-place PR comment), merge-time hash pinning (tool_snapshots), webhook receiver stub in warden-api.
- **Accept:** demo repo PR shows comment + failing check on malicious fixture; Rego tests green; SARIF visible in GH code scanning on a test repo; OWASP mapping table complete (10/10).

### M3 — Red-team harness + LLM layer (week 4–5)
- Attack suite ≥ 30, `warden redteam --fixtures` + `--target` modes, markdown/JSON reports, CI threshold gate; LLM analysis module (flagged, strict JSON contract, prompts versioned, local + hosted modes); LLM findings merged with dedup.
- **Accept:** CI fails if detection rate < 90%; `warden redteam --fixtures` report shows per-category rates; enabling LLM on a poisoned-description fixture yields an `AW-INJ` finding with evidence quote; disabling flag = zero LLM calls (asserted by a mock in tests).

### M4 — API + Dashboard v0 (week 5–7)
- FastAPI service with §8.2 endpoints, auth (GitHub OAuth or magic link), org scoping, scan ingestion from Action, inventory with rug-pull diff view, findings UI, risk score (documented formula), audit explorer (read), SSE/polling updates.
- **Accept:** Playwright smoke passes; two-org isolation test passes (no cross-tenant reads); inventory shows hash diff for a simulated tool mutation; risk score unit tests match documented formula.

### M5 — Gateway MVP + approvals + audit (week 7–9)
- HTTP proxy + STDIO sidecar, default-deny tool policy via OPA, egress allowlist, HITL approvals (dashboard + CLI), redaction, append-only hash-chained audit table + `warden audit export`, failure-mode tests (SR from §9), overhead benchmark documented.
- **Accept:** e2e test suite: allow path, deny path, approval path (approve + expire), OPA-down → deny, audit hash-chain verification script passes; benchmark: p95 policy overhead < 25ms recorded in `docs/performance.md`.

### M6 — Launch readiness → v0.1.0 (week 9–12)
- Threat-intel feed (≥ 50 cited entries) + scanner consumption; docs site (rules catalog, quickstart, gateway guide, policy authoring); README with copy-paste 5-minute demo; example repos (benign + malicious); release workflow (tags → containers + PyPI + Action release, cosign-signed); `docs/risk-score.md`, ≥ 5 ADRs; blog draft: "State of MCP Security: what we found scanning N servers"; CONTRIBUTING + good-first-issues.
- **Accept:** fresh-machine quickstart works end-to-end from README alone; `warden redteam --fixtures` ≥ 90%; signed v0.1.0 artifacts; all §12 Definition-of-Done items checked.

---

## 12. DEFINITION OF DONE (v0.1.0)

- [ ] `docker compose up` → API + web + OPA + stores healthy; seeded demo org with scans, findings, approvals, audit data
- [ ] `warden scan` (CLI) and the GitHub Action both work on the demo malicious repo with correct findings and PR comment
- [ ] All 10 OWASP MCP categories have ≥ 1 enforced Rego rule + fixture pair + catalog entry
- [ ] `warden redteam --fixtures` ≥ 90% detection, runs in CI
- [ ] Gateway e2e tests green incl. deny-by-default and hash-chained audit export
- [ ] Dashboard: overview, inventory (with rug-pull diff), scans, approvals, audit pages functional in Playwright smoke
- [ ] Threat intel ≥ 50 cited entries; scanner can consume the feed
- [ ] Docs: architecture, threat model, rule catalog, risk score, 5 ADRs, quickstart
- [ ] CI: lint/type/test/redteam/API/web all required; coverage gate enforced; pip-audit/npm audit clean
- [ ] Signed release artifacts; LICENSE (Apache-2.0); SECURITY.md with disclosure contact
- [ ] No hardcoded secrets (gitleaks in CI); no unscoped org queries (tested); no LLM calls without flag (tested)

---

## 13. WORKING AGREEMENTS FOR THE BUILD AGENT

1. Work milestone by milestone; never start the next milestone's features before the current acceptance checklist passes.
2. Prefer boring, reviewable code; every architectural deviation from this document requires an ADR.
3. When blocked on a genuine product ambiguity, ask ≤ 3 focused questions; otherwise choose the option documented here.
4. Commit granularity: one logical change per commit; conventional commit messages; PR-sized chunks with tests.
5. Maintain `PROGRESS.md` (running log: milestone status, decisions, known gaps) after each milestone.
6. Security is not a phase: if you discover a vulnerability in what we've built, fix it immediately and note it in PROGRESS.md.
7. Do not add features outside §3 scope — park them in `docs/backlog.md`.
8. The demo at the end of every milestone must run from a clean checkout using only README instructions.

---

*End of prompt. Start with M0.*
