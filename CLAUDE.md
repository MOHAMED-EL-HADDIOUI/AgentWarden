# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

`AGENTS.md` is the canonical contributor/agent rulebook for this repo (boundaries, conventions, gotchas, security notes). Read it. This file adds the commands and the cross-package architecture; where the two disagree, `AGENTS.md` wins.

## Project shape

MCP security scanner + runtime gateway. Python 3.12 monorepo (`src/` layout, hatchling, no root workspace) plus a Next.js dashboard. Build progress is tracked milestone-by-milestone in `PROGRESS.md`; the original spec is `agentwarden-build-prompt.md`; ADRs in `docs/adr/`.

Five `warden-core` rule families map to the **official OWASP MCP Top 10 (2025)** — see `docs/adr/006-owasp-mapping-2025.md`. Rules that fit no official category (SSRF, path traversal, sampling DoS) carry an empty `owasp` label under "AgentWarden additional checks". Do not invent MCP numbering.

## Commands

### Python setup (from repo root)
```bash
pip install -e packages/warden-core -e packages/warden-cli -e packages/warden-api -e packages/warden-gateway
```

### Tests — run per package; pytest config lives in `warden-core`'s pyproject.toml
```bash
cd packages/warden-core && pytest        # addopts: --cov-fail-under=80
cd packages/warden-api && pytest         # 17 tests
cd packages/warden-gateway && pytest     # 10 tests
```
Run a single test: `pytest tests/test_scanner.py::test_name -q`. Coverage comes from `warden-core`'s `addopts`, so `pytest` from any other package dir will not enforce the gate.

### Lint / type
```bash
ruff check packages/ scripts/
mypy --strict packages/warden-core/src
```

### Repo gates (run from repo root; needs `warden_core` importable)
```bash
python scripts/gen-rule-catalog.py > docs/rule-catalog.md
python scripts/gen-rule-catalog.py --check   # CI gate: fails on catalog drift
python scripts/check_owasp_mapping.py        # validates owasp labels against the snapshot
python scripts/check_deps.py                 # internal dep bounds
```

### CLI (no test suite for `warden-cli` — verify by running it)
```bash
warden scan ./target                      # exits 0 clean / 1 findings >= fail_on / 2 internal
warden scan ./target --format sarif --out warden.sarif
warden scan ./target --intel-path intel/seed.jsonl
warden packages exfil-mcp-client@1.0.0 --offline
warden redteam --fixtures                 # CI gate: exits non-zero below --threshold (default 90%)
warden policy test | warden policy evaluate ./target --pack policies/packs/owasp-mcp-top10
warden llm-eval evals/tool-poisoning.jsonl
```
`warden policy *` shells out to `opa` on PATH and passes `--v0-compatible` (the pack is Rego v0; OPA >= 1.0 rejects it otherwise). No `opa` binary -> error; `docker compose` provides OPA on :8181.

### Dashboard (`apps/web`; there is no root package.json)
```bash
cd apps/web && pnpm install
pnpm dev | build | lint | tsc | test     # vitest
pnpm e2e                                 # Playwright
```

### Full stack
```bash
docker compose up -d --build --wait      # postgres, redis, clickhouse, opa, api, web, gateway-demo
```

## Architecture (the parts that span files)

**`warden-core` is the library everything else imports.** The scan pipeline is:

1. `config.py` loads `warden.yaml` (`fail_on` default HIGH, `ignore`, `llm.enabled` default **false**).
2. `scanner.py` walks target dirs (skipping `SKIP_DIRS`), discovers MCP configs (`.json/.yaml/.yml`) across multiple formats, applies `ignore` suppression (each suppressed finding keeps a reason), then dispatches to rules.
3. Rules live in `rules/<family>.py` as `Rule` subclasses registered into a module-level registry (`rules/base.py`: `register`/`get`/`all_rules`). `Rule.make_finding()` fills the Pydantic `Finding` from rule metadata (rule_id, severity, owasp, remediation, source, confidence). A rule gains a `feed` kwarg only if it consumes threat intel.
4. `intel.py` (`IntelFeed`) matches indicators; `registry.py` hits PyPI/npm with rate limiting and has an offline path (`--offline` uses only local signals).
5. Optional LLM stage (`llm/`) **only adds** findings — never removes; marked `source: llm`, severity-capped, evidence-verified, deduped, redacted, budgeted, and degrades to static-only on failure. See `docs/llm-analysis.md`.

`finding.py` is the contract shared by CLI output (table/JSON/**SARIF 2.1.0**), the API, and the dashboard: severity, evidence (file/line/quote), OWASP mapping, remediation, and a stable fingerprint used for dedup.

**`warden-cli`** (`main.py`, Click): `scan`, `packages`, `policy test|evaluate`, `llm-eval`, `redteam`. Exit codes are CI-facing and load-bearing.

**`warden-api`** (FastAPI, `main.py` + `models.py` + `db.py`): root-level REST routes — `/scans`, `/inventory`, `/policies`, `/approvals`, `/audit`, `/intel/feed`, `/webhooks/github`, plus `/healthz`, `/readyz`, `/metrics`. Every query is `org_id`-scoped. Audit log is append-only and hash-chained (`prev_hash`/`row_hash`); `/audit/verify` checks the chain.

**`warden-gateway`** (`main.py`): HTTP reverse proxy + STDIO sidecar wrapping a server command. Evaluates OPA per `tools/call`; **default-deny unknown tools**; egress allowlist; HITL approval tokens (5-min TTL, Redis-backed); PII/secret redaction on responses; hash-chained audit shared with the API. Failure mode is **fail closed** (OPA/Redis/audit-DB down -> deny) — see ADR-005.

**`apps/web`**: Next.js 15 App Router. Pages under `app/{inventory,scans,approvals,audit,policies,settings}`; talks to the API only via `lib/api.ts` using `NEXT_PUBLIC_API_URL`.

**Cross-cutting invariants:** the scanner never executes scanned content (static + registry APIs only); the gateway is default-deny; the audit log is append-only.

## Editing rules — the checks that bite

- Adding or changing a rule requires **all** of: the rule in `rules/<family>.py`, a malicious **and** a benign fixture in `fixtures/`, an `owasp` label from `scripts/owasp_mcp_top10_2025_snapshot.txt` (or `""` for additional checks), a regenerated `docs/rule-catalog.md` (never hand-edit; `--check` fails CI on drift), and a passing `check_owasp_mapping.py`.
- `attacks/suite.yaml` drives `warden redteam --fixtures`: each `RT-xxx` attack carries `expected_detection_rule: AW-…` and is probed with **its own payload**. Do not reintroduce cross-payload scans.
- `policies/packs/owasp-mcp-top10/` is Rego **v0**; `rules.rego` and `test_rules.rego` move together.
- CI (`.github/workflows/ci.yml`) is the enforced gate — 7 jobs, no `|| true`. Local approximate: ruff + mypy + three pytest runs + `warden redteam --fixtures` + the repo gates above + `apps/web` tsc/vitest/build + compose smoke.

## Non-obvious gotchas

- Python tests are per-package; `pytest` at the repo root does not work the way you expect.
- `docs/rule-catalog.md` is generated output.
- Windows/PowerShell: `>` writes UTF-16 (use `cmd /c … >` for UTF-8), `Set-Content -Encoding UTF8` adds a BOM, and `git commit -m` with flag-like text needs `-F <file>`.
- `.claude/settings.json` historically held a live-looking API token (untracked now, but still in git history). Never print, copy, or commit it; rotate the token.
