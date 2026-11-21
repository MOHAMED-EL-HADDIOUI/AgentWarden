# AgentWarden — agent instructions

MCP security scanner/gateway: Python 3.12 (hatchling, `src/` layout) + Next.js dashboard. Build is tracked milestone-by-milestone in `PROGRESS.md`; architecture spec is `agentwarden-build-prompt.md`; deeper docs in `docs/` (architecture.md, threat-model.md, adr/).

## Layout & boundaries

- `packages/warden-core` — library: Pydantic finding schema, rules in `src/warden_core/rules/<family>.py` (AW-INJ/TOOL/PKG/AUTH/NET/CFG/DOS/PATH), scanner, OPA client, intel feed, registry clients. No CLI here.
- `packages/warden-cli` — `warden` Click CLI (scan/policy/redteam/packages). **No tests dir** — verify via `warden scan …`.
- `packages/warden-api` — FastAPI service; 17 pytest tests; all queries org-scoped (`org_id` query param); append-only hash-chained audit (`prev_hash`/`row_hash`).
- `packages/warden-gateway` — HTTP proxy + STDIO sidecar; default-deny; HITL approval tokens (5-min TTL); 10 tests.
- `packages/warden-action` — composite GitHub Action (scan + SARIF upload). No tests.
- `apps/web` — Next.js 15 App Router + React 19 + Tailwind + pnpm. Dashboard only; talks to API via `NEXT_PUBLIC_API_URL`.
- `policies/packs/owasp-mcp-top10/` — Rego pack + `test_rules.rego` (OPA).
- `attacks/suite.yaml` — 30 red-team attacks (`RT-xxx`), each with `expected_detection_rule: AW-…`; drives `warden redteam --fixtures` (CI gate: ≥90% detection, exit≠0 below).
- `fixtures/malicious|benign/` — every rule needs a fixture pair (malicious fires, benign silent).
- `intel/seed.jsonl` — 50 cited threat-intel entries; consumed via `--intel-path` / `IntelFeed`.
- `docs/rule-catalog.md` — **auto-generated** (see below), do not hand-edit.

## Commands (verified)

Setup: `pip install -e packages/warden-core -e packages/warden-cli -e packages/warden-api -e packages/warden-gateway`

```bash
# Python tests — run from EACH package dir (pytest config lives in warden-core's pyproject)
cd packages/warden-core && pytest          # addopts: --cov-fail-under=80 (currently ~84%)
cd packages/warden-api && pytest            # 17 passed
cd packages/warden-gateway && pytest        # 10 passed

# Lint / type (CI runs these with `|| true` → advisory only)
ruff check packages/
mypy --strict packages/warden-core/src

# Web (NO root pnpm workspace — install inside apps/web)
cd apps/web && pnpm install
pnpm dev | build | lint | tsc | test        # vitest, 2 tests

# Red-team (CI-safe; needs CLI installed)
warden redteam --fixtures

# Rule catalog + OWASP label gate (run from repo root, needs warden_core importable)
python scripts/gen-rule-catalog.py > docs/rule-catalog.md
python scripts/check_owasp_mapping.py       # network-free; validates owasp labels vs snapshot
```

## CI reality

`.github/workflows/ci.yml` is the enforced gate (commit f532839): 7 jobs, no `|| true`, every action SHA-pinned — lint+type, pytest (core/api/gateway) + `warden redteam --fixtures`, OPA 1.9.0 (checksum-pinned, `check --strict` + `test`), repo gates (OWASP labels, deps, catalog `--check`), gitleaks, web (frozen pnpm lockfile), `docker compose up --build --wait` + curl smoke. `release.yml` signs each artifact with `cosign sign-blob` + `verify-blob`. CI runs on push to `main` and on PRs; T9 red-proof (deliberately broken branch/PR) is still pending.

## Docs vs reality (verified)

- `warden-api` console script → `warden_api.main:main()`; verified serving `/readyz` + `/healthz` 200 (commit 03c1437).
- `docker-compose.yml` `web` service builds `apps/web/Dockerfile` — **exists** (multi-stage, non-root).
- CONTRIBUTING install path fixed to `apps/web`.
- CONTRIBUTING now says regenerate `docs/rule-catalog.md` (`gen-rule-catalog.py --check` gates CI).
- CI is no longer advisory (`|| true` removed) — see "CI reality" above.

## Gotchas & conventions

- Adding/changing a rule ⇒ add rule in `rules/<family>.py` + fixture pair + regenerate catalog + `check_owasp_mapping.py`; new rules need `owasp` label from `scripts/owasp_mcp_top10_2025_snapshot.txt` (or `""` for additional checks).
- `warden.yaml` (see `warden.yaml.example`) sets `fail_on` (default HIGH), `ignore` list, `llm.enabled` (default **false** — no LLM calls without the flag), intel `update: manual`.
- warden scan exit codes: 0 clean / 1 findings ≥ `fail_on` / 2 internal — safe for CI. `warden policy evaluate` exits 1 on deny/require_approval. `warden scan --out FILE` writes the report to a file (use it for SARIF upload).
- `warden policy test|evaluate` shells out to `opa` on PATH; the pack is **Rego v0**, so both the CLI and `opa_client` pass `--v0-compatible` (OPA ≥1.0 rejects the pack without it). No binary → error; docker-compose provides OPA on :8181 instead.
- `warden scan ./target --intel-path intel/seed.jsonl` and `warden packages <ref>@ver --offline` consume the intel feed; AW-PKG-004 maps package names to the feed.
- Offline mode (`--offline`) uses only local signals; registry clients hit PyPI/npm with rate limiting.
- PROGRESS.md is the milestone log — check it before building new features (M0–M6 marked done; see "Next:" lines for what's actually pending, e.g. Playwright E2E, compose smoke).
- `warden redteam --fixtures` probes each attack with **its own payload** (cached per payload) and exits non-zero below `--threshold` (default 90%). Do not reintroduce cross-payload scans.
- `docs/rule-catalog.md` is generated: `python scripts/gen-rule-catalog.py --check` fails CI on drift.
- Windows/PowerShell 5.1 gotchas: no heredocs; `>` writes UTF-16 (use `cmd /c` for UTF-8); `Set-Content -Encoding UTF8` adds a BOM; `git commit -m` with `--flag`-like text needs `-F <file>`.
- No stray artifacts: `packages/warden-core/_miss.py` and root `coverage.json` were removed (they broke `ruff check packages/`).

## Security

- `.claude/settings.json` contains a live-looking NVIDIA NIM API token (`ANTHROPIC_BASE_URL` → `nim-port.vercel.app`). It is **untracked since commit 10d77aa** (local file kept, `.gitignore` covers `.claude/`) — the token still exists in git history, so **rotate it** and expect full-history gitleaks to flag it; CI's gitleaks job scans new commits only. Never print, copy, or commit the file.
- No other secrets in the repo; compose uses dev-only credentials (`warden/warden_dev`).
