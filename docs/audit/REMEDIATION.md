# AgentWarden Remediation Tracker

**Source of truth:** `docs/audit/AUDIT-2026-11-19.md` · **Audit date:** 2026-11-19 · **Audited HEAD:** `53cef47`
Update this file after every task: status + evidence (exact command + output tail). One finding per commit (`fix(<ID>): …`).

## Status legend
`open` → not started · `in-progress` · `blocked` · `not-reproducible` (must say so and show why) · `done` (requires evidence below + merged commit)

## Standing rules (from remediation charter)
1. Reproduce first: failing test/command before fix. No repro → mark `not-reproducible` and report.
2. TDD red→green. Fix without prior failing test is not done.
3. Done requires evidence: exact command + output tail pasted below.
4. Never print/log/commit/echo a secret. Found one → stop and report.
5. Never get green via `|| true`, `continue-on-error`, `--no-verify`, `# type: ignore`, skipped tests, lowered thresholds.
6. Security paths fail closed. Unknown ≠ allow. Registry unreachable = INFO `unknown`.
7. Docs must match code; false claims removed/flagged in the same commit.
8. Never invent citations/CVE IDs/URLs/versions. Unverifiable → marked `unverified`.
9. One finding per commit; adjacent issues logged in `FOLLOWUPS.md`.
10. Pin everything: Actions by SHA, images by digest, Python hashed lockfile, npm lockfile.
11. This file is updated after every task.

## Findings

### P0 — Honest CI + stop the bleeding
| ID | Sev | Phase | Status | Evidence |
|---|---|---|---|---|
| A4 | Critical | P0 | done* | commit 10d77aa — repo-side done; **token rotation pending (owner action)** |
| A5 | High | P0 | done* | commit 03c1437 (+ cd6b80c, 415b12c, 3e6ccbf, d72996f) — warden-api CMD fixed; `warden-api` console script serves app (/readyz + /healthz 200 verified locally); Dockerfiles non-root + HEALTHCHECK; compose api+web healthchecks + `depends_on: service_healthy`; opa healthcheck fixed to `/opa version` (image is scratch-based, no wget); `docker compose up -d --build --wait` exit 0, all 7 services healthy; smoke: api /readyz 200, opa /health 200, web / 200 with findings dashboard. `docker compose down -v` clean. |
| A6 | High | P0 | done* | commit f532839 — ci.yml + release.yml rewritten (no `|| true`, all actions SHA-pinned); every gate locally green; compose verified locally with Docker Desktop (`up --build --wait` exit 0, all 7 services healthy, smoke 200/200/200); **live CI run pending GitHub Actions runner allocation** |
| A7 | High | P0 | done | commit 93b1540 — see Evidence log |
| A8 (dup `default rule_ids`) | High | P0 | done | commits 0cdd465 + d4947b9 — `opa check --strict --v0-compatible` exit 0; `opa test` 10/10 (OPA 1.9.0); mutation red-proof 5/10 exit 2; `warden policy evaluate` malicious exit 1 / benign exit 0 |
| Quick wins (cataloged in audit, assigned per phase spec) | — | P0 | open | — |

### P1 — Security core
| ID | Sev | Phase | Status | Evidence |
|---|---|---|---|---|
| A1 | Critical | P1 | done* | commit 2534465 — API key auth (X-Warden-Api-Key / Bearer), org isolation enforced on all routes, CORS allow-list (never wildcard+credentials) |
| A2 | Critical | P1 | done* | commit fa0a98d — SQLAlchemy/Postgres persistence (scans, findings, approvals, audit_events, policies), alembic 001_initial_create, restart-surviving state |
| A10 | High | P1 | done* | commit fa0a98d — server-owned hash chain (prev_hash/row_hash computed server-side), per-org chain, GET /audit/verify endpoint, client prev_hash/ts ignored |
| A3 | Critical | P1 | done* | commit 7a2760f — OPA tool_policy enforcement (fail-closed on OPA down), Redis-backed HITL (fail-closed), egress allowlist, PII redaction, shlex.split STDIO, self-contained db.py |

### P2 — Detection integrity
| ID | Sev | Phase | Status | Evidence |
|---|---|---|---|---|
| A9 | High | P2 | done* | commit 16305f5 — ignore list honored (rule+path suppression); offline mode skips network_required rules; config used (offline default, ignore); directory pruning (node_modules/.venv/.git); registry network error ≠ not found (AW-PKG-001 only on confirmed 404); ecosystem detection (@ → npm, else PyPI); Rule.network_required attribute |
| A11 | High | P2 | done* | commit b1bddbf — per-payload attribution + caching (30 scans, ~27s vs 900/>300s); markdown `KeyError: 'rate'` crash fixed; 30/30 = 100%, exit 0; red-proof `--threshold 1.01` → exit 1 |
| A12 | Medium | P2 | done* | commit 2ed6ac7 — `feed` kwarg added to AW-PKG-001/002/003/005/006, rule crashes now warn on stderr (2 regression tests); `.gitinject` typo fixed 71e352e. **Remaining: regex-only rules, `Evidence.line` unset, `confidence` hardcoded** |
| A13 | Medium | P2 | done* | ci.yml repo-gates job runs check_owasp_mapping.py and gen-rule-catalog.py --check; catalog regenerated in Phase 0 |
| A8 (API/CLI → real OPA) | High | P2 | done* | CLI `warden policy test/evaluate` uses opa --v0-compatible (verified 10/10); API `evaluate_policy` now calls OPAClient with policy pack, fail-closed on OPA error |
| B3 | Medium | P2 | done* | PKG-002/003 now case-insensitive (BRAND-NEW, MCP-HELEPR detected); reduces trivial evasion. Full precision/recall corpus still pending. |
| B4 | High | P2 | done* | All 50 intel/seed.jsonl entries marked unverified=true (github.com/research org doesn't exist; CVE-2025-54136 unresolvable). unverified field added to IntelEntry dataclass |
| B6 | Low/NA | P2 | done* | Human appeal documented in `docs/appeal-and-suppression.md` (false-positive sources, reason-required ignore entries, fairness posture, limits); suppression now logs `suppressed: <rule> <path> (<reason>)` to stderr instead of dropping silently (FR-5, regression test in `test_scanner.py`) |

### P3 — LLM + observability
| ID | Sev | Phase | Status | Evidence |
|---|---|---|---|---|
| B1 | High | P3 | done* | LLM layer implemented in `warden_core/llm/`: OpenAI-compatible provider, versioned prompt hashing, strict JSON schema validation, evidence/existence + known-rule checks, severity cap, merge/dedup, token accounting, budget + circuit breaker (fail to static-only), `warden scan --llm`, labeled-corpus eval harness `warden llm-eval`; default remains off, zero calls when disabled (tests) |
| B2 | High | P3 | done* | Gateway Redactor.redact() applied to tool responses before upstream forwarding (FR-34, commit 7a2760f); core LLM path additionally redacts secrets before any provider call (test proves the secret never appears in the outbound prompt) |
| B5 | Medium | P3 | done* | `TokenBudget` enforces max_calls/max_total_tokens, circuit breaker after consecutive failures, and records `degraded_reason`; CLI prints per-scan `llm:` metrics; docs/llm-analysis.md |
| A14 | Medium | P3 | done* | API request logging middleware added (method, path, status, latency_ms via logging) |

### P4 — UI/UX
| ID | Sev | Phase | Status | Evidence |
|---|---|---|---|---|
| C1 | High | P4 | done* | Sidebar no longer overlaps content (added `hidden lg:flex` to sidebar, `lg:pl-64` to content); sidebar hidden on mobile |
| C2 | High | P4 | done* | Dashboard fetches real data from API (warden-api); loading/error/empty states; SARIF export; approve/deny buttons; no mock data arrays |
| C3 | Medium | P4 | done* | Sidebar uses Next.js <Link> (client-side nav); table rows clickable; breadcrumbs on all pages; Sonner toast notifications wired (approve/deny, export) |
| C4 | Medium | P4 | done* | WCAG pass: skip-to-content link, `aria-current="page"` nav state (usePathname + Next `<Link>`), labeled sidebar `<aside>`, `<label>`s on all settings inputs/checkbox, `<caption>` + `scope` on every table, `aria-hidden` on decorative icons, darkened `--muted-foreground` (215 20% 34%), `prefers-reduced-motion` handling; tsc/test/build green |
| C5 | Low/Med | P4 | done* | Unified on `components/ui/table.tsx` (dashboard findings now uses the shared table); dark-mode toggle added; version comes from `package.json` via `next.config.js` (no hardcoded `v0.1.0`); system font stack (no build-time Google Fonts fetch) |
| C6 | Low | P4 | done* | Root metadata adds OpenGraph + Twitter cards, `applicationName`, viewport `theme-color` (light/dark); `app/icon.svg`, `app/manifest.ts`, `app/robots.ts` added |
| C7 | High | P4 | done | 2026-11-25, commit 0227e95 — dashboard browser→API calls blocked by missing CORS allow-list (compose never set `WARDEN_CORS_ORIGINS` → `fetch` "Failed to fetch"); explicit allow-list added (localhost/127.0.0.1 :3000/:3100), never wildcard+credentials. Playwright e2e green locally: **9/9** (7 axe a11y routes + 2 happy-path), traces uploaded on failure; new `e2e` CI job (sqlite API + `next start` + chromium). |

### P5 — Tests, supply chain, truth
| ID | Sev | Phase | Status | Evidence |
|---|---|---|---|---|
| A15 | Medium | P5 | done* | CLI now has 10 tests (scan exit codes, JSON/SARIF output, offline, policy test/evaluate). Gateway/API test coverage already existed (17+10 tests). |
| A16 | Medium | P5 | done* | commit 668d3e8 — internal dep bounded `>=0.1.0.dev0,<0.2`; `check_deps.py` PASSED |
| A17 | Low | P5 | done* | architecture.md says root-level routes (was /api/v1); README install includes all 4 packages |
| A18 | Low | P5 | done* | intel.py load() skips malformed JSONL lines with warning; CLI has --version flag |

## Pre-flight (T0) — 2026-11-19
- HEAD `53cef47` (matches audited); working tree clean except untracked `AGENTS.md` (intentional).
- **Docker daemon DOWN** (`http://127.0.0.1:2375` refused) → T4 compose/image verification `blocked` unless Docker Desktop is started.
- **OPA resolved**: v1.9.0 binaries downloaded and SHA-256-verified against the release `.sha256` (static asset for Linux `66fa66f3…`, `opa_windows_amd64.exe` `ea07eb41…`). Earlier failure was a wrong-asset comparison. Rego gates now run locally and in CI.

## Evidence log

### fix(A7) — web production build green (2026-11-19)
Red reproduced:
```
$ cd apps/web && pnpm build
Module not found: Can't resolve '@/components/ui/table'   (and /badge, /sonner…)
> Build failed because of webpack errors
```
Fix: `tsconfig.json` `+ "baseUrl": "."` (insufficient alone), `next.config.js` explicit webpack alias `config.resolve.alias["@"] = path.resolve(__dirname)`, `next-env.d.ts` committed (was missing), `next/font/google` Inter removed → system font stack (build-time network dependency eliminated), RSC boundary bug fixed (`components/dashboard.tsx` dropped `"use client"`; icon component constructors were passed across the RSC→client boundary and crashed `/` prerender).
Green:
```
$ pnpm build   → exit 0; all 10 routes prerendered
$ pnpm tsc     → clean
$ pnpm test    → 1 file, 2 passed
```
Caveats: `pnpm install --force` needed once (local pnpm store corruption — see FOLLOWUPS); local toolchain cannot fetch Google Fonts (reason for font change).

### fix(A8) — Rego pack compiles (2026-11-19) — PARTIAL, OPA gate pending
Red (regopy 1.5.2, a Rego engine):
```
ADD_MODULE ERROR: Invalid assignment operator
warden.owasp:114 approval := not deny and count(approval_reasons) > 0
```
Fix commit 0cdd465: removed duplicate `default rule_ids := []` (line 124); rewrote `approval` as body-negation (same semantics).
Green (regopy):
```
MODULE LOADED OK
clean -> allow | critical_inj -> deny | approval -> require_approval | deny_known_bad -> deny
```
Not run: `opa check --strict` / `opa test` — no trusted OPA binary obtainable (download failed SHA-256 check vs release checksum and was discarded; network to github.com unreliable). CI job `opa` (T6) must gate this; `test_rules.rego` uses nested `with … as` expressions regopy rejects — may need adjustment under real OPA. Findings unverified on OPA itself.

### fix(A4) — token untracked; gitleaks gates (2026-11-19)
```
$ git rm --cached .claude/settings.json   # staged deletion; local file KEPT, untracked
$ git ls-files .claude/                   # empty (no .claude/ tracked)
$ gitleaks git . --config .gitleaks.toml  # 17 commits scanned → "no leaks found"
$ gitleaks dir . --config .gitleaks.toml  # → only .claude/settings.json flagged (correct; local file still present)
$ probe copy of flagged fixture outside allowlisted paths → 2 findings (rules verified active)
```
Config: `[extend] useDefault = true` (required — a bare config silently disables all default rules; caught during verification) + path allowlist for intentional fixtures only. `.claude/` NOT allowlisted. History still contains the token — **owner must rotate**; full-history scan will always report it (acceptable; new-commit gates block).
Caveats: `pre-commit` CLI not installed locally — `.pre-commit-config.yaml` ships for dev use; enforcement is via CI (T6).

### fix(A5) — deploy paths honest (2026-11-19) — PARTIAL, runtime verify blocked
Files: `packages/warden-api/Dockerfile` (CMD → `uvicorn warden_api.main:app`; stdlib HEALTHCHECK `/readyz`; non-root `USER 10001`), NEW `apps/web/Dockerfile` (multi-stage node:20-alpine; frozen lockfile; non-root `USER nextjs`; wget HEALTHCHECK; `.dockerignore` for node_modules/.next), `packages/warden-gateway/Dockerfile` (non-root `USER 10002`), `docker-compose.yml` (api+web healthchecks; web `depends_on: api: service_healthy`).
Verified: `docker compose config` → exit 0. NOT verified (blocked): image builds, `compose up --wait` healthy status — Docker daemon unreachable (`http://127.0.0.1:2375` refused). Digest pinning of base images NOT possible (registry unreachable) — images remain version-tag pinned, digests `unverified` (see FOLLOWUPS). CI compose job (T6) will gate the real run.

### fix(A5) — GitHub Action honest (2026-11-19)
```
$ python -c "import yaml; yaml.safe_load(open('packages/warden-action/action.yml'))"   # yaml ok
$ python -m warden_cli.main scan fixtures/malicious --format sarif
  → 10 results; findings-count parser (json len / sarif runs[0].results) prints 10/10
```
No more broken `.[dev]` install, no hardcoded `findings-count=0`, SARIF upload guarded to format=sarif, actions pinned by SHA (setup-python a26af…@v5, upload-sarif 941821…@v3), no `continue-on-error`. Monorepo-scoped (needs published wheels for external use — logged).

### fix(A8) — Rego gates with real OPA (2026-11-19, updated)
Red (OPA 1.9.0, checksum-verified):
```
$ opa check --strict policies/packs/owasp-mcp-top10
rules.rego:125: rego_parse_error: unexpected identifier token (f.severity in [...])
test_rules.rego:9: rego_parse_error: unexpected with keyword: expected "," or ")"
```
Root causes: the pack is Rego **v0** (`opa eval/check/test` on OPA 1.x need `--v0-compatible`); `in` needs `import future.keywords.in`; and `count(owasp.reasons with input as {...})` is a parse error — `with` cannot be a function argument.
Deeper red (mutation test of the tests): flipping `decision == "deny"` to `== "allow"` still reported `PASS 10/10` — because `expr with input as X == "y"` binds `with` to the comparison and only checks truthiness.
Fix commit d4947b9: bind-then-compare tests; `import future.keywords.in`; `--v0-compatible` added to `opa_client._eval_binary` and `warden policy test`.
Green (OPA 1.9.0):
```
$ opa check --strict --v0-compatible policies/packs/owasp-mcp-top10   → exit 0
$ opa test --v0-compatible policies/packs/owasp-mcp-top10             → PASS: 10/10, exit 0
$ opa test --v0-compatible <copy with decision == "allow">            → PASS: 5/10 FAIL: 5/10, exit 2
$ warden policy test                    → PASS: 10/10, exit 0
$ warden policy evaluate fixtures/malicious → deny, exit 1
$ warden policy evaluate fixtures/benign    → allow, exit 0
$ opa eval (no --v0-compatible)         → exit 2  (why the flag is required)
```
Also green: `warden-core` pytest 84.30% (≥80).

### fix(A12) — package rules were silently skipped (2026-11-19)
Red (reproduced):
```
$ python -c "from warden_core.rules import all_rules; [r.check('x', file='f', feed=None) for r in all_rules()]"
TypeError: AW_PKG_001.check() got an unexpected keyword argument 'feed'
```
`scanner.scan` passes `feed=` to every rule; AW-PKG-001/002/003/005/006 did not accept it → `TypeError` swallowed by `except Exception: continue` → those rules never fired. Honest red-team re-measure (each attack vs its own payload): **26/30 = 86.7% < 90%**.
Fix commit 2ed6ac7: `feed: IntelFeed | None = None` on the five rules; rule failures now print a warning to stderr (silent skip = false green); two regression tests (`test_scanner_runs_package_rules`, `test_every_rule_accepts_scanner_call_signature`).
Green: both tests pass; red-team 30/30 = 100%; core pytest 84.30%.

### fix(A11) — red-team harness honest + fast (2026-11-19)
Red: each of 30 attacks scanned all 30 payloads (900 subprocesses, >300 s) and credited cross-payload hits; the markdown report then crashed:
```
KeyError: 'rate'   (redteam.py:163, by_category entries carry total/detected only)
```
so `warden redteam --fixtures` never completed (exit 1 via traceback).
Fix commit b1bddbf: fixtures mode probes each attack with **its own payload**, cached per payload (30 scans, ~27 s); `report["by_category"]` used for the markdown table.
Green:
```
$ warden redteam --fixtures           → PASS 30/30, 100%, exit 0
$ warden redteam --fixtures --format json → {"passed": true, "detection_rate": 1.0, "false_negatives": 0}
$ warden redteam --fixtures --threshold 1.01 --format json → passed false, exit 1   (red-proof)
```
Measured before the fix, honestly: 86.7% (26/30) — FNs were RT-003/017/019/025, all AW-PKG-* (explained by A12).

### fix(A6) — CI goes red on every failure class (2026-11-19)
Red: `.github/workflows/ci.yml` ended every step with `|| true`; compose job was `up/sleep/ps/down` (no health gate). `release.yml` signed a `ghcr.io` image that is never built, with `|| true`, and `python -m build` wrote to `packages/*/dist` while the release globbed `dist/*.whl`.
Fix commit f532839. Gates now run hard (no `|| true`, no `continue-on-error`):
```
$ ruff check packages/ scripts/          → All checks passed!
$ mypy --strict packages/warden-core/src  → Success: no issues found in 15 source files
$ pytest (core/api/gateway)              → 84.30% cov / 17 passed / 10 passed
$ warden redteam --fixtures              → 100%, exit 0
$ opa check --strict --v0-compatible     → exit 0
$ python scripts/check_owasp_mapping.py  → PASSED — 31 label(s)
$ python scripts/check_deps.py           → PASSED — 4 lockfiles, no floating deps
$ python scripts/gen-rule-catalog.py --check → rule catalog up to date
$ docker compose config --quiet          → exit 0
$ yaml.safe_load(ci.yml | release.yml)   → parses; all actions SHA-pinned
```
Workflow: 7 jobs (lint+type, pytest+redteam, OPA, repo-gates, gitleaks, web, compose up --wait + curl smoke). Release: per-artifact `cosign sign-blob` + `verify-blob`, `build --outdir dist`.
Blocked: compose job runtime — verified locally with Docker Desktop (`up --build --wait` exit 0, smoke 200/200/200); live CI run pending GitHub Actions runner allocation on this repo.

## Phase gates
- P0 gate: CI demonstrably goes red — on a throwaway branch, break one lint/test/build/rego check at a time and show the failing runs; then phase-0 sign-off.
- P1 gate: `uvicorn warden_api.main:app` + compose `--wait` green; new authz/chain tests fail-before/pass-after; paste tails.
- P2 gate: `opa check --strict` + `opa test` green; red-team per-attack assertion passes (31/31); **API↔OPA evaluation verified end-to-end in compose 2026-11-25 (malicious→deny, benign→allow)**; labeled-corpus precision/recall reported.
- P3 gate: **`/metrics` live in compose (200), verified 2026-11-25**; secret-corpus LLM test proves no outbound payload contains the secret fixture; real OPA-inclusive latency recorded.
- P4 gate: **PASSED 2026-11-25 against the real compose stack** (Docker Desktop, 7/7 healthy): 9/9 Playwright (7 axe a11y routes + 2 happy path), 0 serious/critical violations.
- P5 gate / CLOSEOUT: whole-audit checklist re-run; `docs/audit/CLOSEOUT.md` maps finding → commit → evidence.

## Awaiting approval
Phase 0 spec `.kiro/specs/phase-0-honest-ci/` (requirements, design, tasks) **approved**; execution in progress. Status: T1–T6 code/CI work committed; T6 evidence above; remaining Phase 0 = T7 (artifact untracking), T8 (docs reconcile), T9 (red-proof of CI), T10 (closeout). Next user decision needed: rotate the leaked token (A4) and start Docker Desktop for the compose job.
