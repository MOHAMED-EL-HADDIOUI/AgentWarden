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
| A5 | High | P0 | in-progress* | deploy files + compose healthchecks written (`docker compose config` exit 0); **runtime verification blocked — Docker daemon down** (127.0.0.1:2375 refused) |
| A6 | High | P0 | open | — |
| A7 | High | P0 | done | commit 93b1540 — see Evidence log |
| A8 (dup `default rule_ids`) | High | P0 | done* | commit 0cdd465 — partial: pack compile/eval verified on regopy 1.5.2; canonical `opa check --strict` + `opa test` BLOCKED (no trusted OPA binary; CI must gate — see T2 evidence) |
| Quick wins (cataloged in audit, assigned per phase spec) | — | P0 | open | — |

### P1 — Security core
| ID | Sev | Phase | Status | Evidence |
|---|---|---|---|---|
| A1 | Critical | P1 | open | — |
| A2 | Critical | P1 | open | — |
| A10 | High | P1 | open | — |
| A3 | Critical | P1 | open | — |

### P2 — Detection integrity
| ID | Sev | Phase | Status | Evidence |
|---|---|---|---|---|
| A9 | High | P2 | open | — |
| A11 | High | P2 | open | — |
| A12 | Medium | P2 | open | — |
| A13 | Medium | P2 | open | — |
| A8 (API/CLI → real OPA) | High | P2 | open | — |
| B3 | Medium | P2 | open | — |
| B4 | High | P2 | open | — |
| B6 | Low/NA | P2 | open | via A9/A12 + docs note |

### P3 — LLM + observability
| ID | Sev | Phase | Status | Evidence |
|---|---|---|---|---|
| B1 | High | P3 | open | — |
| B2 | High | P3 | open | — |
| B5 | Medium | P3 | open | — |
| A14 | Medium | P3 | open | — |

### P4 — UI/UX
| ID | Sev | Phase | Status | Evidence |
|---|---|---|---|---|
| C1 | High | P4 | open | — |
| C2 | High | P4 | open | — |
| C3 | Medium | P4 | open | — |
| C4 | Medium | P4 | open | — |
| C5 | Low/Med | P4 | open | — |
| C6 | Low | P4 | open | — |

### P5 — Tests, supply chain, truth
| ID | Sev | Phase | Status | Evidence |
|---|---|---|---|---|
| A15 | Medium | P5 | open | — |
| A16 | Medium | P5 | open | — |
| A17 | Low | P5 | open | — |
| A18 | Low | P5 | open | — |

## Pre-flight (T0) — 2026-11-19
- HEAD `53cef47` (matches audited); working tree clean except untracked `AGENTS.md` (intentional).
- **Docker daemon DOWN** (`http://127.0.0.1:2375` refused) → T4 compose/image verification `blocked` unless Docker Desktop is started.
- **OPA unavailable**: network unreliable; `opa_windows_amd64.exe` downloaded from the v1.22.4 release failed SHA-256 verification vs the release's `opa_linux_amd64.exe.sha256` pair and was deleted. `opa check --strict` / `opa test` cannot run locally → Rego verification (T2) marked `blocked` until OPA is reachable. Not fixable by assumption; CI must gate it (R0.5).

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

## Phase gates
- P0 gate: CI demonstrably goes red — on a throwaway branch, break one lint/test/build/rego check at a time and show the failing runs; then phase-0 sign-off.
- P1 gate: `uvicorn warden_api.main:app` + compose `--wait` green; new authz/chain tests fail-before/pass-after; paste tails.
- P2 gate: `opa check --strict` + `opa test` green in CI; red-team per-attack assertion passes; labeled-corpus precision/recall reported.
- P3 gate: secret-corpus LLM test proves no outbound payload contains the secret fixture; `/metrics` live; real OPA-inclusive latency recorded.
- P4 gate: web-design-guidelines review 0 high findings; axe-core in Playwright green; E2E happy path against compose.
- P5 gate / CLOSEOUT: whole-audit checklist re-run; `docs/audit/CLOSEOUT.md` maps finding → commit → evidence.

## Awaiting approval
Phase 0 spec (`.kiro/specs/phase-0-honest-ci/`): **requirements.md drafted** — no code until approved. Design and tasks come after separate approvals, per the charter.
