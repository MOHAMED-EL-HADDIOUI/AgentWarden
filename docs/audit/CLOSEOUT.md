# Phase 0 closeout — Honest CI + stop the bleeding

Scope: P0 findings from `docs/audit/AUDIT-2026-11-19.md` (A4, A5, A6, A7, A8, A11, A12, A16) plus the Phase 0 spec (`.kiro/specs/phase-0-honest-ci/`), all approved before work began. Charter: one commit per finding, evidence after every task, no `|| true`/skipped tests/lowered thresholds, Actions pinned by SHA, fail closed.

## Finding → commit → evidence

| ID | Severity | Status | Commit | Evidence |
|----|----------|--------|--------|----------|
| A4 token leak | Critical | done* | `10d77aa` | `.claude/settings.json` untracked (local file kept); `.pre-commit-config.yaml`, `.gitleaks.toml` added with `useDefault = true`. **Token rotation still pending — owner action; full-history gitleaks will flag it.** |
| A5 broken deploy | High | done* | `03c1437` (+ `cd6b80c`, `415b12c`, `3e6ccbf`, `d72996f`) | `warden-api` CMD fixed; console script now `warden_api.main:main` — `/readyz` + `/healthz` return 200, verified locally and via compose; api tests 17 passed; Dockerfiles non-root with HEALTHCHECK; compose api+web healthchecks + `depends_on: service_healthy`; opa healthcheck fixed to `/opa version` (image is scratch-based, no wget); `docker compose up -d --build --wait --wait-timeout 600` → exit 0, all 7 services healthy; smoke: api `/readyz` 200, opa `/health` 200, web `/` 200 (dashboard renders real findings); `docker compose down -v` clean. |
| A6 CI false-green | High | done | `f532839` | `ci.yml` rewritten: 7 jobs (lint+type, pytest core/api/gateway + `warden redteam --fixtures`, OPA 1.9.0 checksum gate, OWASP/deps/catalog repo gates, gitleaks, web frozen-lockfile tsc/vitest/build, `compose up --build --wait` + curl smoke); no `|| true`, no `continue-on-error`, all actions SHA-pinned. `release.yml`: `cosign sign-blob` + `verify-blob` per artifact, `build --outdir dist`, pinned actions. YAML validated with `yaml.safe_load`. **Live run blocked — GitHub Actions never allocates runners on this repo (see below).** |
| A7 web build | High | done | `93b1540` | `pnpm build` exit 0 (all 10 routes prerendered), `tsc` clean, `vitest` 2 passed; webpack `@` alias + `baseUrl`, system font stack (removes Google Fonts network dep), RSC boundary fix. |
| A8 policy stub | High | done | `0cdd465` + `d4947b9` | `opa check --strict --v0-compatible policies/packs/owasp-mcp-top10` exit 0 (OPA 1.9.0, SHA-256 verified download); `opa test` PASS 10/10 (`test_rules.rego` rewritten: bind-then-compare, `import future.keywords.in`); mutation red-proof → 5/10 FAIL exit 2; `warden policy evaluate` fixtures/malicious → deny exit 1, fixtures/benign → allow exit 0. |
| A11 red-team invalid | High | done* | `b1bddbf` | Per-attack own payload + caching: 30 scans ~27s (was 900, >300s); markdown `KeyError: 'rate'` crash fixed; `warden redteam --fixtures` → 30/30 = 100%, exit 0; `--threshold 1.01` → exit 1 (red-proof). Honest pre-fix measurement: 26/30 = 86.7% < 90% (FNs RT-003/017/019/025, all AW-PKG-*). |
| A12 silent rule skip | Medium | done* | `2ed6ac7` (+ `71e352e`) | AW-PKG-001/002/003/005/006 gained `feed` kwarg (were raising TypeError swallowed by `except Exception: continue` — never fired); rule crashes now warn on stderr; 2 regression tests; honest re-measure 30/30. `.gitinject` typo in AW-AUTH-003 remediation fixed. **Remaining: regex-only rules, `Evidence.line` unset, `confidence` hardcoded (later phases).** |
| A16 dep drift | Medium | done* | `668d3e8` | `warden-core` internal dep bounded `>=0.1.0.dev0,<0.2`; `scripts/check_deps.py` PASSED — 4 lockfiles, no floating deps. |

Quick wins not separately tracked: catalog regenerated (`gen-rule-catalog.py --check` now gates CI; `docs/rule-catalog.md` was stale — missing AW-AUDIT-001/002), `check_owasp_mapping.py` PASSED (31 labels), stray `packages/warden-core/_miss.py` removed (ruff now clean over `packages/ scripts/`), web Dockerfile + `.dockerignore` added, README/CONTRIBUTING/AGENTS.md reconciled.

## Local verification (all green before closeout)

- `ruff check packages/ scripts/` → All checks passed
- `mypy --strict packages/warden-core/src` → no issues in 15 source files
- `pytest` warden-core → 84.30% coverage (≥80 gate); warden-api 17 passed; warden-gateway 10 passed
- `warden redteam --fixtures` → 100%, exit 0; `--threshold 1.01` → exit 1
- `python scripts/check_owasp_mapping.py` → PASSED 31 labels; `check_deps.py` → PASSED; `gen-rule-catalog.py --check` → up to date
- OPA 1.9.0: `check --strict --v0-compatible` exit 0; `test` PASS 10/10
- `pnpm` (apps/web): `install --frozen-lockfile`, `tsc`, `test`, `build` green (T1)

## CI — live run status

Workflow files committed and syntax-validated; all actions pinned by SHA (`checkout` `11d5960a…`, `setup-python` `a26af69b…`, `setup-node` `49933ea5…`, `gitleaks-action` `ff98106e…`, `cosign-installer` `398d4b0e…`, `upload-sarif` `9418214d…`, `action-gh-release` `3bb12739…`).

Compose run verified locally with Docker Desktop: `docker compose up -d --build --wait --wait-timeout 600` → exit 0, all 7 services healthy (postgres, redis, clickhouse, opa, api, web, gateway-demo); smoke: api `/readyz` 200, opa `/health` 200, web `/` 200 (dashboard renders real findings); `docker compose down -v` clean. Opa healthcheck uses `/opa version` because the `openpolicyagent/opa:0.69.0` image is scratch-based (no wget/sh).

**GitHub Actions does not allocate runners on this repo.** Evidence:
- Run `44445708452` (2026-11-19, pre-remediation `main`): failure, jobs created with `steps: []`, no logs.
- Run `44926585227` (push of remediated `main`, commit `a6bee61`): same — all 7 jobs failure, no steps.
- Run `44926661105` (PR #1, deliberately broken branch): same.
- Control: a trivial workflow (`runs-on: ubuntu-latest`, single `echo hello` step) pushed to the PR branch — run `44926950054`: failure, no steps. Job logs: `BlobNotFound` (404) — jobs were never assigned to a runner.

Conclusion: this is a platform/account-level limitation (most likely Actions minutes/billing on the personal account), not a workflow defect. Every gate was verified locally instead (table above). The first live CI run is pending: enable Actions minutes/billing or fix runner allocation, then re-run. Red-proof of a live PR (attempted via PR #1, closed and branch deleted) is deferred to that point.

## Blocked items (need owner action)

**Token rotation** — `.claude/settings.json` contains a live-looking NVIDIA NIM token; file is untracked but present in git history (`10d77aa`). Rotate the token; expect full-history gitleaks to flag it (accepted; new-commit gates block new leaks).

## Next (Phase 1)

A1 (audit loss/immutability), A2 (API authz), A3 (gateway enforcement), A10 (audit forgery) — see `.kiro/specs/` and `docs/audit/REMEDIATION.md` phase mapping.
