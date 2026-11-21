# Phase 0 — Honest CI + stop the bleeding (requirements)

**Status:** DRAFT — awaiting approval. No code until approved. Design and tasks are separate documents, approved separately.
**Findings covered:** A4 (token), A5 (broken deploy paths), A6 (CI false-green), A7 (web build fails), A8 (duplicate `default rule_ids` only — full OPA wiring is P2), P0 quick wins.
**Source of truth:** `docs/audit/AUDIT-2026-11-19.md` · **Charter:** `docs/audit/REMEDIATION.md` (standing rules apply, esp. 1, 2, 5, 7, 9, 10).

## Introduction
Phase 0 makes it impossible for a broken system to look green, and stops the one known live-secret bleed. It deliberately excludes all functional work (authn/DB/gateway internals) — those are P1+.

### Assumptions to verify during the phase (do not fix unverifiable claims by assumption)
- A8's Rego duplicate-default error is high-confidence but **unverified** — no local OPA binary exists. If `opa check --strict` cannot be made to run (CI image includes it or `opa` installs), the finding stays `blocked` and is reported as such, not "fixed".
- A5/A6/A7 are already reproduced/verified in the audit; they get failing-test-first treatment where applicable (e.g., `pnpm build` is the failing repro for A7).
- Docker daemon availability is not guaranteed on every machine; acceptance requires evidence from at least one real run (CI or local). If neither can run, state it plainly.

## Requirements

### R0.1 — CI shall not swallow failures
WHEN any quality gate executes in any workflow (`.github/workflows/ci.yml`, `release.yml`), THE workflow SHALL exit non-zero on failure of that gate. No `|| true`, no `continue-on-error`, no `if: always()` that masks failure, no lowered thresholds.

### R0.2 — Coverage is a hard gate
WHEN the warden-core suite runs in CI, THE job SHALL fail unless `--cov-fail-under=80` passes.

### R0.3 — Actions pinned by SHA
WHEN any workflow uses a third-party action (`uses:`), THE reference SHALL be a full-length 40-char commit SHA (not a tag/branch), and each workflow SHALL set `permissions: contents: read`.

### R0.4 — Web pipeline is real
WHEN CI builds `apps/web`, THE job SHALL, in order, run `pnpm install --frozen-lockfile`, `pnpm tsc`, `pnpm vitest run`, `pnpm build`, and SHALL fail on the first non-zero exit.

### R0.5 — Rego pack is gated
WHEN the Rego pack is checked, THE job SHALL run `opa check --strict` and `opa test -v policies/packs/owasp-mcp-top10` and SHALL fail on any error. IF OPA is unavailable in the CI image, THE phase SHALL build/install it (or vendor the binary) and SHALL NOT mark the gate green by skipping it.

### R0.6 — Repo hygiene gates
WHEN CI runs, THE job SHALL execute `python scripts/check_owasp_mapping.py`, `python scripts/check_deps.py`, `python scripts/gen-rule-catalog.py --check` (catalog drift = fail), and `warden redteam --fixtures`; each SHALL fail the build on non-zero exit.

### R0.7 — The committed token stays unprintable
WHEN the repository index is updated, `.claude/settings.json` SHALL be removed from tracking via `git rm --cached .claude/settings.json` (the local file SHALL remain on disk, untracked, covered by the `.gitignore` `.claude/` entry). THE phase SHALL NOT print, log, diff-echo, or otherwise display the file's contents anywhere (including CI logs, test output, or this file).

### R0.8 — Secret scanning is enforced
WHEN any commit or PR runs, gitleaks SHALL execute (pre-commit configuration plus a CI job) and SHALL fail on any detected secret. The configuration SHALL include the history scan mode for the default branch on addition (non-blocking report acceptable for history; blocking for new commits).

### R0.9 — Web builds on a clean checkout
WHEN `pnpm install && pnpm build` runs on a fresh clone of `apps/web`, THE build SHALL exit 0. The minimal fix SHALL align module resolution for `@/*` (tsconfig `baseUrl` or an explicit webpack alias — decided in design). THE phase SHALL NOT work around the error with code changes elsewhere in the app.

### R0.10 — API ships a runnable image
WHEN `docker compose up -d --wait` runs, THE `api` service SHALL become healthy. Its `CMD` SHALL invoke `uvicorn warden_api.main:app --host 0.0.0.0 --port 8000` (or an equivalent working ASGI invocation), not the broken `warden-api` console script. THE Dockerfile SHALL declare a `HEALTHCHECK` against `/readyz`.

### R0.11 — Web ships a runnable image
WHEN compose builds the `web` service, THE build SHALL succeed via a new multi-stage `apps/web/Dockerfile` (deps → build → minimal runtime), which SHALL run as a non-root user, use a digest-pinned base image, and expose port 3000.

### R0.12 — Images do not run as root
WHEN any Dockerfile in this phase is modified, IT SHALL end with a non-root `USER` directive.

### R0.13 — GitHub Action installs and uploads correctly
WHEN the composite action runs, THE install step SHALL correctly install `warden-core` and `warden-cli` (no non-installable `.` argument), and THE SARIF upload step SHALL only run on a `sarif` format whose file exists and matches the action's declared output. THE findings-count output SHALL be derived from real scan JSON or explicitly documented as unsupported.

### R0.14 — Rego pack compiles
WHEN `opa check --strict policies/packs/owasp-mcp-top10/rules.rego` runs, THE exit code SHALL be 0. The duplicate `default rule_ids := []` declaration (lines 29 and 124) SHALL be removed. No other rule semantics SHALL change in this phase.

### R0.15 — Docs match reality
WHEN any P0 deliverable changes a command, file or claim referenced by README.md, SECURITY.md, CONTRIBUTING.md, or docs/architecture.md, THE same change SHALL update those docs to the working command or remove/flag the false claim.

### R0.16 — Evidence or it didn't happen
WHEN a P0 task completes, THE task's evidence (exact command + output tail) SHALL be recorded in `docs/audit/REMEDIATION.md` for that finding, and the finding's status SHALL be updated to `done` or explicitly `not-reproducible`/`blocked` with the reason.

### R0.17 — META gate: CI can be red
WHEN, on a throwaway branch, each of the following SHALL be broken one at a time and shown failing the pipeline: ruff (lint), mypy (type), pytest (with the coverage flag), `pnpm tsc`, `pnpm vitest run`, `pnpm build`, `opa check --strict`, `opa test`, `gitleaks`. Each broken state SHALL then be reverted. A gate that cannot go red is not a gate.

## Out of scope (explicit)
Authentication/authorization/RBAC/CORS redesign (P1/A1) · database persistence and migrations (P1/A2) · gateway proxy/enforcement internals (P1/A3) · audit-chain integrity redesign (P1/A10) · scanner rule precision, line numbers, fingerprints (P2) · red-team methodology (P2) · LLM path and observability/metrics (P3) · dashboard data wiring and a11y (P4) · Dependabot/SBOM/lockfile hashing/cosign (P5).

## Acceptance summary
P0 is done when R0.1–R0.17 are satisfied with evidence in `docs/audit/REMEDIATION.md`, the throwaway-branch red-runs are pasted, and README/SECURITY.md/architecture.md contain no remaining false P0-relevant claims.
