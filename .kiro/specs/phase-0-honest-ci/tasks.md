# Phase 0 — Honest CI + stop the bleeding (tasks)

**Status:** DRAFT — awaiting approval. Requirements R0.1–R0.17 + design D1–D12 approved. Implementation starts only after this approval.
Execution order follows design §4. One finding per commit (`fix(<ID>): …`). After every task: paste command + output tail into `docs/audit/REMEDIATION.md`.

## T0. Pre-flight (no code)
- [ ] Confirm Docker daemon reachability (`docker version` server section) and registry/manifest access; record result in REMEDIATION.md (feeds D6 fallback decision with the requester).
- [ ] Attempt local OPA acquisition (download pinned `opa_linux_amd64_static` + verify against release `opa_checksums.txt`); record result (feeds R0.5/R0.14/R0.17).
- [ ] Snapshot: `git status`, `git rev-parse --short HEAD` → REMEDIATION.md preamble (audited HEAD 53cef47 must match or diff noted).

## T1. fix(A7): Web production build is green
- [ ] Red: run `cd apps/web && pnpm build` — capture failure output (expected: `Module not found: Can't resolve '@/components/ui/table'`).
- [ ] Fix: add `"baseUrl": "."` to `apps/web/tsconfig.json`.
- [ ] Green: `pnpm build` exits 0. `pnpm tsc`, `pnpm vitest run` still green. Paste tails.

## T2. fix(A8): Rego pack compiles
- [ ] Red: `opa check --strict policies/packs/owasp-mcp-top10/rules.rego` — capture duplicate-default error (if OPA unusable: `blocked`, paste error, stop this task).
- [ ] Fix: delete line 124 (`default rule_ids := []`); keep line 29.
- [ ] Green: `opa check --strict` exit 0; `opa test -v policies/packs/owasp-mcp-top10` output tail pasted.

## T3. fix(A4): Token untracked; gitleaks gate added
- [ ] `git rm --cached .claude/settings.json` (file kept on disk). Verify `git ls-files .claude/` is empty — WITHOUT printing contents.
- [ ] Add `.pre-commit-config.yaml` (official gitleaks hook) and `.gitleaks.toml` if needed (default config; no path allowlisting of `.claude/`).
- [ ] Confirm `.claude/` remains in `.gitignore`.
- [ ] Run `gitleaks detect --source . --verbose` locally; paste summary line only (no secret values).

## T4. fix(A5): Deploy paths work
- [ ] `packages/warden-api/Dockerfile`: `CMD ["uvicorn", "warden_api.main:app", "--host", "0.0.0.0", "--port", "8000"]` + stdlib `HEALTHCHECK` against `/readyz` + `USER` directive.
- [ ] New `apps/web/Dockerfile`: multi-stage `node:20-alpine` per D3 (frozen lockfile, `pnpm build`, `next start`, non-root `USER node`, port 3000, HEALTHCHECK).
- [ ] `packages/warden-gateway/Dockerfile`: add `USER` + digest-pin attempt per D6.
- [ ] Compose: `api` healthcheck (`/readyz`), `web` healthcheck (`/`), `depends_on: condition: service_healthy` both directions; images pinned per D6 (or `unverified-digest` noted).
- [ ] Verify: `docker compose up -d --wait` → `docker compose ps` shows healthy; smoke `/readyz` 200 (api) and `/` 200 (web); paste outputs; `docker compose down -v`. (If no daemon: `blocked` with error.)

## T5. fix(A5): GitHub Action installs and uploads honestly
- [ ] `packages/warden-action/action.yml`: correct install line; scan step captures rc (0/1 proceed, ≥2 fail); SARIF written when format=sarif; findings-count from real JSON (or dropped + documented); `upload-sarif` guarded by `inputs.format == 'sarif'`; zero `continue-on-error`.
- [ ] YAML sanity: `python -c "import yaml; yaml.safe_load(open('packages/warden-action/action.yml'))"`.

## T6. fix(A6): CI without false green
- [ ] Rewrite `.github/workflows/ci.yml` into jobs per D7 (lint-and-type, test-python incl. redteam, opa, scripts-gates, gitleaks, web, compose) — every action pinned per design §2, `permissions: contents: read`, zero `|| true`/`continue-on-error`.
- [ ] `release.yml`: same pinning + permissions; remove `|| true` from cosign step.
- [ ] Add `--check` mode to `scripts/gen-rule-catalog.py` (diff stdout vs `docs/rule-catalog.md`; exit 1 on drift) — CI plumbing only.
- [ ] `rg -n '\|\| true' .github/` → empty; paste.

## T7. fix(A16-adjacent, logged): Drop committed artifacts
- [ ] `git rm --cached coverage.json packages/warden-core/coverage.json packages/warden-core/_miss.py`; add `coverage.json` to `.gitignore`; log in FOLLOWUPS.md.

## T8. fix(docs): Docs match reality
- [ ] README: `uvicorn` API command; install lines; quickstart stays truthful.
- [ ] CONTRIBUTING: pnpm commands inside `apps/web`.
- [ ] SECURITY.md: note the tracked-token incident + rotation (no claim of "no hardcoded secrets" until true).
- [ ] `docs/architecture.md`: compose web image exists; API start command.
- [ ] Grep for `warden-api` command claims; zero working-directory-dead claims remain.

## T9. R0.17 proof: CI can go red
- [ ] Branch `p0-red-proof`; break one gate at a time; for each show the failing CI run link: ruff, mypy, pytest (coverage), tsc, vitest, build, `opa check --strict`, `opa test`, gitleaks.
- [ ] Revert each break; final run on the branch shows all jobs green; merge; delete branch.

## T10. Close Phase 0
- [ ] REMEDIATION.md: every P0 finding updated `done` (or `blocked`/`not-reproducible` with reason) + command/tail evidence.
- [ ] FOLLOWUPS.md updated with adjacent issues discovered.
- [ ] Summary to requester + wait for "go" before P1 spec work.

## Parallelization note
T1–T3 independent; T4 depends on T0 outcome (Docker feasibility); T6 depends on T2/T5/T7 inputs; T9 serial at the end. Independent items may run in parallel subagents; each must return diff + evidence for review before merge (charter §4).

## Out of scope (restated)
P1–P5 findings; functional authn/DB/gateway; dashboard wiring; red-team redesign; SBOM/cosign OIDC beyond removing `|| true`; any printing of `.claude/settings.json`.
