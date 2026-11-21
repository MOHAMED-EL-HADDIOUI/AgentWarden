# Phase 0 — Honest CI + stop the bleeding (design)

**Status:** DRAFT — awaiting approval. Requirements: `requirements.md` (R0.1–R0.17 approved). Source of truth: `docs/audit/AUDIT-2026-11-19.md` · Charter rules in `docs/audit/REMEDIATION.md` apply.
No code in this document; implementation begins only after design approval, then `tasks.md` approval.

## 1. Overview
Make false-green impossible, and stop the token bleed. Everything functional (authn, DB, gateway internals) is out of scope. Deliverables are: rewritten CI, pinned actions, gitleaks, three honest deploy paths (API image, web image, Action), the one-line Rego repair, and docs/truth reconciliation.

## 2. Verified anchors (from audit + this design session)
- `pnpm build` reproduces A7: `Module not found: Can't resolve '@/components/ui/table'` (tsconfig `paths` without `baseUrl`).
- API Dockerfile CMD crashes: `TypeError: FastAPI.__call__() missing 3 required positional arguments` (reproduced).
- OPA binary unavailable locally — A8's duplicate default is high-confidence, **unverified**; R0.14/R0.5 will verify or block honestly.
- Docker daemon unreachable from this machine (manifest inspect timed out) — image digests must be resolved at implementation time (§5, D6) or marked `unverified`, never guessed.
- `gh` CLI authed as MOHAMED-EL-HADDIOUI; action SHAs below were resolved via `gh api repos/<a>/git/ref/tags/<ref>` (annotated tags dereferenced):
  - `actions/checkout@v4` → `11d5960a326750d5838078e36cf38b85af677262`
  - `actions/setup-python@v5` → `a26af69be951a213d495a4c3e4e4022e16d87065`
  - `actions/setup-node@v4` → `49933ea5288caeca8642d1e84afbd3f7d6820020`
  - `gitleaks/gitleaks-action@v2` → `ff98106e4c7b2bc287b24eaf42907196329070c7`
  - `sigstore/cosign-installer@v3` → `398d4b0eeef1380460a10c8013a76f728fb906ac`
  - `softprops/action-gh-release@v2` → `3bb12739c298aeb8a4eeaf626c5b8d85266b0e65`
  SHAs are recorded as comments (`# actions/checkout@v4`) alongside, for humans.

## 3. Decisions

**D1 — baseUrl, not a webpack alias (A7).** Add `"baseUrl": "."` to `apps/web/tsconfig.json` compilerOptions. Next.js honors `baseUrl`+`paths` for webpack; the alias alternative duplicates config. No other app code changes. Red test first: current `pnpm build` failure is the repro; green after the one-line change.

**D2 — uvicorn as the API ASGI entrypoint (A5).** `packages/warden-api/Dockerfile` `CMD ["uvicorn", "warden_api.main:app", "--host", "0.0.0.0", "--port", "8000"]`. Add `HEALTHCHECK` using python's stdlib (slim image has no curl): `python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8000/readyz',timeout=2)" || exit 1`. Compose `api` gets a matching healthcheck + `depends_on: condition: service_healthy` where applicable.

**D3 — apps/web Dockerfile exists now (A5).** Multi-stage, `node:20-alpine` base (digest-pinned per D6): (i) `deps` — copy `package.json`+`pnpm-lock.yaml`, `corepack enable && pnpm install --frozen-lockfile`; (ii) `builder` — copy source, `pnpm build` (Next standalone output not required; keep default `next start`); (iii) `runner` — non-root `USER node`, `NODE_ENV=production`, port 3000, `HEALTHCHECK` hitting `/`. Compose `web` unchanged apart from the file now existing; add healthcheck (`wget --spider http://127.0.0.1:3000/`) and `depends_on: api: service_healthy`.

**D4 — Compose is a real gate (A5/A6).** CI compose job: `docker compose up -d --wait` (v2 `--wait` waits for healthy), then `docker compose ps`, an HTTP smoke of `/readyz` (api, expect 200) and `/` (web, expect 200), then `docker compose down -v`. No sleeps-as-assertions.

**D5 — One Rego line deleted (A8 dup).** Delete `rules.rego` line 124 (`default rule_ids := []`); keep line 29. Verify: `opa check --strict` + `opa test -v`. Semantics otherwise frozen; if `opa` cannot be obtained, task is `blocked` with the error pasted — not silently marked done.

**D6 — Digests resolved, not invented.** Docker base images (`python:3.12-slim`, `node:20-alpine`, compose images `postgres:16`, `redis:7-alpine`, `clickhouse/clickhouse-server:24`, `openpolicyagent/opa:0.69.0`) get `@sha256:…` pins resolved at implementation time via `docker manifest inspect` or a registry token query. If the registry is unreachable from the implementing environment, the pin SHALL remain the version tag with an explicit `unverified-digest` note in REMEDIATION.md (blocked, with reason) — never a guessed digest. Postgres/redis/clickhouse compose images stay version-tag-pinned only if digests can't be resolved; flagged either way.

**D7 — CI rewritten, not patched (A6).** `.github/workflows/ci.yml` new jobs (all `permissions: contents: read`, Actions pinned per §2):
1. `lint-and-type` — `ruff check packages/`; `mypy --strict packages/warden-core/src`.
2. `test-python` — `cd packages/warden-core && pytest` (coverage gate in addopts), then warden-api and warden-gateway suites; then `warden redteam --fixtures` (installs `warden-cli` editable).
3. `opa` — download `opa_linux_amd64_static` from the OPA GitHub release (version pinned; checksum verified against the release's own `opa_checksums.txt`, both fetched at run time), then `opa check --strict` and `opa test -v`.
4. `scripts-gates` — `check_owasp_mapping.py`, `check_deps.py`, `gen-rule-catalog.py --check` (this requires adding a `--check` flag to the script; minimal, in scope as CI plumbing — it diffs stdout against `docs/rule-catalog.md` and exits 1 on drift).
5. `gitleaks` — `gitleaks/gitleaks-action` pinned (§2), blocking on new-commit findings.
6. `web` — `pnpm/action-setup@v4` (SHA resolved at implementation; corepack alternative if SHA resolution fails), `pnpm install --frozen-lockfile`, `tsc`, `vitest run`, `build`.
7. `compose` — D4 job, after image builds.
`release.yml`: same pinning + `permissions: contents: read` (keep `id-token: write` for keyless cosign); `cosign sign … || true` has the `|| true` **removed** — a failed signing now fails the release (honest), and the action-gh-release upload runs only on success.

**D8 — Gitleaks pre-commit + CI (A4).** Add `.pre-commit-config.yaml` with the official gitleaks hook; CI job per D7. The `.claude/settings.json` file is untracked via `git rm --cached .claude/settings.json`; contents are never displayed (no diff of that file is pasted). `.gitignore` already covers `.claude/`; keep it. Local file remains for the user, untracked.

**D9 — GitHub Action becomes honest (A5).** `action.yml`: install `pip install -e ./packages/warden-core -e ./packages/warden-cli` (no stray `".[dev]"`); `warden scan "$PATH_INPUT" --format sarif --out warden.sarif --fail-on "$FAIL_ON"; rc=$?; echo "scan-exit=$rc" >> "$GITHUB_OUTPUT"` — rc≥2 fails the step; rc∈{0,1} proceeds (1 = findings, a result, not a crash); `findings-count` parsed from a preceding `--format json` run or dropped if too invasive (documented either way); `upload-sarif` step runs only `if: inputs.format == 'sarif'` and fails loudly otherwise; no `continue-on-error`.

**D10 — Honest release file hygiene.** Remove committed `coverage.json` and `packages/warden-core/coverage.json` from tracking (they are regenerated artifacts; `.gitignore` already lists none of these — add `coverage.json` to `.gitignore`). `_miss.py` tracked in warden-core is likewise untracked in this phase (it is also stale; note in FOLLOWUPS.md).

**D11 — Docs reconciled to reality (R0.15).** Same-phase updates: README (quickstart: add `uvicorn` API start; replace broken `warden-api` claim; API/gateway install lines), CONTRIBUTING (`pnpm install` inside `apps/web`, not root), SECURITY.md (note the tracked-token incident + rotation, no claim of "no hardcoded secrets" until true), `docs/architecture.md` (compose web image exists now). No document may claim a command that does not work.

**D12 — Evidence flow.** Every task updates `docs/audit/REMEDIATION.md` (status + command + output tail). Per-finding commits `fix(A7): …` etc. Adjacent discoveries → `FOLLOWUPS.md`.

## 4. Implementation order
1. A7 red→green (`pnpm build` repro already in hand) → 2. A8 Rego deletion (attempt `opa check`) → 3. A4 untrack + gitleaks config → 4. Dockerfiles D2/D3/D6 + compose → 5. action.yml D9 → 6. ci.yml/release.yml D7 → 7. D10 hygiene → 8. D11 docs → 9. R0.17 throwaway-branch red-run proof → 10. REMEDIATION finalization for P0.

## 5. Test / evidence strategy
- A7: `pnpm build` exit 0 (before: fails).
- A8: `opa check --strict` exit 0 + `opa test` output tail; else `blocked`.
- A5: `docker compose up -d --wait` + `docker compose ps` (healthy) + curl/urllib smoke output; if no Docker daemon can run, record `blocked` with error.
- A4: `git ls-files .claude/` returns empty; gitleaks CI log "no leaks found"; pre-commit hook present.
- A6/R0.17: throwaway branch `p0-red-proof`; each gate deliberately broken; failing run URLs pasted; branch deleted.
- No thresholds lowered anywhere; no `|| true` anywhere (grep proof: `rg '\|\| true' .github/` returns nothing).

## 6. Risks & mitigations
- **R1 OPA/registry/Docker unreachable** → `blocked` + reported, never faked green.
- **R2 gitleaks history scan finds other secrets** → stop, report, untrack/rotate; do not silently drop history findings from the report.
- **R3 CI YAML mistakes cause permanent red** → iterate on the throwaway branch (R0.17) before merging; REMEDIATION evidence shows final green with all gates on.
- **R4 pinning by SHA breaks tool UX for dependabot** → acceptable; Dependabot PRs will bump SHAs (P5 scope).
- **R5 web build needs network for fonts** → D11 notes `next/font/google` risk; if build fails on fetch, switch to `next/font/local` fallback is NOT part of A7 fix — it becomes a recorded blocker (network-dependent build is itself flagged for P4).

## 7. Non-goals
Functional security (P1+); metrics; UI data wiring; lockfiles hashing/SBOM (P5); red-team redesign (P2); any secret beyond untracking (rotation is the user's).

## 8. Open items needing your confirmation
- D6 fallback stance (version tags + `unverified-digest` note vs holding the phase for a networked machine with Docker).
- R5 stance if fonts fetch fails mid-build.
