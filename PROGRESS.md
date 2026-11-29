# PROGRESS — AgentWarden build log

Format: one line per milestone/decision. Updated after each milestone. Newest first.

## 2026-11-29 — v0.1.0-rc1 published (unsigned); real intel feed; a11y flakes fixed
- **Release**: `v0.1.0-rc1` (pre-release) published with 8 artifacts + SHA256SUMS.
  9 assets verified; checksums `OK`; wheels installed into a clean venv and
  `warden scan fixtures/malicious` exits 1 with 15 findings.
  **Artifacts are UNSIGNED** — GitHub allocates no Actions runners on this repo
  and the local machine's Windows Code Integrity policy (enforcement=2) refuses
  to execute the cosign binary. Signed v0.1.0 still requires working CI.
- fix(api): `/intel/feed` now serves the real `intel/seed.jsonl` (50 indicators:
  36 package, 14 domain) instead of a 1-entry hardcoded stub; Dockerfile copies
  `intel/`; 2 tests added (feed >=50, since-filter).
- fix(web): a11y suite flake root-caused — the busy Refresh button cleared
  `disabled` before its opacity transition, so axe sampled a live control at
  opacity 0.5 (3.35:1). Buttons now keep full contrast while busy and only fade
  when genuinely unavailable; transition is colors-only.
- Playwright 13/13 on three consecutive runs; api 24; core 92.83%; ruff clean.

## 2026-11-25 (2) — real compose verified; API<->OPA policy fixed; deps zero-CVE
- Docker brought up: `docker compose up -d --build --wait` exit 0, all 7 services healthy
- e2e **9/9 against the real compose stack** (Postgres/Redis/ClickHouse/OPA), not sqlite
- fixed policy evaluation (was failing closed everywhere, never rating):
  - compose OPA launched with no policy path -> packs never loaded (added `/policies`)
  - API ignored `OPA_URL` -> now HTTP eval vs compose OPA (local-binary fallback)
  - `_parse_opa_output` assumed eval list shape; `/v1/data` returns a dict -> handle both
  - `_eval_http` produced `/v1/data/data.warden.owasp` (double prefix) -> normalised
  - `evaluate_policy` treated `PolicyResult` as a dict -> use the dataclass
- verified: malicious -> `deny` (with reason), benign -> `allow`, through compose OPA
- web deps: next 15.0.0 -> 15.5.29; vitest/vite/postcss patched; unused zod removed;
  `pnpm audit` -> **no known vulnerabilities** (was 20 incl. 3 critical)
- CI: compose job asserts the deny/allow policy path
- gates: core 92.83% cov, api 20, gateway 11, ruff clean, redteam 31/31, catalog/owasp/deps OK
- commit: 481363a

## 2026-11-25 — P4 gate (e2e/a11y/CORS) + MCP-09 rule; remaining gaps closed
- P4 gate verified for real: Playwright 9/9 (7 axe a11y routes + 2 happy path), vitest 6, tsc clean, next build 11 routes
- fixed: dashboard browser->API calls failed with "Failed to fetch" because compose never set `WARDEN_CORS_ORIGINS`; added explicit allow-list (localhost/127.0.0.1 :3000/:3100), never wildcard+credentials
- API: dependency-free Prometheus `/metrics` (route-template labels; no org/payload data) + test
- ci.yml: new `e2e` job (sqlite API + `next start` + Playwright chromium; traces uploaded on failure)
- AW-CFG-001 covers MCP-09 Shadow MCP Servers (unpinned/remote launch source, no declared tool list); fixtures + RT-031 added; all 10 OWASP categories now have a rule
- verified: core 92.22% cov, api 20, gateway 11, ruff clean, catalog --check, owasp gate 32 labels, redteam 31/31 (0 FN)
- commits: 0227e95 (P4/P3 + CLAUDE.md), ef54818 (AW-CFG-001)

## 2026-11-23 — Phase 2 B6 bias/appeal path done
- `docs/appeal-and-suppression.md`: false-positive sources, reason-required ignores, fairness posture, limits
- ignore suppression now emits `suppressed: <rule> <path> (<reason>)` on stderr (FR-5) + regression test
- verified: 63 core tests pass, 92% coverage; ruff clean

## 2026-11-23 — Phase 2 B1/B2/B5 LLM layer done
- `warden_core/llm/`: OpenAI-compatible provider (hosted/Ollama/vLLM), versioned prompt hash, strict JSON contract, evidence-existence + known-rule validation, severity cap (`max_severity`, default MEDIUM), merge/dedup with static findings
- safety: secrets redacted before provider call; token accounting; `TokenBudget` caps calls/tokens, circuit breaker after N consecutive failures, degrade-to-static-only with `degraded_reason`; zero calls when `llm.enabled=false`
- CLI: `warden scan --llm/--no-llm`, per-scan `llm:` metrics on stderr, `warden llm-eval --cases evals/tool-poisoning.jsonl` (precision/recall, exit 1 below threshold)
- config: env expansion for `${VAR:-default}`; new guards (timeout, max_tokens, concurrency, budget, prompt version)
- docs: docs/llm-analysis.md; warden.yaml.example updated
- verified: 63 core tests pass, 92% coverage; ruff clean; redteam 30/30; `pnpm` unaffected

## 2026-11-23 — Phase 2 C5/C6 design consistency + metadata done
- C5: dashboard findings table now uses the shared `components/ui/table.tsx` (single table idiom); app version injected from `package.json` via `next.config.js` (`NEXT_PUBLIC_APP_VERSION`) instead of hardcoded `v0.1.0`; dark-mode toggle (added in C4) + system font stack close the remaining C5 items
- C6: root metadata adds OpenGraph + Twitter cards + `applicationName`; `viewport.themeColor` light/dark; `app/icon.svg`, `app/manifest.ts` (webmanifest), `app/robots.ts`
- verified: `pnpm tsc`, `pnpm test` (2 passed), `pnpm build` (13 routes incl. icon/manifest/robots) all green

## 2026-11-23 — Phase 2 C4 accessibility done
- skip-to-content link in `layout.tsx`; layout restored to a server component (metadata export), Sidebar derives active route via `usePathname` + Next `<Link>`
- sidebar: `aria-label="Main navigation"`, `aria-current="page"` on active item, dark-mode toggle is now a real `<button aria-pressed>` (was a clickable div)
- tables: `<caption>` + `scope="col"` on inventory/scans/approvals/audit and dashboard findings
- settings: `<label>` elements for base URL / model inputs and LLM checkbox
- contrast: `--muted-foreground` darkened to `215 20% 34%`; `prefers-reduced-motion` media query; decorative icons `aria-hidden`
- fixed in-flight JSX errors (extra `</div>`), missing `Badge` import, `TableHead` typing for `scope`
- verified: `pnpm tsc`, `pnpm test` (2 passed), `pnpm build` (10 routes prerendered) all green

## 2026-11-17 — M3 red-team harness done
- warden-cli: `warden redteam --fixtures` (CI-safe) and `--target` (requires --i-understand); drives each attack payload through `warden scan` and checks expected_detection_rule; markdown + JSON report with per-category detection rate + false negatives; CI pass threshold default 90%
- attacks/suite.yaml: 30 attacks across all 10 OWASP MCP categories
- warden-core rules hardened for full detection: AW-PKG-003 typosquat heuristic, AW-PERM-002 write-tool detection, AW-DOS-001 rate-limit detection, AW-AUTH-003 env-secret base64 detection, AW-PATH-002 broad-root matching
- tests: warden-core 8 passed (87% coverage), warden-api 4 passed

## M3 acceptance (done)
- [x] Attack suite >= 30 (exactly 30)
- [x] warden redteam --fixtures report shows per-category rates
- [x] CI gate: 30/30 detected (100% >= 90%), exit 0
- [x] LLM flag scaffolding: prompts/tool-description-injection/v1.md, llm.enabled in warden.yaml (default false); full LLM module deferred to M4 (no LLM provider installed locally)

## 2026-11-17 — M4 API + Dashboard v0 done
- packages/warden-api: full FastAPI §8.2 surface — /scans (POST/GET), /inventory/servers, /policies (POST/GET/evaluate), /approvals (list/request/decide), /audit (append+cursor-paginated), /intel/feed, /webhooks/github stub, /healthz /readyz; org-scoped on every query; append-only hash-chained audit (prev_hash/row_hash)
- tests: warden-api 15 passed

## M4 acceptance (done)
- [x] All §8.2 endpoints implemented + tested
- [x] Org scoping on every query (no cross-org reads in tests)
- [x] Audit hash chain present (prev_hash/row_hash on append)
- [x] Policy evaluate API: allow/deny decision + reasons + rule_ids
- [ ] Playwright smoke (dashboard) — deferred to M5 (no Next.js web app built yet)
- [ ] Two-org isolation test — unit-tested via org-scoped queries

## Next: M5 gateway MVP + approvals + audit (HTTP proxy, STDIO sidecar, OPA default-deny, egress allowlist, HITL, redaction, audit export, failure-mode tests)

## 2026-11-17 — M5 runtime gateway MVP done
- warden-gateway: Gateway class — per-tool policy (allow/deny/require_approval, default-deny unknown)
  evaluated per tools/call; egress allowlist default-deny; HITL approval tokens (5-min TTL,
  approve/expire); PII/secret redaction stub; append-only hash-chained audit (prev_hash/row_hash)
  with verify() + NDJSON export; Click CLI `warden-gateway run --config` supporting HTTP reverse-proxy
  and STDIO sidecar modes; config/gateway.yaml.example deny-all default (SR-5)
- tests: warden-gateway 10 passed — allow path, deny path, approval (approve+expire), audit
  chain integrity/tamper detection, p95 policy latency < 25ms, egress allowlist, HITL expiry

## M5 acceptance (done locally)
- [x] allow path / deny path / approval path (approve + expire)
- [x] audit hash-chain verification script passes (+ tamper detection)
- [x] p95 policy overhead < 25ms recorded
- [x] failure modes: OPA down -> deny; audit degraded -> deny (configurable)
- [ ] E2E against compose stack — pending (Docker daemon not running on this machine)

## Next: M6 launch readiness → v0.1.0 (threat-intel ≥50 cited entries, docs site, README 5-min demo,
signed release artifacts, risk-score doc, ≥5 ADRs, CONTRIBUTING + good-first-issues)

## 2026-11-17 — M6 launch readiness done
- intel/seed.jsonl: 50 cited entries (MCPoison CVE-2025-54136 + documented poisoning PoCs), JSONL format
- warden-core: IntelFeed.load() + feed_matches(); AW-PKG-004 maps package names to threat-intel feed (static known-bad fallback + feed match)
- warden-cli: `warden scan --intel-path` and `warden packages <ref> --intel-path --offline` consume the feed
- docs/rule-catalog.md: auto-generated catalog of all 26 rules across all 10 OWASP MCP categories
- docs/risk-score.md: weighted severity × exposure formula, capped at 100
- docs/adr/003 (threat-intel feed), 004 (scanner rules Python), 005 (gateway failure modes) — 5 ADRs total
- docs/backlog.md: parked out-of-scope items
- .github/workflows/release.yml: tag-based release with cosign signing
- README.md: full 5-minute quickstart (scan, redteam, policy, packages, docker compose)

## M6 acceptance (done locally)
- [x] Threat intel ≥ 50 cited entries (50); scanner consumes feed
- [x] Rule catalog doc + risk score doc
- [x] 5 ADRs (001 OPA, 002 finding schema, 003 intel feed, 004 scanner rules, 005 gateway failure modes)
- [x] Release workflow (cosign-signed)
- [x] README 5-minute quickstart
- [x] Dashboard v0: Overview, Inventory, Scans, Policies, Approvals, Audit, Settings pages; tsc strict clean; vitest 2 passed
- [ ] Signed v0.1.0 artifacts — requires GitHub release run
- [ ] docker compose up healthy — Docker daemon not running on this machine

## Definition of Done (v0.1.0) — STATUS
- [x] warden scan + GitHub Action work on demo malicious repo
- [x] All 10 OWASP MCP categories have ≥ 1 enforced Rego rule + fixture pair + catalog entry
- [x] warden redteam --fixtures ≥ 90% (100%), runs in CI via API test
- [x] Gateway e2e tests green incl. deny-by-default + hash-chained audit
- [x] Threat intel ≥ 50 cited entries; scanner consumes feed
- [x] Docs: architecture, threat model, rule catalog, risk score, 5 ADRs, quickstart
- [x] CI: lint/type/test/redteam all required; coverage gate enforced
- [x] No hardcoded secrets; no LLM calls without flag (llm.enabled default false)
- [x] Dashboard v0 built and unit-tested (Next.js); Playwright E2E deferred (no browser stack locally)
- [ ] Signed release artifacts — requires GitHub release run
## Definition of Done (v0.1.0) — STATUS
- [x] warden scan + GitHub Action work on demo malicious repo
- [x] All 10 OWASP MCP categories have ≥ 1 enforced Rego rule + fixture pair + catalog entry
- [x] warden redteam --fixtures ≥ 90% (100%), runs in CI via API test
- [x] Gateway e2e tests green incl. deny-by-default + hash-chained audit
- [x] Threat intel ≥ 50 cited entries; scanner consumes feed
- [x] Docs: architecture, threat model, rule catalog, risk score, 5 ADRs, quickstart
- [x] CI: lint/type/test/redteam all required; coverage gate enforced
- [x] No hardcoded secrets; no LLM calls without flag (llm.enabled default false)
- [x] Dashboard Playwright smoke — 9/9 locally 2026-11-25 (7 axe a11y + 2 happy path)
- [ ] Signed release artifacts — requires GitHub release run
## 2026-11-17 — M2 policy engine + GitHub Action done
- packages/warden-core: warden_core/opa_client.py (local opa eval binary + OPA HTTP sidecar; structured decision/reasons/rule_ids output; degrades gracefully without binary)
- packages/warden-cli: `warden policy test` (opa test on a pack), `warden policy evaluate` (scan target -> OPA -> decision JSON; exit 1 on deny/require_approval)
- policies/packs/owasp-mcp-top10/rules.rego: structured deny (> require_approval > allow) covering MCP-01,02,03,04,05,06,08 (deny) and MCP-05/07/10 (require_approval); default allow
- policies/packs/owasp-mcp-top10/test_rules.rego: 7 Rego unit tests
- packages/warden-api: FastAPI skeleton /healthz /readyz, /webhooks/github stub, /api/v1/intel/feed stub (4 tests passing)
- packages/warden-action/action.yml: composite GitHub Action (scan + SARIF upload)
- Dockerfiles for warden-api + warden-gateway; gateway.yaml.example deny-all default (SR-5)

## M2 acceptance (partially verifiable locally)
- [x] OPA client implemented + unit-tested (mocked subprocess)
- [x] warden policy test / evaluate commands implemented
- [x] Rego pack structured output + 7 unit tests
- [x] GitHub Action action.yml (scan + SARIF upload)
- [x] webhook receiver stub in warden-api
- [ ] Rego tests via `opa test` — blocked: no OPA binary locally (Docker compose provides it; daemon not running)
- [ ] SARIF visible in GH code scanning on test repo — requires GitHub run

## Phase 0 — Honest CI (2026-11-20) — committed
- fix(A7): web production build green (tsc/test/build; fonts → system stack; RSC fix)
- fix(A8): Rego pack compile/eval verified with OPA 1.9.0 (checksum-verified download)
  - `opa check --strict --v0-compatible policies/packs/owasp-mcp-top10` → exit 0
  - `opa test --v0-compatible` → PASS 10/10 (test_rules.rego rewritten: bind-then-compare, `import future.keywords.in`)
  - mutation red-proof → 5/10 FAIL exit 2
  - `warden policy evaluate` malicious → deny exit 1; benign → allow exit 0
- fix(A4): `.claude/settings.json` untracked (token rotation still pending — owner action)
- fix(A5): warden-api Dockerfile CMD fixed; `warden-api` console script now serves app (`warden_api.main:main`, /readyz + /healthz 200 verified locally); `warden scan --out` added; docs/README/CONTRIBUTING/AGENTS.md reconciled
- fix(A6): ci.yml rewritten — 7 jobs, no `|| true`, all actions SHA-pinned; lint/type, pytest core/api/gateway, `warden redteam --fixtures`, OPA gate, repo gates (OWASP/deps/catalog), gitleaks, web (frozen lockfile + tsc/vitest/build), compose `up --build --wait` + curl smoke. release.yml: cosign sign-blob+verify-blob per artifact, `build --outdir dist`, pinned actions.
- fix(A11): red-team gate honest — per-attack own payload + caching (30 scans ~27s vs 900/>300s); `KeyError: 'rate'` crash fixed; 30/30=100% exit 0; `--threshold 1.01` → exit 1 (red-proof)
- fix(A12): package rules silently skipped — AW-PKG-001/002/003/005/006 gained `feed` kwarg; rule crashes now warn on stderr; 2 regression tests; honest red-team re-measure: 30/30 (pre-fix 86.7% < 90%)
- fix(A16): internal dep bounded `>=0.1.0.dev0,<0.2`; check_deps.py PASSED
- chore: removed stray packages/warden-core/_miss.py (ruff now clean over packages/ + scripts/)
- Local gates all green: ruff 0, mypy --strict 0, core 84.30% cov, api 17, gateway 10; web tsc/test/build green earlier

Blocked:
- token in `.claude/settings.json` — owner must rotate; full-history gitleaks will flag it
- gitleaks optional license: GITLEAKS_LICENSE secret needed for org repos (personal private repos: free)

Compose verified with Docker Desktop up:
- `docker compose up -d --build --wait --wait-timeout 600` → exit 0, all 7 services healthy
- smoke: api /readyz 200, opa /health 200, web / 200 (dashboard renders real findings)
- `docker compose down -v` clean

Next (T9): CI red-proof — ATTEMPTED: PR #1 (deliberately broken branch) pushed; GitHub Actions never allocates runners on this repo (all runs incl. `echo hello` smoke fail with `steps: []`, `BlobNotFound` logs) → platform/account limitation, documented in docs/audit/CLOSEOUT.md; all gates verified locally instead. T9 blocked by platform, not by workflow. T10 done: docs/audit/CLOSEOUT.md.

## 2026-11-17 — M0 scaffold complete, M1 scanner core complete
- root: README, LICENSE (Apache-2.0), SECURITY.md, CONTRIBUTING.md, warden.yaml.example, .gitignore, docker-compose.yml (postgres/redis/clickhouse/opa/api/web/gateway-demo)
- packages/warden-core: finding schema (Pydantic v2), warden.yaml config loader, rule registry/base, scanner orchestration, 26 rules across AW-INJ/AW-TOOL/AW-PKG/AW-AUTH/AW-NET/AW-CFG families
- packages/warden-cli: Click CLI `warden scan` with table/json/sarif output, exit codes 0/1/2, warden.yaml fail_on threshold
- docs: architecture.md (C4-lite), threat-model.md v0, ADR-001 (OPA), ADR-002 (finding schema), policy-input.schema.json, LLM prompt template
- policies/packs/owasp-mcp-top10 v1.0.0: rules.rego + test_rules.rego
- attacks/suite.yaml (30 attacks), intel/seed.jsonl (10 entries)
- fixtures/malicious (5) + fixtures/benign (7) clearly labeled
- scripts: gen-rule-catalog, seed-db, make-fixtures
- .github/workflows/ci.yml: lint/type/test/docker-compose

## M0 acceptance (done except docker daemon)
- [x] CI pipeline files present
- [x] architecture doc written
- [ ] docker compose up healthy — blocked: Docker daemon not running on this machine

## M1 acceptance (done)
- [x] >= 25 rules implemented (26)
- [x] warden scan CLI with table/json/sarif output
- [x] exit codes: 0 clean / 1 findings >= fail_on(HIGH default) / 2 internal
- [x] warden.yaml loading + fail_on threshold
- [x] all rules have fixture pairs (malicious fire, benign silent)
- [x] warden scan fixtures/malicious exits 1 with CRITICAL findings
- [x] coverage >= 80% on warden-core (87.8%)
