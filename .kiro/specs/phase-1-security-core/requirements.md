# Phase 1 — Security core (requirements)

Scope: A1 (API auth + org isolation), A2 (persistent state), A3 (gateway real enforcement), A10 (audit chain forgeable). All Critical/High, foundational — every later phase builds on these.

Ground rules (from Phase 0 charter):
- Fail closed: authz failures deny; missing org context errors (never default to "default").
- Org-scoped everywhere: every query carries `org_id`; no cross-org reads/writes.
- No client-supplied trust boundaries: `prev_hash`, `ts`, `org_id` (as authz) come from server state.
- Hash-chained append-only audit: `prev_hash`/`row_hash`, server-computed.
- Docker Compose provides Postgres + Redis; `warden-api` connects to them (deps already in pyproject + compose).
- One finding per commit `fix(A1): …` etc.; evidence in `docs/audit/REMEDIATION.md`.

## A1. API has no authentication and broken org isolation — Critical

Location: `packages/warden-api/src/warden_api/main.py`

Findings:
- CORS `allow_origins=["*"]` with `allow_credentials=True` (browser-exploitable).
- Every route takes `org_id: str = Query("default")` — client-supplied, not a boundary.
- `get_scan` (:107) has no `org_id` filter: any caller reads any org's scan + findings.
- `decide_approval` (:242) unauthenticated and validation-free: HITL rubber-stamp.
- "Org-scoped queries" holds only for list endpoints.

Requirements (R-A1-*):
- R-A1-1: CORS must not combine wildcard origins with credentials; allow-list from config/env.
- R-A1-2: `org_id` is an authz principal, not a client hint: routes resolve the caller's org from authenticated context; a client cannot read/write another org's data by supplying a different `org_id`.
- R-A1-3: `GET /scans/{id}` returns 404/403 if the scan's org != caller's org (no org filter bypass).
- R-A1-4: `POST /approvals/{id}/decision` requires authenticated caller + validates the decision payload; unauthenticated calls rejected.
- R-A1-5: `warden policy evaluate` (API path) enforces org scope like the CLI.

Acceptance evidence: unauthenticated cross-org request returns 401/403; same-org request succeeds; CORS preflight with credentials + wildcard origin rejected.

## A2. All state is in-memory — Critical

Location: `packages/warden-api/src/warden_api/main.py` (`_Store`, :50-71); `packages/warden-gateway/.../main.py` (`_audit_chain`/`_pending_approvals`, :142-143)

Findings:
- SQLAlchemy/psycopg/alembic/Redis declared in pyproject + provisioned in compose but never imported.
- Restart destroys all scans, findings, approvals, audit events.
- "Append-only hash-chained PostgreSQL audit" (README/SECURITY.md) does not exist.

Requirements (R-A2-*):
- R-A2-1: warden-api persists scans, findings, approvals, audit rows to PostgreSQL (SQLAlchemy + psycopg, alembic migrations).
- R-A2-2: Restart survival: scans/findings/approvals/audit present after container restart.
- R-A2-3: Gateway audit chain stored in PostgreSQL, hash-chained (`prev_hash`/`row_hash`), per-org.
- R-A2-4: Redis used for HITL approval tokens (5-min TTL) instead of in-memory dict.
- R-A2-5: Alembic migration(s) committed; compose brings up Postgres+Redis+api healthy.

Acceptance evidence: `docker compose up` + restart preserves a scan + an approval; audit rows hash-chain verifiable via verify endpoint (A10).

## A3. Gateway is a stub wearing a proxy's name — Critical

Location: `packages/warden-gateway/src/warden_gateway/main.py`

Findings:
- HTTP mode returns canned `{"ok": True}` without connecting to `upstream_url`.
- `self.opa` (OPAClient) never called; `evaluate_tool_policy` is a dict lookup; "OPA down → deny" unimplemented.
- `Redactor` built but `redact()` never invoked; `check_egress` never called.
- STDIO forwards child stdout unfiltered.
- HITL: immediate 403 with token; `is_approved` never consulted; tokens unkeyed (`sha256(session:tool:isoformat)[:24]`).
- `cmd.split()` naive shell-ish parsing; `upstream_url` repurposed as arbitrary exec string.

Requirements (R-A3-*):
- R-A3-1: HTTP mode proxies to `upstream_url`; returns upstream response/status; connection errors → 502, not canned OK.
- R-A3-2: Tool policy evaluation calls OPA (`evaluate_tool_policy`); OPA unreachable → deny (fail closed).
- R-A3-3: Redactor.redact() applied to tool descriptions/findings before forwarding; redaction precedes any LLM/upstream send (B2).
- R-A3-4: `check_egress` called for outbound connections; non-allowlisted egress denied.
- R-A3-5: STDIO mode forwards child stdout filtered through redactor; `cmd.split()` replaced with safe argv parsing; `upstream_url` not used as an exec string.
- R-A3-6: HITL consults `is_approved`; approval tokens keyed server-side (random, 5-min TTL, Redis-backed per A2); immediate-403 path removed.

Acceptance evidence: OPA down → tool call denied; secret in tool description redacted before upstream; egress to non-allowlisted host denied; STDIO output filtered.

## A10. Audit chain is forgeable — High

Location: `packages/warden-api/src/warden_api/main.py` (:274-295); gateway chain (:227-243)

Findings:
- `prev_hash` taken from client body (`body.prev_hash or store.audit[-1]…`).
- Chain is global, not per-org.
- No verification endpoint; rows unsigned; `ts` client-supplied.

Requirements (R-A10-*):
- R-A10-1: `prev_hash`/`row_hash` computed server-side only; client-supplied `prev_hash` ignored/rejected.
- R-A10-2: Audit chain is per-org (org-scoped like all queries).
- R-A10-3: `GET /api/v1/audit/verify` (org-scoped) recomputes the chain and returns valid/invalid + first broken row.
- R-A10-4: `ts` server-generated; rows append-only (no update/delete).
- R-A10-5: Gateway chain consistent with API chain (same hash algorithm, per-org).

Acceptance evidence: tampering a stored row makes `/audit/verify` report invalid at that row; cross-org verify returns only that org's chain.

## Out of scope for Phase 1
- A9 (dead config/DoS-by-scan) — P2 detection integrity.
- A12/A13 rule-engine integrity — P2 (A12 partially done).
- A8 policy engine → real OPA in CLI — P2 (Rego pack already verified; CLI wiring remains).
- B1/B2/B5 LLM layer — P3 (redaction prerequisite R-A3-3 noted).
- A14 observability — P3.
- C1–C6 UI — P4.
- A15/A17/A18 — P5.

## Phase 1 acceptance (exit criteria)
- `warden-api` tests: 17 existing + new authz/org-isolation/audit-verify tests all pass.
- `warden-gateway` tests: 10 existing + OPA-down-deny/redaction/egress tests pass.
- `docker compose up --build --wait` healthy; audit verify endpoint returns valid on fresh chain + invalid after simulated tamper.
- Cross-org read/write returns 403/404; same-org succeeds.
- REMEDIATION.md rows A1/A2/A3/A10 → done* with commit + evidence.
