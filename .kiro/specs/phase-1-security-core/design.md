# Phase 1 — Security core (design)

Implements A1 (auth + org isolation), A2 (persistent state), A3 (gateway real enforcement), A10 (audit chain). Fail closed throughout. All org-scoped.

## 1. Auth & org isolation (A1)

### Auth model
- `WARDEN_API_KEYS` env var: JSON object mapping API key → org id, e.g. `{"dev-key-123": "org-acme"}`.
- Requests authenticate via `X-Warden-Api-Key` header **or** `Authorization: Bearer <key>`.
- Dependency `current_org()` resolves the caller's org from the key; invalid/missing key → **401**.
- When `WARDEN_API_KEYS` is unset (dev/local), auth is disabled and `org_id` query param drives org as today (backward compatible).
- When keys are configured, `org_id` query param is optional; if present it must equal the caller's org else **403**; if omitted the caller's org is used.

### CORS
- `WARDEN_CORS_ORIGINS` env var: comma-separated allow-list (default empty).
- `allow_credentials=True` only when the allow-list is non-empty; otherwise `allow_origins=[]` and `allow_credentials=False` (never `["*"]` + credentials).

### Endpoint changes
- `GET /scans/{scan_id}`: 403/404 if scan.org_id != caller org.
- `POST /approvals/{id}/decision`: requires authenticated caller + org match (already has org match via query param; now also requires valid key).
- `warden policy evaluate` (API path): same org-scoping as CLI (body carries org context).

### Data flow
Every write/store operation tags rows with `org_id` from `current_org()`, never from the client body/query alone.

## 2. Persistent state (A2)

### Storage layer
- New `packages/warden-api/src/warden_api/db.py`: SQLAlchemy 2.0 declarative `Base`, engine, `sessionmaker`, models:
  - `orgs(id, name, slug, created_at)`
  - `scans(id, org_id, project_id, commit_sha, started_at, finished_at, status, config_json, llm_enabled)`
  - `findings(id, scan_run_id, rule_id, severity, title, evidence, owasp, source, fingerprint, suppressed, status)`
  - `approvals(id, org_id, session_ref, server_id, tool_name, arguments_digest, status, requested_at, decided_at, decision_reason, decided_by, ttl_expires_at)`
  - `audit_events(id, org_id, ts, actor, server_id, tool_name, arguments_digest, decision, rule_ids, approver_id, prev_hash, row_hash)` — **the single hash-chained table** shared by API + gateway.
  - `policies(id, org_id, name, pack_ref, body_json, version, updated_at)`
- `get_session()` FastAPI dependency (yield + close).
- `DATABASE_URL` env var (default `sqlite:///./warden_dev.db`; compose uses Postgres).
- Alembic migrations under `packages/warden-api/alembic/`, initial migration `001_initial`.
- Tests override `DATABASE_URL` to `sqlite:///:memory:` and run `Base.metadata.create_all`.

### Gateway persistence
- Gateway writes audit events to the same Postgres `audit_events` table (imports `Base`/`AuditEvent` from `warden_api.db`; adds `warden-api` dep). Single chain, one verify endpoint.
- HITL approval tokens stored in Redis (new `redis>=5,<6` dep in gateway) with 5-min TTL. Redis down → approvals fail closed (no new tokens, require_approval tools denied).

## 3. Gateway real enforcement (A3)

### OPA tool policy
- Extend `policies/packs/owasp-mcp-top10/rules.rego` with `data.warden.tool_policy.decision(input)` returning `allow`/`deny`/`require_approval` based on tool name + org (unknown tools → deny; configured allow list → allow; sensitive tools → require_approval). Add `opa test` cases; verify with `opa test --v0-compatible`.
- `Gateway.evaluate_tool_policy(tool_name, ctx)` calls `OPAClient.evaluate(input_doc={"tool": ..., "org_id": ..., ...}, policy_path="data.warden.tool_policy")`.
- OPA unreachable or error → **deny** (fail closed, FR-37). Local config `tool_rules`/`default_policy` retained only as a documented fallback **when OPA is explicitly disabled via config** (`opa.enabled: false`), otherwise OPA is authoritative.

### Redaction
- `Redactor.redact()` applied to tool descriptions/findings/arguments before forwarding upstream (FR-34, B2 prerequisite). Redacted + original stored in audit event.

### Egress
- `check_egress(host, port)` called before any outbound request; non-allowlisted → deny.

### STDIO
- `shlex.split()` instead of naive `cmd.split()`.
- Child stdout passed through `redactor.redact()` before writing to sys.stdout.
- `upstream_url` documented as the server command in STDIO mode (no longer silently repurposed).

### HITL
- Tokens: `secrets.token_urlsafe(24)`, 5-min TTL, Redis-backed (per-org namespace).
- `require_approval` tool: deny unless the request carries a valid, already-approved token (`is_approved` consulted on the allow path — previously ignored).
- Immediate unconditional 403 removed; decision flows through approve/deny.

## 4. Audit chain (A10)

- `prev_hash`/`row_hash` computed **server-side only**; client-supplied `prev_hash`/`ts` ignored (ts server-generated).
- Chain is **per-org**.
- New `GET /audit/verify?org_id=` → recomputes the chain from DB, returns `{valid, org_id, row_count, first_broken_row}`.
- Rows append-only (no update/delete endpoints).
- Gateway `verify_chain()` reads from the same DB table.

## 5. Rego tool-policy addition

Add to `rules.rego`:
```
package warden.tool_policy

default decision := "deny"

decision := "allow" {
    input.tool == "get_weather"
}
decision := "require_approval" {
    input.tool == "shell"
    not input.approved
}
decision := "allow" {
    input.tool == "shell"
    input.approved
}
```
(`input.approved` is true when the gateway presents an already-approved HITL token.)

## 6. Files touched
- `packages/warden-api/src/warden_api/main.py` — auth middleware/dependency, org-scoped endpoints, server-computed audit, /audit/verify, CORS from env.
- `packages/warden-api/src/warden_api/db.py` — new SQLAlchemy models + session.
- `packages/warden-api/alembic/` — new migrations.
- `packages/warden-api/tests/test_main.py` — auth/org-isolation/audit-verify tests; update existing tests to send API key.
- `packages/warden-gateway/src/warden_gateway/main.py` — real HTTP proxy, OPA tool policy, redaction, egress, shlex STDIO, Redis HITL, DB audit.
- `packages/warden-gateway/tests/test_gateway.py` — OPA-down-deny, redaction, egress-deny, Redis-fail-closed, approved-token-allow tests.
- `packages/warden-gateway/pyproject.toml` — add `redis`, `sqlalchemy`, `alembic`, `psycopg[binary]`, `warden-api` dep.
- `policies/packs/owasp-mcp-top10/rules.rego` + `test_rules.rego` — tool_policy rules + tests; verify with OPA 1.9.0.
- `docker-compose.yml` — API DATABASE_URL/REDIS_URL; gateway REDIS_URL (already has postgres/redis).
- `docs/audit/REMEDIATION.md` — A1/A2/A3/A10 rows → done* with commit + evidence.

## 7. Acceptance (exit criteria)
- API: 17 existing + new tests pass; cross-org read/write → 403/404; same-org → 200; unauthenticated (keys configured) → 401.
- Gateway: OPA down → tool call denied; secret in tool description redacted upstream; non-allowlisted egress denied; approved HITL token allows require_approval tool; Redis down → fail closed.
- Compose: `up --build --wait` healthy; audit verify returns valid on fresh chain, invalid after tamper.
- `opa test --v0-compatible` on pack incl. tool_policy → 100%.
