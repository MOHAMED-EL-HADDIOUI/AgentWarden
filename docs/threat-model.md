# Threat Model (STRIDE) — v0

Status: draft for M0. Reviewed before M4 (SR-1).

## Scope

AgentWarden scanner, CLI, gateway, API, dashboard, GitHub Action, policies.

## Threat model

| # | Threat | STRIDE | Asset | Mitigation |
|---|--------|--------|-------|------------|
| T1 | Scanner executes untrusted server code | Execution | scanner host | Scanner is static + registry APIs only; no subprocess of scanned content (SR-2) |
| T2 | Gateway becomes confused deputy | Elevation | downstream services | Default-deny tool policy, egress allowlist, per-tool HITL (FR-30, FR-31) |
| T3 | Audit log tampering | Tampering | audit_events | Hash chain (prev_hash/row_hash), DB role no UPDATE/DELETE (FR-34) |
| T4 | Dashboard XSS from evidence quotes | XSS | dashboard users | Render evidence as text, sanitize (SR-1) |
| T5 | GitHub webhook forgery | Spoofing | warden-api | HMAC verify + secret rotation (SR-1) |
| T6 | Hardcoded secrets leak | Information disclosure | source | Env-only secrets, gitleaks in CI (SR-3) |
| T7 | LLM removes a finding | Integrity | scan results | LLM adds findings only, never removes (principle 1) |
| T8 | Supply chain of AgentWarden deps | Supply chain | build | pip-audit/npm audit, lockfiles committed, Renovate (SR-4) |

## Assumptions

- Admins are trustworthy; the platform protects against compromised MCP servers and configs, not against a malicious org admin.
- OPA is the final policy gate in CI; scanner rules and Rego can disagree only in the "warn" direction.
