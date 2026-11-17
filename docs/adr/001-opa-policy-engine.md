# ADR-001: Policy engine choice — OPA (Rego)

## Status
Accepted

## Context
We need a policy engine for per-tool allow/deny/require_approval decisions (FR-30, FR-31) and Rego packs for OWASP MCP Top 10 (FR-9, FR-10). The engine must be callable from Python (gateway + API), support local offline evaluation, and allow a later Go/Rust gateway rewrite without changing policy APIs (gateway stack note).

## Options considered
1. **OPA (open-policy-agent/opa)** — Rego, binary or sidecar, mature, HTTP API, offline eval, widely audited.
2. **OPA Rego compiled to Wasm** — smaller footprint, but less mature tooling.
3. **Custom Python rule engine** — simple but reinvents policy semantics; harder to port to Go/Rust later.
4. **Cedar / OpenFGA** — good for authorization, poor fit for Rego-style rule packs and OWASP mapping.

## Decision
Use OPA with Rego. Ship Rego packs as files under `policies/packs/`. Evaluate via local OPA binary in the gateway/API; the HTTP policy API (`POST /api/v1/policy/evaluate`) abstracts OPA so a future Go/Rust gateway can swap the backend without changing the API contract.

## Consequences
- +1 operational dependency (OPA binary/sidecar) in dev and prod.
- Rego learning curve for policy authors.
- Policy input schema (`docs/policy-input.schema.json`) becomes a stability boundary — version it.
- p95 < 20ms local OPA target (FR-13); benchmark in M5.

## Reviewers
Tech lead
