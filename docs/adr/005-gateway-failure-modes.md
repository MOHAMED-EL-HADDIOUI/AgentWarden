# ADR-005: Gateway failure modes — fail closed by default

## Status
Accepted

## Context
FR-36/FR-37 require documented and tested gateway failure modes: OPA down, Redis down, audit DB down. SR-5 requires deny-all default config. We must decide the degraded behavior.

## Options considered
1. **Fail closed (deny) for all downstream failures** — safest, matches "fail closed in the gateway" principle.
2. **Allow-with-buffer** — more available but risks letting compromised calls through.
3. **Configurable per-sink** — flexible but more complex.

## Decision
Fail closed by default (deny). `audit.degraded` is configurable (`deny` | `allow-with-buffer`, default `deny`). OPA down → deny. Redis down → approvals fail closed. Audit DB down → fail closed (default deny).

## Consequences
- Availability sacrificed for security (aligned with product mission).
- Operators must monitor OPA/Redis/audit DB health; degraded mode is visible in audit logs.

## Reviewers
Tech lead
