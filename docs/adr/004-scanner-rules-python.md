# ADR-004: Scanner rule implementation language — Python (no Rego in scanner)

## Status
Accepted

## Context
FR-6 requires 25+ scanner rules with finding schema, OWASP mapping, remediation. FR-9/FR-10 require Rego packs for policy evaluation. We must decide whether scanner rules are implemented in Python or Rego (or both).

## Options considered
1. **Python rules only** (scanner) + Rego pack (gateway/policy API). Scanner and Rego can disagree only in the "warn" direction.
2. **Rego rules only** — single implementation but Rego is less expressive for string/regex heuristics and harder to test with fixture pairs.
3. **Both, duplicated** — high maintenance, risk of divergence.

## Decision
Python rules for the scanner (fast, regex-friendly, fixture-driven, 80%+ coverage). Rego pack for the policy engine/gateway (allow/deny/require_approval decisions). Scanner rules and Rego can disagree only in the "warn" direction; policy is the final gate in CI.

## Consequences
- Two rule implementations to keep in sync (mitigated by red-team harness regression tests).
- Finding schema is the single source of truth (Pydantic model + SARIF conversion).

## Reviewers
Tech lead
