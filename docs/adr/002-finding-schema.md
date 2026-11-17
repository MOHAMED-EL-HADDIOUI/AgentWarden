# ADR-002: Finding schema

## Status
Accepted

## Context
Every finding must carry rule ID, severity, evidence (file/line/path), OWASP mapping, remediation (principle 2). Output formats: table, JSON (canonical), SARIF 2.1.0 (FR-3, FR-78). Fingerprint used for dedup (FR-37 data model).

## Decision
Adopt the canonical Finding JSON from build prompt §8.1 as the internal schema, implemented as a Pydantic v2 model (`warden_core.finding.Finding`). SARIF conversion via `Finding.to_sarif()`. Fingerprint = `sha256(rule_id|file|path|quote)`. Source enum: static|policy|llm|intel.

## Consequences
- Single source of truth for findings across CLI, API, dashboard, Action.
- Schema changes require updating Pydantic model + SARIF mapping + golden files.
- All finding loads validated by Pydantic (build prompt code standards).

## Reviewers
Tech lead
