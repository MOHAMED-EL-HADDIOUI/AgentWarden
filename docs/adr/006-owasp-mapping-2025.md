# ADR-006: Remap rules to the official OWASP MCP Top 10 (2025)

## Status
Accepted

## Context
AgentWarden's 26 rules, Rego policy pack, 30 red-team attacks, and `docs/rule-catalog.md` mapped to an invented/outdated OWASP MCP numbering (MCP-01…MCP-10 whose meanings did not match the official taxonomy). The security claims were not true to the authoritative OWASP MCP Top 10.

## Decision
Remap all rules, the policy pack, the attacks suite, and the rule catalog to the official OWASP MCP Top 10 (2025), source: https://github.com/OWASP/www-project-mcp-top-10 (`MCP01:2025`…`MCP10:2025`). Bump the Rego pack version from v1.0.0 to v2.0.0.

Source snapshot: commit `165fe0f78ef104459237b4a8e0f6e78db9b02391`, fetched 2026-11-18. The mapping below uses the official short titles; no descriptive text is copied (CC BY-NC-SA 4.0 attribution retained via the link above).

Rules that fit no official OWASP MCP category (SSRF, path traversal, sampling DoS) are placed in an explicit "AgentWarden additional checks" group and carry no `MCP-` label — they are not mislabeled as OWASP.

## Mapping (rule → OWASP category)

| OWASP MCP (2025) | Rule IDs |
|---|---|
| MCP-01 Token Mismanagement & Secret Exposure | AW-AUTH-001, AW-AUTH-003, AW-PRIV-002 |
| MCP-02 Privilege Escalation via Scope Creep | AW-PERM-001, AW-PERM-002 |
| MCP-03 Tool Poisoning | AW-TOOL-001, AW-TOOL-002, AW-TOOL-003, AW-TOOL-010 |
| MCP-04 Software Supply Chain Attacks & Dependency Tampering | AW-PKG-001..006 |
| MCP-05 Command Injection & Execution | AW-PERM-003 |
| MCP-06 Prompt Injection via Contextual Payloads | AW-INJ-001, AW-INJ-002, AW-INJ-003 |
| MCP-07 Insufficient Authentication & Authorization | AW-AUTH-002, AW-PRIV-003 |
| MCP-08 Lack of Audit and Telemetry | AW-AUDIT-001, AW-AUDIT-002 |
| MCP-09 Shadow MCP Servers | AW-CFG-001 |
| MCP-10 Context Injection & Over-Sharing | AW-PRIV-001 |

AgentWarden additional checks (no OWASP label): AW-NET-001/002/003 (SSRF), AW-PATH-001/002 (path traversal), AW-DOS-001/002 (sampling DoS).

## Consequences
- Positive: security claims now true to the authoritative OWASP taxonomy; pack and catalog consistent.
- Negative: `test_rules_have_metadata` relaxed to allow empty `owasp` for additional checks; any external consumers keyed on the old MCP numbering must be updated.
- MCP-09 Shadow MCP Servers is now covered by AW-CFG-001 (unpinned/remote launch source with no declared tool list).

## Related
- docs/rule-catalog.md (regenerated)
- policies/packs/owasp-mcp-top10/rules.rego (v2.0.0)
- attacks/suite.yaml (30 attacks remapped)
