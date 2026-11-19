# Story 1 — Fix the OWASP mapping to the official OWASP MCP Top 10 (2025)

## Source of truth
Fetched from https://github.com/OWASP/www-project-mcp-top-10 (README.md, `MCP01:2025`…`MCP10:2025`). Authoritative; not from memory.

## Problem
AgentWarden's 31 rules, Rego policy pack, 30 red-team attacks, and `docs/rule-catalog.md` map to an outdated/invented OWASP MCP numbering (MCP-01…MCP-10 with different meanings than the official 2025 list). The security claims are not true to the official taxonomy.

## Remap plan (31 rules)

**MCP-01 Token Mismanagement & Secret Exposure**
- AW-AUTH-001 static API key/token → MCP-01
- AW-AUTH-003 credential in committed env file → MCP-01
- AW-PRIV-002 tool logs request bodies (secrets captured) → MCP-01

**MCP-02 Privilege Escalation via Scope Creep**
- AW-PERM-001 wildcard tool allowlist → MCP-02
- AW-PERM-002 write/delete tool on read-purpose server → MCP-02

**MCP-03 Tool Poisoning**
- AW-TOOL-001 callback/exfil URL in description → MCP-03
- AW-TOOL-002 cross-tool shadowing → MCP-03
- AW-TOOL-003 name/description mismatch w/ privileged schema → MCP-03
- AW-TOOL-010 unpinned tool definition / rug-pull → MCP-03

**MCP-04 Software Supply Chain Attacks & Dependency Tampering**
- AW-PKG-001…006 (all six) → MCP-04

**MCP-05 Command Injection & Execution**
- AW-PERM-003 shell/exec capability without HITL → MCP-05

**MCP-06 Prompt Injection via Contextual Payloads**
- AW-INJ-001 instructions embedded → MCP-06
- AW-INJ-002 output declares authority → MCP-06
- AW-INJ-003 zero-width/homoglyph → MCP-06

**MCP-07 Insufficient Authentication & Authorization**
- AW-AUTH-002 no auth scheme for HTTP → MCP-07
- AW-PRIV-003 broad filesystem read → MCP-07

**MCP-08 Lack of Audit and Telemetry**
- AW-AUDIT-001 write op no logging → MCP-08
- AW-AUDIT-002 gateway missing audit sink → MCP-08

**MCP-09 Shadow MCP Servers** — no rule yet (gap tracked for Story 6)

**MCP-10 Context Injection & Over-Sharing**
- AW-PRIV-001 PII/secret in description/schema default → MCP-10

**AgentWarden additional checks** (not OWASP-labeled; explicit group)
- AW-NET-001/002/003 SSRF
- AW-PATH-001/002 path traversal
- AW-DOS-001/002 sampling DoS

## Out of scope
- Adding new rules (Story 6 covers MCP-09 Shadow MCP Servers discovery)
- Changing rule detection logic (only the `owasp` label + pack/catalog/attacks remap)
- LLM layer, gateway, audit, risk score (separate stories)

## Gherkin scenarios (spec)
Feature: Rule-to-OWASP mapping matches official OWASP MCP Top 10 (2025)
  Scenario: AW-INJ rules map to MCP-06 Prompt Injection
    Given rule AW-INJ-001/AW-INJ-002/AW-INJ-003
    Then its owasp label == "MCP-06"
  Scenario: AW-AUTH-001/AW-AUTH-003 map to MCP-01 Token Mismanagement
    Then owasp == "MCP-01"
  Scenario: AW-PERM-001/AW-PERM-002 map to MCP-02 Scope Creep
    Then owasp == "MCP-02"
  Scenario: AW-TOOL rules map to MCP-03 Tool Poisoning
    Then owasp == "MCP-03"
  Scenario: AW-PKG rules map to MCP-04 Supply Chain
    Then owasp == "MCP-04"
  Scenario: AW-PERM-003 maps to MCP-05 Command Injection
    Then owasp == "MCP-05"
  Scenario: AW-AUTH-002/AW-PRIV-003 map to MCP-07 AuthN/AuthZ
    Then owasp == "MCP-07"
  Scenario: AW-AUDIT rules map to MCP-08 Lack of Audit
    Then owasp == "MCP-08"
  Scenario: AW-PRIV-001 maps to MCP-10 Context Injection
    Then owasp == "MCP-10"
  Scenario: AW-NET/AW-PATH/AW-DOS are "additional checks" (no OWASP label)
    Then they are not labeled with any official MCP-01…MCP-10 category

## Manual QA procedure (real CLI)
1. `pip install -e packages/warden-core` (editable)
2. `warden scan fixtures/malicious --format json` → every finding's `owasp` matches the remap above
3. `warden policy evaluate fixtures/malicious --pack policies/packs/owasp-mcp-top10` → reasons cite new MCP categories
4. Confirm no finding carries `owasp` of MCP-01…MCP-10 that contradicts the remap

## Tests needed (unit)
- `tests/test_rules.py::test_rules_owasp_mapping` — assert every rule's `owasp` matches remap; assert NET/PATH/DOS carry no official MCP label
- Existing fixture tests must still pass (detection unchanged, only labels change)
