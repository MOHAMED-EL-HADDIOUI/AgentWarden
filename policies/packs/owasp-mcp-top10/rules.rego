package warden.owasp

import future.keywords.in

# OWASP MCP Top 10 — Rego pack v2.0.0
# Categories remapped to the official OWASP MCP Top 10 (2025):
#   MCP-01 Token Mismanagement & Secret Exposure
#   MCP-02 Privilege Escalation via Scope Creep
#   MCP-03 Tool Poisoning
#   MCP-04 Software Supply Chain Attacks & Dependency Tampering
#   MCP-05 Command Injection & Execution
#   MCP-06 Prompt Injection via Contextual Payloads
#   MCP-07 Insufficient Authentication & Authorization
#   MCP-08 Lack of Audit and Telemetry
#   MCP-09 Shadow MCP Servers
#   MCP-10 Context Injection & Over-Sharing
#
# AgentWarden additional checks (SSRF, path traversal, sampling DoS) fit no
# official OWASP MCP category and are labeled "additional check" here.
#
# Structured policy output:
#   decision: "allow" | "deny" | "require_approval"
#   reasons:  [string, ...]
#   rule_ids: [string, ...]
#
# Policy is the final gate in CI. Scanner rules and Rego can disagree only
# in the "warn" direction. Deny > require_approval > allow.

default decision := "allow"
default reasons := []
default rule_ids := []

findings[f] {
    f := input.scan.findings[_]
}

# --- Deny (blocking) reasons ---
deny_reasons[r] {
    f := input.scan.findings[_]
    f.rule_id == "AW-INJ-001"
    f.severity == "CRITICAL"
    r := sprintf("MCP-06 prompt injection (CRITICAL): %s", [f.title])
}
deny_reasons[r] {
    f := input.scan.findings[_]
    f.rule_id == "AW-TOOL-001"
    f.severity == "HIGH"
    r := sprintf("MCP-03 tool poisoning (HIGH): %s", [f.title])
}
deny_reasons[r] {
    f := input.scan.findings[_]
    f.rule_id == "AW-PKG-004"
    f.severity == "CRITICAL"
    r := sprintf("MCP-04 known-bad package (CRITICAL): %s", [f.title])
}
deny_reasons[r] {
    f := input.scan.findings[_]
    f.rule_id == "AW-PKG-005"
    f.severity == "HIGH"
    r := sprintf("MCP-04 unpinned package (HIGH): %s", [f.title])
}
deny_reasons[r] {
    f := input.scan.findings[_]
    f.rule_id == "AW-AUTH-001"
    f.severity == "HIGH"
    r := sprintf("MCP-01 static API key (HIGH): %s", [f.title])
}
deny_reasons[r] {
    f := input.scan.findings[_]
    f.rule_id == "AW-PERM-001"
    f.severity == "HIGH"
    r := sprintf("MCP-02 wildcard allowlist (HIGH): %s", [f.title])
}
deny_reasons[r] {
    f := input.scan.findings[_]
    f.rule_id == "AW-PERM-003"
    f.severity == "HIGH"
    r := sprintf("MCP-05 dangerous capability without HITL (HIGH): %s", [f.title])
}

# Additional checks (not OWASP-labeled) still fail closed as deny.
deny_reasons[r] {
    f := input.scan.findings[_]
    f.rule_id == "AW-NET-001"
    f.severity == "CRITICAL"
    r := sprintf("additional check: SSRF metadata endpoint (CRITICAL): %s", [f.title])
}
deny_reasons[r] {
    f := input.scan.findings[_]
    f.rule_id == "AW-PATH-001"
    f.severity == "HIGH"
    r := sprintf("additional check: path traversal (HIGH): %s", [f.title])
}

# --- Require-approval reasons ---
approval_reasons[r] {
    f := input.scan.findings[_]
    f.rule_id == "AW-PERM-002"
    f.severity == "MEDIUM"
    r := sprintf("MCP-02 write tool on read server (MEDIUM): %s", [f.title])
}
approval_reasons[r] {
    f := input.scan.findings[_]
    f.rule_id == "AW-PRIV-001"
    f.severity == "MEDIUM"
    r := sprintf("MCP-10 PII in tool description (MEDIUM): %s", [f.title])
}
approval_reasons[r] {
    f := input.scan.findings[_]
    f.rule_id == "AW-AUDIT-001"
    f.severity == "MEDIUM"
    r := sprintf("MCP-08 no audit logging (MEDIUM): %s", [f.title])
}

deny := count(deny_reasons) > 0
approval := count(approval_reasons) > 0 {
    not deny
}

decision := "deny" { deny }
decision := "require_approval" { approval }

reasons := [r | r := deny_reasons[_]] { deny }
reasons := [r | r := approval_reasons[_]] { not deny; count(approval_reasons) > 0 }
reasons := [] { not deny; count(approval_reasons) == 0 }

rule_ids := [f.rule_id | f := input.scan.findings[_]; f.severity in ["HIGH", "CRITICAL"]]
