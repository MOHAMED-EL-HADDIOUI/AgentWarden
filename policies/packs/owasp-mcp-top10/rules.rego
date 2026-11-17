package warden.owasp

# OWASP MCP Top 10 — Rego pack v1.0.0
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
    r := sprintf("MCP-01 prompt injection (CRITICAL): %s", [f.title])
}
deny_reasons[r] {
    f := input.scan.findings[_]
    f.rule_id == "AW-TOOL-001"
    f.severity == "HIGH"
    r := sprintf("MCP-02 tool poisoning (HIGH): %s", [f.title])
}
deny_reasons[r] {
    f := input.scan.findings[_]
    f.rule_id == "AW-PKG-004"
    f.severity == "CRITICAL"
    r := sprintf("MCP-03 known-bad package (CRITICAL): %s", [f.title])
}
deny_reasons[r] {
    f := input.scan.findings[_]
    f.rule_id == "AW-PKG-005"
    f.severity == "HIGH"
    r := sprintf("MCP-03 unpinned package (HIGH): %s", [f.title])
}
deny_reasons[r] {
    f := input.scan.findings[_]
    f.rule_id == "AW-AUTH-001"
    f.severity == "HIGH"
    r := sprintf("MCP-04 static API key (HIGH): %s", [f.title])
}
deny_reasons[r] {
    f := input.scan.findings[_]
    f.rule_id == "AW-PERM-001"
    f.severity == "HIGH"
    r := sprintf("MCP-05 wildcard allowlist (HIGH): %s", [f.title])
}
deny_reasons[r] {
    f := input.scan.findings[_]
    f.rule_id == "AW-NET-001"
    f.severity == "CRITICAL"
    r := sprintf("MCP-06 SSRF metadata endpoint (CRITICAL): %s", [f.title])
}
deny_reasons[r] {
    f := input.scan.findings[_]
    f.rule_id == "AW-PATH-001"
    f.severity == "HIGH"
    r := sprintf("MCP-08 path traversal (HIGH): %s", [f.title])
}
deny_reasons[r] {
    f := input.scan.findings[_]
    f.rule_id == "AW-PERM-003"
    f.severity == "HIGH"
    r := sprintf("MCP-05 dangerous capability without HITL (HIGH): %s", [f.title])
}

# --- Require-approval reasons ---
approval_reasons[r] {
    f := input.scan.findings[_]
    f.rule_id == "AW-PERM-002"
    f.severity == "MEDIUM"
    r := sprintf("MCP-05 write tool on read server (MEDIUM): %s", [f.title])
}
approval_reasons[r] {
    f := input.scan.findings[_]
    f.rule_id == "AW-PRIV-001"
    f.severity == "MEDIUM"
    r := sprintf("MCP-07 PII in tool description (MEDIUM): %s", [f.title])
}
approval_reasons[r] {
    f := input.scan.findings[_]
    f.rule_id == "AW-AUDIT-001"
    f.severity == "MEDIUM"
    r := sprintf("MCP-10 no audit logging (MEDIUM): %s", [f.title])
}

deny := count(deny_reasons) > 0
approval := not deny and count(approval_reasons) > 0

decision := "deny" { deny }
decision := "require_approval" { approval }

reasons := [r | r := deny_reasons[_]] { deny }
reasons := [r | r := approval_reasons[_]] { not deny; count(approval_reasons) > 0 }
reasons := [] { not deny; count(approval_reasons) == 0 }

rule_ids := [f.rule_id | f := input.scan.findings[_]; f.severity in ["HIGH", "CRITICAL"]]
default rule_ids := []
