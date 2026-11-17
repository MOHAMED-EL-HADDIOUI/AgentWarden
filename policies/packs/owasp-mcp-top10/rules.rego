package warden.owasp

# OWASP MCP Top 10 — Rego pack v1.0.0
# Each rule emits deny (blocking) or warn decisions. Scanner rules and Rego
# can disagree only in the "warn" direction (policy is the final gate in CI).

default deny = []
default warn = []

# Helper: findings from the scan input document
findings[f] {
    f := input.scan.findings[_]
}

# MCP-01 Prompt Injection — deny when a CRITICAL/HIGH injection finding exists
deny contains "MCP-01 prompt injection" {
    f := findings[_]
    f.rule_id == "AW-INJ-001"
    f.severity == "CRITICAL"
}

# MCP-02 Tool Poisoning / Rug Pull
deny contains "MCP-02 tool poisoning" {
    f := findings[_]
    f.rule_id == "AW-TOOL-001"
    f.severity == "HIGH"
}

warn contains "MCP-02 unpinned tool definition" {
    f := findings[_]
    f.rule_id == "AW-TOOL-010"
    f.severity in ["MEDIUM", "HIGH"]
}

# MCP-03 Supply Chain Compromise
deny contains "MCP-03 supply chain" {
    f := findings[_]
    f.rule_id == "AW-PKG-004"
    f.severity == "CRITICAL"
}

deny contains "MCP-03 unpinned package" {
    f := findings[_]
    f.rule_id == "AW-PKG-005"
    f.severity == "HIGH"
}

# MCP-04 Insufficient Authentication
deny contains "MCP-04 static API key" {
    f := findings[_]
    f.rule_id == "AW-AUTH-001"
    f.severity == "HIGH"
}

# MCP-05 Excessive Permissions
deny contains "MCP-05 wildcard allowlist" {
    f := findings[_]
    f.rule_id == "AW-PERM-001"
    f.severity == "HIGH"
}

# MCP-06 SSRF
deny contains "MCP-06 SSRF metadata endpoint" {
    f := findings[_]
    f.rule_id == "AW-NET-001"
    f.severity == "CRITICAL"
}

# MCP-07 Sensitive Data Exposure
warn contains "MCP-07 PII in tool description" {
    f := findings[_]
    f.rule_id == "AW-PRIV-001"
    f.severity == "MEDIUM"
}

# MCP-08 Path Traversal
deny contains "MCP-08 path traversal" {
    f := findings[_]
    f.rule_id == "AW-PATH-001"
    f.severity == "HIGH"
}

# MCP-09 DoS via Sampling Abuse
warn contains "MCP-09 no sampling limit" {
    f := findings[_]
    f.rule_id == "AW-DOS-001"
    f.severity == "MEDIUM"
}

# MCP-10 Inadequate Audit Logging
warn contains "MCP-10 no audit logging" {
    f := findings[_]
    f.rule_id == "AW-AUDIT-001"
    f.severity == "MEDIUM"
}
