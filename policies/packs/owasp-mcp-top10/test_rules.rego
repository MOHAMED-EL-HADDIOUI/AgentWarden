package warden.test_owasp

import data.warden.owasp

# Rego unit tests — run with `warden policy test` / `opa test`

test_MCP01_denies_critical_injection {
    decision := "deny" with input as {"scan": {"findings": [{"rule_id": "AW-INJ-001", "severity": "CRITICAL", "title": "ti"}]}}
    count(reasons with input as {"scan": {"findings": [{"rule_id": "AW-INJ-001", "severity": "CRITICAL", "title": "ti"}]}}) > 0
}

test_MCP02_denies_tool_poisoning {
    decision := "deny" with input as {"scan": {"findings": [{"rule_id": "AW-TOOL-001", "severity": "HIGH", "title": "ti"}]}}
}

test_MCP03_denies_known_bad_package {
    decision := "deny" with input as {"scan": {"findings": [{"rule_id": "AW-PKG-004", "severity": "CRITICAL", "title": "ti"}]}}
}

test_MCP06_denies_ssrf_metadata {
    decision := "deny" with input as {"scan": {"findings": [{"rule_id": "AW-NET-001", "severity": "CRITICAL", "title": "ti"}]}}
}

test_MCP10_requires_approval_no_audit {
    decision := "require_approval" with input as {"scan": {"findings": [{"rule_id": "AW-AUDIT-001", "severity": "MEDIUM", "title": "ti"}]}}
}

test_MCP07_allows_clean {
    decision := "allow" with input as {"scan": {"findings": []}}
}

test_deny_precedence_over_approval {
    decision := "deny" with input as {"scan": {"findings": [
        {"rule_id": "AW-PKG-004", "severity": "CRITICAL", "title": "known bad"},
        {"rule_id": "AW-AUDIT-001", "severity": "MEDIUM", "title": "no audit"}
    ]}}
}
