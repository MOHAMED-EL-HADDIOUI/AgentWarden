package warden.test_owasp

import data.warden.owasp

# Rego unit tests — run with `warden policy test` / `opa test`

test_MCP01_denies_critical_injection {
    deny with input as {"scan": {"findings": [{"rule_id": "AW-INJ-001", "severity": "CRITICAL"}]}}
    # expect deny non-empty
    count(deny with input as {"scan": {"findings": [{"rule_id": "AW-INJ-001", "severity": "CRITICAL"}]}}) > 0
}

test_MCP02_denies_tool_poisoning {
    count(deny with input as {"scan": {"findings": [{"rule_id": "AW-TOOL-001", "severity": "HIGH"}]}}) > 0
}

test_MCP03_denies_known_bad_package {
    count(deny with input as {"scan": {"findings": [{"rule_id": "AW-PKG-004", "severity": "CRITICAL"}]}}) > 0
}

test_MCP06_denies_ssrf_metadata {
    count(deny with input as {"scan": {"findings": [{"rule_id": "AW-NET-001", "severity": "CRITICAL"}]}}) > 0
}

test_MCP10_warns_no_audit {
    count(warn with input as {"scan": {"findings": [{"rule_id": "AW-AUDIT-001", "severity": "MEDIUM"}]}}) > 0
}
