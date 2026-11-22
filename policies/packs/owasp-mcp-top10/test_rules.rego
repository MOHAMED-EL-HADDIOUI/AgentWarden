package warden.test_owasp

import data.warden.owasp
import data.warden.tool_policy

# Rego unit tests — run with `warden policy test` / `opa test --v0-compatible`.
# Pattern is bind-then-compare: `x := <expr> with input as {...}` followed by an
# assertion on `x`. Writing `expr with input as {...} == "y"` binds `with` to the
# comparison and only checks truthiness, so it passes for any non-empty decision.

test_MCP01_denies_critical_injection {
    decision := owasp.decision with input as {"scan": {"findings": [{"rule_id": "AW-INJ-001", "severity": "CRITICAL", "title": "ti"}]}}
    decision == "deny"
}

test_MCP01_reports_reason {
    reasons := owasp.reasons with input as {"scan": {"findings": [{"rule_id": "AW-INJ-001", "severity": "CRITICAL", "title": "ti"}]}}
    count(reasons) > 0
}

test_MCP02_denies_tool_poisoning {
    decision := owasp.decision with input as {"scan": {"findings": [{"rule_id": "AW-TOOL-001", "severity": "HIGH", "title": "ti"}]}}
    decision == "deny"
}

test_MCP03_denies_known_bad_package {
    decision := owasp.decision with input as {"scan": {"findings": [{"rule_id": "AW-PKG-004", "severity": "CRITICAL", "title": "ti"}]}}
    decision == "deny"
}

test_MCP06_denies_ssrf_metadata {
    decision := owasp.decision with input as {"scan": {"findings": [{"rule_id": "AW-NET-001", "severity": "CRITICAL", "title": "ti"}]}}
    decision == "deny"
}

test_MCP10_requires_approval_no_audit {
    decision := owasp.decision with input as {"scan": {"findings": [{"rule_id": "AW-AUDIT-001", "severity": "MEDIUM", "title": "ti"}]}}
    decision == "require_approval"
}

test_MCP10_approval_reports_reason {
    reasons := owasp.reasons with input as {"scan": {"findings": [{"rule_id": "AW-AUDIT-001", "severity": "MEDIUM", "title": "ti"}]}}
    count(reasons) > 0
}

test_MCP07_allows_clean {
    decision := owasp.decision with input as {"scan": {"findings": []}}
    decision == "allow"
}

test_clean_has_no_reasons {
    reasons := owasp.reasons with input as {"scan": {"findings": []}}
    count(reasons) == 0
}

test_deny_precedence_over_approval {
    decision := owasp.decision with input as {"scan": {"findings": [
        {"rule_id": "AW-PKG-004", "severity": "CRITICAL", "title": "known bad"},
        {"rule_id": "AW-AUDIT-001", "severity": "MEDIUM", "title": "no audit"}
    ]}}
    decision == "deny"
}

# --- Tool policy tests (data.warden.tool_policy) ---

test_tool_policy_deny_unknown {
    decision := tool_policy.decision with input as {"tool": "mystery_tool"}
    decision == "deny"
}

test_tool_policy_allow_known {
    decision := tool_policy.decision with input as {"tool": "get_weather"}
    decision == "allow"
}

test_tool_policy_require_approval_unapproved {
    decision := tool_policy.decision with input as {"tool": "shell"}
    decision == "require_approval"
}

test_tool_policy_allow_approved {
    decision := tool_policy.decision with input as {"tool": "shell", "approved": true}
    decision == "allow"
}
