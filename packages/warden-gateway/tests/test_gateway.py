"""Gateway tests: failure modes, audit chain, HITL, egress, policy latency."""

from __future__ import annotations

from warden_gateway.main import Gateway, GatewayConfig, AuditEvent


def make_config() -> GatewayConfig:
    return GatewayConfig({
        "version": 1,
        "transport": "http",
        "tool_policy": {
            "default": "deny",
            "rules": [
                {"tool": "get_weather", "decision": "allow"},
                {"tool": "shell", "decision": "require_approval"},
            ],
        },
        "egress": {"allowlist": ["api.open-meteo.com:443"], "default_deny": True},
        "hitl": {"ttl_minutes": 5, "approver": "dashboard"},
        "audit": {"sink": "postgresql", "store_args": False, "degraded": "deny"},
    })


def test_default_deny_unknown_tool():
    gw = Gateway(make_config())
    pol = gw.evaluate_tool_policy("mystery_tool")
    assert pol["decision"] == "deny"


def test_allow_known_tool():
    gw = Gateway(make_config())
    pol = gw.evaluate_tool_policy("get_weather")
    assert pol["decision"] == "allow"


def test_require_approval_tool():
    gw = Gateway(make_config())
    pol = gw.evaluate_tool_policy("shell")
    assert pol["decision"] == "require_approval"


def test_egress_allowlist():
    gw = Gateway(make_config())
    assert gw.check_egress("api.open-meteo.com", 443) is True
    assert gw.check_egress("evil.example.com", 443) is False
    assert gw.check_egress("169.254.169.254", 80) is False


def test_hitl_approve_then_deny():
    gw = Gateway(make_config())
    token = gw.request_approval("sess-1", "srv-1", "shell", "sha256:abc")
    assert gw.is_approved(token) is False
    assert gw.decide_approval(token, "approve", "alice") is True
    assert gw.is_approved(token) is True


def test_hitl_expiry():
    from datetime import datetime, timedelta, timezone

    gw = Gateway(make_config())
    token = gw.request_approval("sess-1", "srv-1", "shell", "sha256:abc")
    gw._pending_approvals[token]["expires_at"] = (
        datetime.now(timezone.utc) - timedelta(minutes=1)
    ).isoformat()
    assert gw.decide_approval(token, "approve", "alice") is False


def test_audit_chain_integrity():
    gw = Gateway(make_config())
    gw.audit(org_id="o", session="s", server="srv", tool="t", arguments_digest="d",
             decision="allow", rule_ids=["R1"])
    gw.audit(org_id="o", session="s", server="srv", tool="t2", arguments_digest="d2",
             decision="deny", rule_ids=["R2"])
    assert gw.verify_chain() is True


def test_audit_chain_tamper_detected():
    gw = Gateway(make_config())
    gw.audit(org_id="o", session="s", server="srv", tool="t", arguments_digest="d",
             decision="allow", rule_ids=["R1"])
    gw.audit(org_id="o", session="s", server="srv", tool="t2", arguments_digest="d2",
             decision="deny", rule_ids=["R2"])
    # tamper with first event's hash
    gw._audit_chain[0].row_hash = "sha256:tampered"
    assert gw.verify_chain() is False


def test_p95_latency_under_25ms():
    gw = Gateway(make_config())
    for _ in range(100):
        gw.evaluate_tool_policy("get_weather")
    p95 = gw.p95_policy_latency_ms()
    assert p95 < 25, f"p95 policy latency {p95}ms >= 25ms"


def test_export_ndjson():
    gw = Gateway(make_config())
    gw.audit(org_id="o", session="s", server="srv", tool="t", arguments_digest="d",
             decision="allow", rule_ids=["R1"])
    out = gw.export_ndjson()
    lines = [l for l in out.splitlines() if l.strip()]
    assert len(lines) == 1
    import json
    obj = json.loads(lines[0])
    assert obj["row_hash"].startswith("sha256:")
    assert obj["decision"] == "allow"
