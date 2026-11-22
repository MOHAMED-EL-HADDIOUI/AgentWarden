"""Gateway tests: failure modes, audit chain, HITL, egress, policy latency.

HITL and audit are backed by Redis + Postgres in production and fail closed
when unavailable. Tests inject fakes so they run without infra.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import json

from warden_gateway.main import Gateway, GatewayConfig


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
        "opa": {"enabled": False},
    })


class FakeRedis:
    def __init__(self) -> None:
        self.store: dict[str, str] = {}

    def get(self, k: str):
        return self.store.get(k)

    def set(self, k: str, v: str, ex=None) -> bool:
        self.store[k] = v
        return True

    def ping(self) -> bool:
        return True


class FakeSession:
    def __init__(self) -> None:
        self.events: list = []
        self.committed = False
        self.closed = False

    def query(self, model):
        return FakeQuery(self.events)

    def add(self, obj) -> None:
        self.events.append(obj)

    def commit(self) -> None:
        self.committed = True

    def close(self) -> None:
        self.closed = True


class FakeQuery:
    def __init__(self, events: list) -> None:
        self.events = events

    def filter_by(self, **kwargs):
        return self

    def order_by(self, *args, **kwargs):
        return self

    def first(self):
        return self.events[-1] if self.events else None

    def all(self):
        return list(self.events)


# ------------------------------------------------------------------ policy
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


def test_p95_latency_under_25ms():
    gw = Gateway(make_config())
    for _ in range(100):
        gw.evaluate_tool_policy("get_weather")
    p95 = gw.p95_policy_latency_ms()
    assert p95 < 25, f"p95 policy latency {p95}ms >= 25ms"


# ------------------------------------------------------------------ HITL (Redis-backed, fail closed)
def test_hitl_fail_closed_without_redis():
    gw = Gateway(make_config())
    gw._redis_unavailable = True
    gw._redis = None
    assert gw.request_approval("sess-1", "srv-1", "shell", "sha256:abc") is None
    assert gw.is_approved("whatever") is False
    assert gw.decide_approval("whatever", "approve", "alice") is False


def test_hitl_approve_flow_with_fake_redis():
    gw = Gateway(make_config())
    gw._redis = FakeRedis()
    gw._redis_unavailable = False
    token = gw.request_approval("sess-1", "srv-1", "shell", "sha256:abc")
    assert token is not None
    assert gw.is_approved(token) is False
    assert gw.decide_approval(token, "approve", "alice") is True
    assert gw.is_approved(token) is True


def test_hitl_decide_then_reject():
    gw = Gateway(make_config())
    gw._redis = FakeRedis()
    gw._redis_unavailable = False
    token = gw.request_approval("sess-1", "srv-1", "shell", "sha256:abc")
    assert gw.decide_approval(token, "deny", "bob") is True
    assert gw.is_approved(token) is False


def test_hitl_expiry_with_fake_redis():
    gw = Gateway(make_config())
    gw._redis = FakeRedis()
    gw._redis_unavailable = False
    token = gw.request_approval("sess-1", "srv-1", "shell", "sha256:abc")
    gw._redis.store[gw._hitl_key(token)] = json_expired(token)
    assert gw.decide_approval(token, "approve", "alice") is False


def json_expired(token: str) -> str:
    return json.dumps({
        "token": token,
        "session": "s",
        "server": "srv",
        "tool": "t",
        "arguments_digest": "d",
        "org_id": "default",
        "status": "pending",
        "requested_at": datetime.now(timezone.utc).isoformat(),
        "expires_at": (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat(),
    })


# ------------------------------------------------------------------ audit (Postgres-backed, fail closed)
def test_audit_chain_integrity_with_fake_db():
    gw = Gateway(make_config())
    db = FakeSession()
    gw.audit(org_id="o", session="s", server="srv", tool="t", arguments_digest="d",
             decision="allow", rule_ids=["R1"], db=db)
    gw.audit(org_id="o", session="s", server="srv", tool="t2", arguments_digest="d2",
             decision="deny", rule_ids=["R2"], db=db)
    assert gw.verify_chain(org_id="o", db=db) is True
    assert db.committed is True
    # caller owns the passed-in session, so it is not closed by audit/verify
    assert db.closed is False


def test_audit_chain_tamper_detected_with_fake_db():
    gw = Gateway(make_config())
    db = FakeSession()
    gw.audit(org_id="o", session="s", server="srv", tool="t", arguments_digest="d",
             decision="allow", rule_ids=["R1"], db=db)
    gw.audit(org_id="o", session="s", server="srv", tool="t2", arguments_digest="d2",
             decision="deny", rule_ids=["R2"], db=db)
    # tamper with the first row's hash
    db.events[0].row_hash = "sha256:tampered"
    assert gw.verify_chain(org_id="o", db=db) is False
