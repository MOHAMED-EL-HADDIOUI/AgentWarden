"""Tests for opa_client (mocks subprocess so no OPA binary needed)."""

from __future__ import annotations

from warden_core.opa_client import OPAClient, Decision


class FakeProc:
    def __init__(self, returncode: int, stdout: str, stderr: str = "") -> None:
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def test_parse_deny(monkeypatch):
    out = {
        "result": [
            {
                "expressions": [
                    {
                        "value": {
                            "decision": "deny",
                            "reasons": ["MCP-02 tool poisoning (HIGH): title"],
                            "rule_ids": ["AW-TOOL-001"],
                        }
                    }
                ]
            }
        ]
    }
    monkeypatch.setattr(
        "warden_core.opa_client.subprocess.run",
        lambda *a, **k: FakeProc(0, json.dumps(out)),
    )
    import json

    client = OPAClient(opa_path="opa")
    res = client.evaluate({"scan": {"findings": []}})
    assert res.decision == Decision.DENY
    assert res.reasons == ["MCP-02 tool poisoning (HIGH): title"]
    assert res.rule_ids == ["AW-TOOL-001"]
    assert res.latency_ms >= 0


def test_parse_allow(monkeypatch):
    import json

    out = {
        "result": [
            {
                "expressions": [
                    {
                        "value": {
                            "decision": "allow",
                            "reasons": [],
                            "rule_ids": [],
                        }
                    }
                ]
            }
        ]
    }
    monkeypatch.setattr(
        "warden_core.opa_client.subprocess.run",
        lambda *a, **k: FakeProc(0, json.dumps(out)),
    )
    client = OPAClient(opa_path="opa")
    res = client.evaluate({"scan": {"findings": []}})
    assert res.decision == Decision.ALLOW


def test_opa_binary_missing(monkeypatch):
    monkeypatch.setattr(
        "warden_core.opa_client.subprocess.run",
        lambda *a, **k: (_ for _ in ()).throw(FileNotFoundError("opa")),
    )
    client = OPAClient(opa_path="opa")
    try:
        client.evaluate({"scan": {"findings": []}})
        assert False, "expected RuntimeError"
    except RuntimeError as e:
        assert "opa binary not found" in str(e)
