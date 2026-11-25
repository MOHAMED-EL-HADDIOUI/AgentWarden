"""Tests for opa_client (mocks subprocess so no OPA binary needed)."""

from __future__ import annotations

from warden_core.opa_client import Decision, OPAClient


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


def test_parse_http_dict_shape():
    """OPA HTTP /v1/data returns result as a dict (not the eval list shape)."""
    body = {
        "result": {
            "decision": "require_approval",
            "reasons": ["needs review"],
            "rule_ids": ["AW-PERM-003"],
        }
    }
    out = OPAClient._parse_opa_output(body)
    assert out["decision"] == Decision.REQUIRE_APPROVAL
    assert out["reasons"] == ["needs review"]
    assert out["rule_ids"] == ["AW-PERM-003"]


def test_parse_http_empty_result_fails_closed():
    out = OPAClient._parse_opa_output({})
    assert out["decision"] == Decision.DENY
    assert out["reasons"] == []


def test_eval_http_url_normalisation(monkeypatch):
    """data.warden.owasp -> /v1/data/warden/owasp (no double data. prefix)."""
    captured = {}

    class FakeResp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            import json

            return json.dumps(
                {"result": {"decision": "deny", "reasons": ["r"], "rule_ids": ["AW-X"]}}
            ).encode()

    def fake_urlopen(req, timeout=0):
        captured["url"] = req.full_url
        return FakeResp()

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    client = OPAClient(server_url="http://opa:8181")
    res = client.evaluate({"scan": {"findings": []}}, policy_path="data.warden.owasp")
    assert captured["url"] == "http://opa:8181/v1/data/warden/owasp"
    assert res.decision == Decision.DENY
    assert res.reasons == ["r"]
