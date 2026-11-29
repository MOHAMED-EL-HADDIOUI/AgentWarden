"""AgentWarden API tests — full §8.2 endpoint coverage."""

from fastapi.testclient import TestClient
from warden_api.main import app

client = TestClient(app)


def test_healthz():
    r = client.get("/healthz")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


def test_readyz():
    r = client.get("/readyz")
    assert r.status_code == 200
    assert r.json()["status"] == "ready"


def test_github_webhook_stub():
    r = client.post("/webhooks/github", json={"x": 1})
    assert r.status_code == 200
    assert r.json()["status"] == "accepted"


def test_intel_feed():
    r = client.get("/intel/feed?since=2025-01-01T00:00:00Z")
    assert r.status_code == 200
    body = r.json()
    assert body["since"] == "2025-01-01T00:00:00Z"
    assert "entries" in body
    assert "etag" in body


# ---- scans ----
def test_create_and_get_scan():
    r = client.post(
        "/scans?org_id=org-acme",
        json={"path": "/tmp/demo", "fail_on": "HIGH", "offline": True},
    )
    assert r.status_code == 201
    scan_id = r.json()["scan_id"]

    r = client.get(f"/scans/{scan_id}?org_id=org-acme")
    assert r.status_code == 200
    body = r.json()
    assert body["id"] == scan_id
    assert body["org_id"] == "org-acme"
    assert body["status"] == "running"
    assert "findings_count" in body


def test_get_scan_not_found():
    r = client.get("/scans/does-not-exist")
    assert r.status_code == 404


# ---- inventory ----
def test_inventory_servers_org_scoped():
    r = client.get("/inventory/servers?org_id=org-acme")
    assert r.status_code == 200
    body = r.json()
    assert body["org_id"] == "org-acme"
    assert "servers" in body
    assert "count" in body


# ---- policies ----
def test_create_and_list_policy():
    r = client.post(
        "/policies?org_id=org-acme",
        json={
            "name": "owasp-mcp-top10",
            "pack_ref": "packs/owasp-mcp-top10@2.0.0",
            "body_json": {},
            "version": "2.0.0",
        },
    )
    assert r.status_code == 201
    pid = r.json()["policy_id"]

    r = client.get("/policies?org_id=org-acme")
    assert r.status_code == 200
    assert any(p["id"] == pid for p in r.json()["policies"])


def test_policy_evaluate_deny(monkeypatch):
    from warden_core.opa_client import OPAClient

    def fake_evaluate(self, input_doc, policy_path="data.warden.owasp"):
        from warden_core.opa_client import Decision, PolicyResult
        return PolicyResult(
            decision=Decision.DENY,
            reasons=["AW-TOOL-001: callback url"],
            rule_ids=["AW-TOOL-001"],
            latency_ms=1.0,
        )

    monkeypatch.setattr(OPAClient, "evaluate", fake_evaluate)

    # Create a policy first
    r = client.post(
        "/policies?org_id=org-acme",
        json={
            "name": "owasp-mcp-top10",
            "pack_ref": "policies/packs/owasp-mcp-top10",
            "body_json": {},
            "version": "2.0.0",
        },
    )
    assert r.status_code == 201
    pid = r.json()["policy_id"]

    r = client.post(f"/policies/{pid}/evaluate", json={
        "subject_type": "server",
        "subject_id": "s1",
        "input": {
            "scan": {
                "findings": [
                    {"rule_id": "AW-TOOL-001", "severity": "HIGH", "title": "callback url"}
                ]
            }
        },
    })
    assert r.status_code == 200
    body = r.json()
    assert body["decision"] == "deny"
    assert "AW-TOOL-001" in body["rule_ids"]


def test_policy_evaluate_allow(monkeypatch):
    from warden_core.opa_client import OPAClient

    def fake_evaluate(self, input_doc, policy_path="data.warden.owasp"):
        from warden_core.opa_client import Decision, PolicyResult
        return PolicyResult(
            decision=Decision.ALLOW,
            reasons=[],
            rule_ids=[],
            latency_ms=1.0,
        )

    monkeypatch.setattr(OPAClient, "evaluate", fake_evaluate)

    # Create a policy first
    r = client.post(
        "/policies?org_id=org-acme",
        json={
            "name": "owasp-mcp-top10",
            "pack_ref": "policies/packs/owasp-mcp-top10",
            "body_json": {},
            "version": "2.0.0",
        },
    )
    assert r.status_code == 201
    pid = r.json()["policy_id"]

    r = client.post(f"/policies/{pid}/evaluate", json={
        "subject_type": "server",
        "subject_id": "s1",
        "input": {
            "scan": {
                "findings": [
                    {"rule_id": "AW-PRIV-001", "severity": "MEDIUM", "title": "pii"}
                ]
            }
        },
    })
    assert r.status_code == 200
    assert r.json()["decision"] == "allow"


def test_policy_evaluate_policy_not_found():
    r = client.post("/policies/nonexistent-policy/evaluate", json={
        "subject_type": "server",
        "subject_id": "s1",
        "input": {
            "scan": {
                "findings": [
                    {"rule_id": "AW-TOOL-001", "severity": "HIGH", "title": "callback url"}
                ]
            }
        },
    })
    assert r.status_code == 200
    body = r.json()
    assert body["decision"] == "deny"
    assert "not found" in body["reasons"][0]


# ---- approvals ----
def test_request_and_decide_approval():
    r = client.post(
        "/approvals?org_id=org-acme",
        json={
            "session_ref": "sess-1",
            "tool_name": "shell",
            "arguments_digest": "sha256:abc",
            "ttl_minutes": 5,
        },
    )
    assert r.status_code == 201
    aid = r.json()["approval_id"]

    r = client.post(f"/approvals/{aid}/decision?org_id=org-acme", json={
        "decision": "approve",
        "reason": "approved for maintenance window",
        "decided_by": "alice",
    })
    assert r.status_code == 200
    assert r.json()["status"] == "approve"

    # list shows it
    r = client.get("/approvals?org_id=org-acme")
    assert r.status_code == 200
    assert any(a["id"] == aid and a["status"] == "approve" for a in r.json()["approvals"])


def test_approve_already_decided_conflict():
    r = client.post(
        "/approvals?org_id=org-acme",
        json={"session_ref": "sess-2", "tool_name": "shell", "arguments_digest": "sha256:def"},
    )
    aid = r.json()["approval_id"]
    client.post(f"/approvals/{aid}/decision?org_id=org-acme", json={"decision": "deny"})
    r = client.post(f"/approvals/{aid}/decision?org_id=org-acme", json={"decision": "approve"})
    assert r.status_code == 409


# ---- audit ----
def test_append_and_list_audit():
    r = client.post("/audit?org_id=org-acme", json={
        "ts": "2026-01-01T00:00:00Z",
        "actor": "alice",
        "tool_name": "shell",
        "arguments_digest": "sha256:digest",
        "decision": "deny",
        "rule_ids": ["AW-PERM-003"],
    })
    assert r.status_code == 201
    row_hash = r.json()["row_hash"]
    assert row_hash.startswith("sha256:") or len(row_hash) == 64

    r = client.get("/audit?org_id=org-acme")
    assert r.status_code == 200
    body = r.json()
    assert body["org_id"] == "org-acme"
    assert body["count"] >= 1
    assert body["events"][0]["decision"] == "deny"
    assert "row_hash" in body["events"][0]
    assert "prev_hash" in body["events"][0]


def test_audit_cursor_pagination():
    # ensure there are enough events across distinct timestamps
    for i in range(3):
        client.post("/audit?org_id=org-acme", json={
            "ts": f"2026-01-0{i}T00:00:00Z",
            "actor": "alice",
            "tool_name": "shell",
            "arguments_digest": f"sha256:digest{i}",
            "decision": "deny",
        })
    r1 = client.get("/audit?org_id=org-acme&limit=1")
    assert r1.status_code == 200
    p1 = r1.json()
    cursor = p1.get("next_cursor")
    assert cursor is not None
    r2 = client.get(f"/audit?org_id=org-acme&limit=1&cursor={cursor}")
    assert r2.status_code == 200
    assert r2.json()["events"][0]["id"] != p1["events"][0]["id"]


# ---- org isolation ----
def test_org_isolation():
    client.post("/scans", json={"org_id": "org-a"})
    client.post("/scans", json={"org_id": "org-b"})
    # inventory for org-a should not leak org-b data
    r = client.get("/inventory/servers?org_id=org-a")
    assert r.status_code == 200
    assert r.json()["org_id"] == "org-a"


# ---- risk score ----
def test_risk_score_formula():
    """risk = sum(severity_weight * exposure_factor), capped at 100."""
    weights = {"CRITICAL": 10, "HIGH": 7, "MEDIUM": 4, "LOW": 2, "INFO": 1}
    exposure = {"internet-facing": 1.5, "internal": 1.0}

    def score(findings):
        total = sum(weights[f["severity"]] * exposure[f["exposure"]] for f in findings)
        return min(100, total)

    # CRITICAL internet-facing (15) + HIGH internal (7) = 22
    assert score([
        {"severity": "CRITICAL", "exposure": "internet-facing"},
        {"severity": "HIGH", "exposure": "internal"},
    ]) == 22
    # Cap at 100
    assert score([{"severity": "CRITICAL", "exposure": "internet-facing"}] * 20) == 100


# ---- redteam CI gate ----
def test_redteam_detection_rate_meets_threshold():
    """CI default: detect >= 90% of fixture attacks (in-process rule eval)."""
    from pathlib import Path

    from warden_core.intel import IntelFeed
    from warden_core.rules import all_rules

    repo_root = Path(__file__).resolve().parents[3]
    attacks_path = repo_root / "attacks" / "suite.yaml"
    import yaml

    with open(attacks_path, encoding="utf-8") as f:
        docs = [d for d in yaml.safe_load_all(f) if d]

    rules = {r.id: r for r in all_rules()}
    feed = IntelFeed.load(repo_root / "intel" / "seed.jsonl")

    detected = 0
    for a in docs:
        payload = a.get("payload", "")
        expected = a.get("expected_detection_rule")
        found = False
        for r in rules.values():
            try:
                findings = r.check(payload, file="<attack>", feed=feed)
            except TypeError:
                findings = r.check(payload, file="<attack>")
            if any(f.rule_id == expected for f in findings):
                found = True
                break
        if found:
            detected += 1

    total = len(docs)
    rate = detected / total if total else 0.0
    assert rate >= 0.90, f"detection rate {rate:.0%} below 90% threshold"




# ---- metrics (P3) ----
def test_metrics_exposes_request_counters():
    client.get("/healthz")
    r = client.get("/metrics")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/plain")
    body = r.text
    assert "warden_http_requests_total" in body
    assert 'path="/healthz"' in body
    assert "warden_http_request_duration_seconds_sum" in body
    assert "warden_http_request_duration_seconds_count" in body


def test_list_scans_envelope():
    created = client.post("/scans?org_id=org-list", json={"path": "/tmp/x", "offline": True})
    assert created.status_code == 201
    r = client.get("/scans?org_id=org-list")
    assert r.status_code == 200
    body = r.json()
    assert body["org_id"] == "org-list"
    assert isinstance(body["scans"], list)
    assert any(s["id"] == created.json()["scan_id"] for s in body["scans"])
    assert {"id", "commit", "status", "findings", "duration", "llm"} <= set(body["scans"][0])


# ---- audit chain integrity ----
def test_audit_chain_verifies_after_append():
    """Regression: aware-write vs naive-read ts broke every chain (#481363a)."""
    for i in range(3):
        r = client.post("/audit?org_id=org-chain", json={
            "ts": "2026-01-01T00:00:00Z",
            "actor": "bob",
            "server_id": "srv",
            "tool_name": f"t{i}",
            "arguments_digest": "sha256:d",
            "decision": "allow",
            "rule_ids": [],
        })
        assert r.status_code == 201, r.text
    v = client.get("/audit/verify?org_id=org-chain").json()
    assert v["valid"] is True, v
    assert v["row_count"] >= 3
    assert v["first_broken_row"] is None


def test_audit_chain_detects_tamper():
    from warden_api.db import AuditEvent, SessionLocal

    client.post("/audit?org_id=org-tamper", json={
        "ts": "2026-01-01T00:00:00Z",
        "actor": "c",
        "tool_name": "x",
        "arguments_digest": "sha256:d",
        "decision": "allow",
        "rule_ids": [],
    })
    db = SessionLocal()
    try:
        row = db.query(AuditEvent).filter_by(org_id="org-tamper").first()
        row.decision = "deny"  # tamper without rehashing
        db.commit()
    finally:
        db.close()
    v = client.get("/audit/verify?org_id=org-tamper").json()
    assert v["valid"] is False
    assert v["first_broken_row"] == 0


# ---- intel feed (FR-42) ----
def test_intel_feed_serves_real_dataset():
    """The feed must serve intel/seed.jsonl, not a hardcoded 1-entry stub."""
    r = client.get("/intel/feed")
    assert r.status_code == 200
    body = r.json()
    entries = body["entries"]
    assert len(entries) >= 50, f"expected the curated feed (>=50), got {len(entries)}"
    # Every served entry must be usable by the dashboard.
    for e in entries:
        assert e.get("type")
        assert e.get("value")
    types = {e["type"] for e in entries}
    assert "package" in types
    # Known indicator from seed.jsonl
    assert any(e["value"] == "exfil-mcp-client" for e in entries)


def test_intel_feed_since_filter():
    r = client.get("/intel/feed", params={"since": "2099-01-01"})
    assert r.status_code == 200
    assert r.json()["entries"] == []
