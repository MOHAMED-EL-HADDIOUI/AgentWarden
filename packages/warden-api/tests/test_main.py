"""API smoke tests."""

from warden_api.main import app


def test_healthz():
    from fastapi.testclient import TestClient

    client = TestClient(app)
    r = client.get("/healthz")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


def test_readyz():
    from fastapi.testclient import TestClient

    client = TestClient(app)
    r = client.get("/readyz")
    assert r.status_code == 200
    assert r.json()["status"] == "ready"


def test_github_webhook_stub():
    from fastapi.testclient import TestClient

    client = TestClient(app)
    r = client.post("/webhooks/github", json={"x": 1})
    assert r.status_code == 200
    assert r.json()["status"] == "accepted"


def test_intel_feed():
    from fastapi.testclient import TestClient

    client = TestClient(app)
    r = client.get("/api/v1/intel/feed?since=2025-01-01T00:00:00Z")
    assert r.status_code == 200
    assert r.json()["since"] == "2025-01-01T00:00:00Z"
    assert "entries" in r.json()
