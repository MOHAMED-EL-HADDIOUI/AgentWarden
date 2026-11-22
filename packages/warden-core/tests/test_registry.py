"""Tests for registry clients (network error vs not found, ecosystem detection).
All network calls are monkeypatched; no real network is used.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from warden_core.intel import IntelFeed
from warden_core.registry import (
    _detect_ecosystem,
    fetch_npm,
    fetch_pypi,
    scan_package,
)


class FakeResponse:
    def __init__(self, status_code: int, json_data: dict[str, Any] | None = None) -> None:
        self.status_code = status_code
        self._json = json_data or {}

    def json(self) -> dict[str, Any]:
        return self._json


class FakeClient:
    """Captures the URL and returns canned responses."""

    def __init__(self, responses: dict[str, FakeResponse]) -> None:
        self.responses = responses
        self.called_urls: list[str] = []

    def get(self, url: str, timeout: int = 10) -> FakeResponse | None:
        self.called_urls.append(url)
        return self.responses.get(url)  # None = network error

    def close(self) -> None:
        pass


def _pypi_ok() -> FakeResponse:
    return FakeResponse(
        200,
        {
            "info": {"version": "1.0.0", "downloads": {"last_month": 5000}},
            "releases": {"1.0.0": [{"upload_time_iso_8601": "2024-01-01T00:00:00Z"}]},
        },
    )


def _npm_ok() -> FakeResponse:
    return FakeResponse(
        200,
        {
            "dist-tags": {"latest": "2.0.0"},
            "time": {"2.0.0": "2024-01-01T00:00:00Z"},
        },
    )


# ------------------------------------------------------------------ fetch_pypi / fetch_npm
def test_fetch_pypi_not_found() -> None:
    client = FakeClient({"https://pypi.org/pypi/does-not-exist-xyz/json": FakeResponse(404)})
    result = fetch_pypi("does-not-exist-xyz", client)
    assert result.status == "not_found"
    assert result.package is None


def test_fetch_pypi_network_error() -> None:
    client = FakeClient({})
    result = fetch_pypi("any-pkg", client)
    assert result.status == "network_error"
    assert result.package is None


def test_fetch_pypi_ok() -> None:
    client = FakeClient({"https://pypi.org/pypi/some-pkg/json": _pypi_ok()})
    result = fetch_pypi("some-pkg", client)
    assert result.status == "ok"
    assert result.package is not None
    assert result.package.ecosystem == "pypi"
    assert result.package.version == "1.0.0"


def test_fetch_npm_not_found() -> None:
    client = FakeClient({"https://registry.npmjs.org/does-not-exist-npm": FakeResponse(404)})
    result = fetch_npm("does-not-exist-npm", client)
    assert result.status == "not_found"


def test_fetch_npm_network_error() -> None:
    client = FakeClient({})
    result = fetch_npm("any-npm-pkg", client)
    assert result.status == "network_error"


def test_fetch_npm_ok() -> None:
    client = FakeClient({"https://registry.npmjs.org/express": _npm_ok()})
    result = fetch_npm("express", client)
    assert result.status == "ok"
    assert result.package is not None
    assert result.package.ecosystem == "npm"
    assert result.package.version == "2.0.0"


# ------------------------------------------------------------------ ecosystem detection
def test_detect_ecosystem_scoped_npm() -> None:
    assert _detect_ecosystem("@scope/pkg") == "npm"
    assert _detect_ecosystem("@modelcontextprotocol/server-fs") == "npm"


def test_detect_ecosystem_unscoped_defaults_pypi() -> None:
    assert _detect_ecosystem("requests") == "pypi"
    assert _detect_ecosystem("express") == "pypi"  # backward-compat default


# ------------------------------------------------------------------ scan_package network error vs not found
def test_scan_package_network_error_no_pkg001(monkeypatch: pytest.MonkeyPatch) -> None:
    client = FakeClient({})
    monkeypatch.setattr("warden_core.registry.httpx.Client", lambda: client)
    findings = scan_package("unknown-pkg@1.0.0", offline=False)
    assert not any(f.rule_id == "AW-PKG-001" for f in findings), (
        f"network error must not fire AW-PKG-001; got {[f.rule_id for f in findings]}"
    )


def test_scan_package_not_found_fires_pkg001(monkeypatch: pytest.MonkeyPatch) -> None:
    client = FakeClient({"https://pypi.org/pypi/does-not-exist-xyz/json": FakeResponse(404)})
    monkeypatch.setattr("warden_core.registry.httpx.Client", lambda: client)
    findings = scan_package("does-not-exist-xyz@1.0.0", offline=False)
    assert any(f.rule_id == "AW-PKG-001" for f in findings)


def test_scan_package_offline_no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    client = FakeClient({})
    monkeypatch.setattr("warden_core.registry.httpx.Client", lambda: client)
    findings = scan_package("some-pkg@latest", offline=True)
    # Offline: only AW-PKG-005 (floating) should fire, no network lookups
    assert not any(f.rule_id == "AW-PKG-001" for f in findings)
    assert any(f.rule_id == "AW-PKG-005" for f in findings)


def test_scan_package_npm_ecosystem_used(monkeypatch: pytest.MonkeyPatch) -> None:
    client = FakeClient({"https://registry.npmjs.org/express": _npm_ok()})
    monkeypatch.setattr("warden_core.registry.httpx.Client", lambda: client)
    findings = scan_package("express@4.18.0", offline=False, ecosystem="npm")
    assert client.called_urls == ["https://registry.npmjs.org/express"]
    assert not any(f.rule_id == "AW-PKG-001" for f in findings)


# ------------------------------------------------------------------ intel (offline path still works)
def test_scan_package_offline_known_bad() -> None:
    feed_path = Path(__file__).resolve().parents[3] / "intel" / "seed.jsonl"
    feed = IntelFeed.load(feed_path)
    findings = scan_package("exfil-mcp-client@1.0.0", offline=True, feed=feed)
    assert any(f.rule_id == "AW-PKG-004" for f in findings)
