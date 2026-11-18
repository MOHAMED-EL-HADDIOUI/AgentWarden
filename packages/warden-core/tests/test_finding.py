"""Tests for the Finding schema: fingerprint, SARIF output. Network-free."""

from __future__ import annotations

from warden_core.finding import Evidence, Finding, Severity


def _mk_finding(**overrides) -> Finding:
    data = {
        "rule_id": "AW-NET-001",
        "severity": Severity.CRITICAL,
        "owasp": "MCP-06",
        "title": "SSRF to metadata",
        "evidence": Evidence(
            file="mcp.json", path="servers[0].command", quote="169.254.169.254"
        ),
        "remediation": "Block outbound requests to link-local/metadata IPs.",
    }
    data.update(overrides)
    return Finding(**data)


def test_fingerprint_computed_when_missing() -> None:
    f = _mk_finding()
    assert f.fingerprint is not None
    assert f.fingerprint.startswith("sha256:")


def test_fingerprint_respected_when_provided() -> None:
    f = _mk_finding(fingerprint="custom:abc123")
    assert f.fingerprint == "custom:abc123"


def test_to_sarif_levels() -> None:
    f = _mk_finding(
        evidence=Evidence(
            file="mcp.json", path="servers[0].command", quote="169.254.169.254", line=3
        )
    )
    sarif = f.to_sarif()
    assert sarif["ruleId"] == "AW-NET-001"
    assert sarif["level"] == "error"
    assert sarif["message"]["text"] == "SSRF to metadata"
    assert sarif["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "mcp.json"
    assert sarif["locations"][0]["physicalLocation"]["region"]["startLine"] == 3
    assert sarif["properties"]["owasp"] == "MCP-06"
    assert sarif["properties"]["source"] == "static"


def test_to_sarif_low_severity_note() -> None:
    f = _mk_finding(
        rule_id="AW-PKG-002",
        severity=Severity.LOW,
        owasp="MCP-03",
        title="new package",
        evidence=Evidence(file="package.json", path="deps.foo"),
    )
    assert f.to_sarif()["level"] == "note"
