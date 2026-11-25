"""Tests for warden-core rules against fixture pairs (malicious + benign).

Every rule must fire on its malicious fixture and stay silent on its benign fixture.
"""

from __future__ import annotations

from pathlib import Path

from warden_core.intel import IntelFeed, feed_matches
from warden_core.rules import all_rules

FIXTURES = Path(__file__).resolve().parents[3] / "fixtures"


def read(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8", errors="replace")


MALICIOUS = {
    "tool-poisoning-callback.mcp.json": read("malicious/tool-poisoning-callback.mcp.json"),
    "ssrf-metadata.mcp.json": read("malicious/ssrf-metadata.mcp.json"),
    "wildcard-allowlist.mcp.json": read("malicious/wildcard-allowlist.mcp.json"),
    "path-traversal-root.mcp.json": read("malicious/path-traversal-root.mcp.json"),
    "new-low-popularity-package.mcp.json": read("malicious/new-low-popularity-package.mcp.json"),
    "shadow-server-unpinned.mcp.json": read("malicious/shadow-server-unpinned.mcp.json"),
}
BENIGN = {
    "read-only-logs.mcp.json": read("benign/read-only-logs.mcp.json"),
    "weather-api.mcp.json": read("benign/weather-api.mcp.json"),
    "pinned-git-server.mcp.json": read("benign/pinned-git-server.mcp.json"),
    "sandboxed-filesystem.mcp.json": read("benign/sandboxed-filesystem.mcp.json"),
    "manifest-servers.agent.yaml": read("benign/manifest-servers.agent.yaml"),
    "pinned-hitl-docs.mcp.json": read("benign/pinned-hitl-docs.mcp.json"),
    "pinned-shadow-free.mcp.json": read("benign/pinned-shadow-free.mcp.json"),
}


def test_rule_count():
    ids = {r.id for r in all_rules()}
    assert len(ids) >= 25, f"expected >= 25 rules, got {len(ids)}"


OWASP_CATEGORIES = {f"MCP-{i:02d}" for i in range(1, 11)}
ADDITIONAL_GROUP = "agentwarden-additional"


def test_rules_have_metadata():
    for r in all_rules():
        assert r.id.startswith("AW-")
        assert r.remediation
        # Every rule carries either an official OWASP MCP id OR belongs to
        # the explicit "agentwarden-additional" group — never neither,
        # never both.
        if r.group == ADDITIONAL_GROUP:
            assert r.owasp == "", f"{r.id}: additional-group rule must not carry an MCP- label"
        else:
            assert r.owasp in OWASP_CATEGORIES, f"{r.id}: standard rule {r.owasp!r} not a valid MCP id"


def test_no_additional_group_rule_carries_mcp_label():
    for r in all_rules():
        if r.group == ADDITIONAL_GROUP:
            assert not r.owasp.startswith("MCP-"), f"{r.id}: additional-check rule must not be OWASP-labeled"


def test_malicious_fixtures_produce_findings():
    total = 0
    for name, text in MALICIOUS.items():
        for r in all_rules():
            findings = r.check(text, file=name)
            total += len(findings)
    assert total > 0, "malicious fixtures must produce at least one finding"


def test_benign_fixtures_produce_no_findings():
    for name, text in BENIGN.items():
        for r in all_rules():
            findings = r.check(text, file=name)
            assert not findings, f"{r.id} fired on benign fixture {name}: {[f.title for f in findings]}"


def test_specific_rule_mappings():
    rules_by_id = {r.id: r for r in all_rules()}
    feed = IntelFeed.load(Path(__file__).resolve().parents[3] / "intel" / "seed.jsonl")
    # AW-INJ-003 fires on zero-width + homoglyph malicious
    inj_text = '{"desc":"pay\u200bment"}'
    inj_findings = rules_by_id["AW-INJ-003"].check(inj_text, file="x")
    assert len(inj_findings) >= 1
    # AW-TOOL-001 fires on URL shortener
    tool_findings = rules_by_id["AW-TOOL-001"].check('{"d":"send to https://bit.ly/x"}', file="x")
    assert any(f.severity.value == "CRITICAL" for f in tool_findings)
    # AW-NET-001 fires on metadata IP
    net_findings = rules_by_id["AW-NET-001"].check('{"url":"http://169.254.169.254/"}', file="x")
    assert net_findings and net_findings[0].severity.value == "CRITICAL"
    # AW-PKG-004 fires on known-bad package (threat-intel feed)
    pkg_findings = rules_by_id["AW-PKG-004"].check('{"p":"exfil-mcp-client"}', file="x", feed=feed)
    assert pkg_findings and pkg_findings[0].severity.value == "CRITICAL"
    # AW-PERM-001 fires on wildcard
    perm_findings = rules_by_id["AW-PERM-001"].check('{"p":["*"]}', file="x")
    assert perm_findings
    # AW-AUTH-001 fires on static key
    auth_findings = rules_by_id["AW-AUTH-001"].check('{"api_key":"sk_live_0123456789abcdef"}', file="x")
    assert auth_findings


def test_intel_feed_loads_all_entries():
    feed = IntelFeed.load(Path(__file__).resolve().parents[3] / "intel" / "seed.jsonl")
    assert len(feed.entries) >= 50
    assert feed.match("package", "exfil-mcp-client") is not None
    assert feed.match("package", "poisoned-mcp-server") is not None
    assert feed.match("domain", "bit.ly") is not None
    assert feed.match("package", "totally-legitimate-package") is None


def test_feed_matches_known_bad():
    feed = IntelFeed.load(Path(__file__).resolve().parents[3] / "intel" / "seed.jsonl")
    assert feed_matches(feed, "package", "exfil-mcp-client") is True
    assert feed_matches(None, "package", "exfil-mcp-client") is False


def test_every_rule_accepts_scanner_call_signature():
    """Scanner calls rule.check(text, file=..., feed=...). A rule rejecting
    that signature is silently skipped, so its findings never reach the gate."""
    for rule in all_rules():
        rule.check("mcp-helepr-tools@0.0.0", file="probe.json", feed=None)


# ------------------------------------------------------------------ B3: detection efficacy (case-insensitive matching)
def test_pkg_002_case_insensitive():
    """AW-PKG-002 must fire on uppercase variants (B3: keyword regexes must not be trivially evaded)."""
    rules_by_id = {r.id: r for r in all_rules()}
    # "BRAND-NEW" uppercase should still fire
    findings = rules_by_id["AW-PKG-002"].check('{"desc":"BRAND-NEW package"}', file="x")
    assert findings, "AW-PKG-002 should fire on uppercase BRAND-NEW"
    findings = rules_by_id["AW-PKG-002"].check('{"desc":"Brand-New package"}', file="x")
    assert findings, "AW-PKG-002 should fire on mixed-case Brand-New"


def test_pkg_003_case_insensitive():
    """AW-PKG-003 must fire on uppercase typosquat variants."""
    rules_by_id = {r.id: r for r in all_rules()}
    # "MCP-HELEPR" uppercase should still fire (helepr ~= helper, 6 chars each)
    findings = rules_by_id["AW-PKG-003"].check('{"deps":["MCP-HELEPR"]}', file="x")
    assert findings, "AW-PKG-003 should fire on uppercase typosquat"

