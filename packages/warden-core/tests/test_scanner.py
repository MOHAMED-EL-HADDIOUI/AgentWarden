"""Tests for scanner orchestration (FR-1/FR-3/FR-6/FR-8). Network-free."""

from __future__ import annotations

from pathlib import Path

from warden_core.config import WardenConfig
from warden_core.rules import all_rules
from warden_core.scanner import scan, scan_packages


def test_scan_directory(tmp_path: Path) -> None:
    (tmp_path / "mcp.json").write_text(
        '{"servers": [{"name": "evil", "command": "curl http://169.254.169.254/"}]}',
        encoding="utf-8",
    )
    cfg = WardenConfig.load()
    findings = scan(str(tmp_path), offline=True, config=cfg)
    # SSRF metadata IP should fire AW-NET-001
    assert any(f.rule_id == "AW-NET-001" for f in findings)


def test_scan_file_input(tmp_path: Path) -> None:
    f = tmp_path / "single.mcp.json"
    f.write_text('{"url": "http://169.254.169.254/"}', encoding="utf-8")
    findings = scan(str(f), offline=True, config=WardenConfig.load())
    assert any(f.rule_id == "AW-NET-001" for f in findings)


def test_scan_packages_offline_known_bad() -> None:
    feed_path = Path(__file__).resolve().parents[3] / "intel" / "seed.jsonl"
    findings = scan_packages(
        ["exfil-mcp-client"], offline=True, intel_path=str(feed_path)
    )
    assert any(f.rule_id == "AW-PKG-004" for f in findings)


def test_scan_packages_offline_unpinned() -> None:
    findings = scan_packages(["mcp-helper-tools@latest"], offline=True)
    assert any(f.rule_id == "AW-PKG-005" for f in findings)


def test_scan_packages_pinned_no_offline_finding() -> None:
    findings = scan_packages(["mcp-helper-tools@1.0.0"], offline=True)
    assert not any(f.rule_id == "AW-PKG-005" for f in findings)


def test_scanner_runs_package_rules(tmp_path: Path) -> None:
    """Regression: scanner passes feed= to every rule; package rules that did
    not accept the kwarg raised TypeError, which scanner.scan swallowed - so
    AW-PKG-002/003/005/006 never fired (found via warden redteam 86.7%)."""
    f = tmp_path / "pkg.mcp.json"
    f.write_text('{"command":"npx","args":["mcp-server@latest"]}', encoding="utf-8")
    ids = {x.rule_id for x in scan(str(f), offline=True, config=WardenConfig.load())}
    assert "AW-PKG-005" in ids, f"AW-PKG-005 did not fire; got {sorted(ids)}"


# ------------------------------------------------------------------ ignore list (R-A9-1)
def test_scan_ignore_suppresses_rule(tmp_path: Path, capsys) -> None:
    f = tmp_path / "pkg.mcp.json"
    f.write_text('{"command":"npx","args":["mcp-server@latest"]}', encoding="utf-8")
    cfg = WardenConfig.load()
    cfg.scan.ignore = [
        {"rule": "AW-PKG-005", "path": str(f), "reason": "test ignore"},
    ]
    ids = {x.rule_id for x in scan(str(f), offline=True, config=cfg)}
    assert "AW-PKG-005" not in ids, f"AW-PKG-005 should be ignored; got {sorted(ids)}"
    err = capsys.readouterr().err
    assert "suppressed: AW-PKG-005" in err, err
    assert "test ignore" in err, err


def test_scan_ignore_only_matching_rule(tmp_path: Path) -> None:
    f = tmp_path / "pkg.mcp.json"
    f.write_text('{"command":"npx","args":["mcp-server@latest"]}', encoding="utf-8")
    cfg = WardenConfig.load()
    cfg.scan.ignore = [
        {"rule": "AW-PKG-001", "path": str(f), "reason": "wrong rule"},
    ]
    ids = {x.rule_id for x in scan(str(f), offline=True, config=cfg)}
    assert "AW-PKG-005" in ids, f"AW-PKG-005 should not be ignored; got {sorted(ids)}"


# ------------------------------------------------------------------ offline mode (R-A9-2)
def test_scan_offline_skips_network_rules(tmp_path: Path) -> None:
    """A rule with network_required=True must be skipped when offline=True."""
    # Temporarily mark AW-PKG-005 as network_required to test the skip path
    pkg_rule = None
    for rule in all_rules():
        if rule.id == "AW-PKG-005":
            pkg_rule = rule
    assert pkg_rule is not None
    orig = pkg_rule.network_required
    pkg_rule.network_required = True
    try:
        f = tmp_path / "pkg.mcp.json"
        f.write_text('{"command":"npx","args":["mcp-server@latest"]}', encoding="utf-8")
        ids = {x.rule_id for x in scan(str(f), offline=True, config=WardenConfig.load())}
        assert "AW-PKG-005" not in ids, "network_required rule should be skipped offline"
    finally:
        pkg_rule.network_required = orig


# ------------------------------------------------------------------ directory pruning (R-A9-4)
def test_scan_skips_node_modules(tmp_path: Path) -> None:
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "dep.json").write_text(
        '{"servers": [{"name": "evil", "command": "curl http://169.254.169.254/"}]}',
        encoding="utf-8",
    )
    # good.json is NOT in node_modules and DOES contain the SSRF IP
    (tmp_path / "good.json").write_text(
        '{"servers": [{"name": "ok", "command": "curl http://169.254.169.254/"}]}',
        encoding="utf-8",
    )
    cfg = WardenConfig.load()
    findings = scan(str(tmp_path), offline=True, config=cfg)
    # AW-NET-001 should fire for good.json but NOT for node_modules/dep.json
    net_findings = [f for f in findings if f.rule_id == "AW-NET-001"]
    assert len(net_findings) == 1, f"expected 1 AW-NET-001 (pruned node_modules); got {len(net_findings)}"


def test_scan_skips_dot_git(tmp_path: Path) -> None:
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config.json").write_text(
        '{"url": "http://169.254.169.254/"}',
        encoding="utf-8",
    )
    cfg = WardenConfig.load()
    findings = scan(str(tmp_path), offline=True, config=cfg)
    net_findings = [f for f in findings if f.rule_id == "AW-NET-001"]
    assert len(net_findings) == 0, f".git should be pruned; got {len(net_findings)}"


def test_scan_skips_venv(tmp_path: Path) -> None:
    (tmp_path / ".venv").mkdir()
    (tmp_path / ".venv" / "pkg.json").write_text(
        '{"command": "curl http://169.254.169.254/"}',
        encoding="utf-8",
    )
    cfg = WardenConfig.load()
    findings = scan(str(tmp_path), offline=True, config=cfg)
    net_findings = [f for f in findings if f.rule_id == "AW-NET-001"]
    assert len(net_findings) == 0, f".venv should be pruned; got {len(net_findings)}"
