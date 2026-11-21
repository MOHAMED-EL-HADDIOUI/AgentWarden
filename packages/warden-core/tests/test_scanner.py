"""Tests for scanner orchestration (FR-1/FR-3/FR-6/FR-8). Network-free."""

from __future__ import annotations

from pathlib import Path

from warden_core.config import WardenConfig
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
