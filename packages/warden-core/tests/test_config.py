"""Tests for warden.yaml config loading (FR-5). Network-free."""

from __future__ import annotations

from pathlib import Path

from warden_core.config import WardenConfig


def test_load_missing_file_returns_defaults(tmp_path: Path) -> None:
    cfg = WardenConfig.load(tmp_path / "does-not-exist.yaml")
    assert cfg.version == 1
    assert cfg.scan.fail_on == "HIGH"
    assert cfg.scan.offline is False
    assert cfg.llm.enabled is False
    assert cfg.policies == []
    assert cfg.intel.update == "manual"


def test_load_existing_file(tmp_path: Path) -> None:
    (tmp_path / "warden.yaml").write_text(
        "version: 1\n"
        "scan:\n"
        "  fail_on: CRITICAL\n"
        "  offline: true\n"
        "  ignore:\n"
        "    - rule: AW-INJ-003\n"
        "      path: 'src/mcp.json'\n"
        "      reason: 'intentional payload'\n"
        "policies:\n"
        "  - policies/packs/owasp-mcp-top10\n"
        "llm:\n"
        "  enabled: true\n"
        "intel:\n"
        "  update: manual\n",
        encoding="utf-8",
    )
    cfg = WardenConfig.load(tmp_path / "warden.yaml")
    assert cfg.version == 1
    assert cfg.scan.fail_on == "CRITICAL"
    assert cfg.scan.offline is True
    assert cfg.scan.ignore[0].rule == "AW-INJ-003"
    assert cfg.scan.ignore[0].reason == "intentional payload"
    assert cfg.policies == ["policies/packs/owasp-mcp-top10"]
    assert cfg.llm.enabled is True
