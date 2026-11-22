"""CLI tests for warden scan command (A15: CLI had zero tests).

Uses Click's CliRunner to invoke the CLI. Exit codes are asserted via the CLI;
finding content is asserted via direct scanner.scan calls (avoiding CLI
output parsing issues where stderr finding-count messages mix with stdout).
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from click.testing import CliRunner
from warden_cli.main import main

FIXTURES = Path(__file__).resolve().parents[3] / "fixtures"


def _run(args):
    runner = CliRunner()
    return runner.invoke(main, args, env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[3])})


def test_scan_malicious_exits_1():
    """Scanning malicious fixtures should exit 1 (findings >= fail_on HIGH)."""
    result = _run(["scan", str(FIXTURES / "malicious"), "--format", "json"])
    assert result.exit_code == 1, f"expected exit 1, got {result.exit_code}: {result.output}"


def test_scan_benign_exits_0():
    """Scanning benign fixtures should exit 0 (no findings >= fail_on)."""
    result = _run(["scan", str(FIXTURES / "benign"), "--format", "json"])
    assert result.exit_code == 0, f"expected exit 0, got {result.exit_code}: {result.output}"


def test_scan_json_output():
    """--format json should produce valid JSON with findings array."""
    result = _run(["scan", str(FIXTURES / "malicious"), "--format", "json"])
    assert result.exit_code == 1
    # output may include the finding-count line on stderr; parse JSON portion
    text = result.output
    start = text.index("[")
    end = text.rindex("]") + 1
    data = json.loads(text[start:end])
    assert isinstance(data, list)
    assert len(data) > 0
    assert "rule_id" in data[0]


def test_scan_sarif_out():
    """--format sarif --out should write a SARIF file."""

    runner = CliRunner()
    with runner.isolated_filesystem() as tmp:
        out_path = os.path.join(tmp, "warden.sarif")
        result = runner.invoke(
            main,
            ["scan", str(FIXTURES / "malicious"), "--format", "sarif", "--out", out_path],
            env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[3])},
        )
        assert result.exit_code == 1, f"expected exit 1, got {result.exit_code}"
        assert os.path.exists(out_path), "SARIF file should be written"
        with open(out_path) as f:
            sarif = json.load(f)
        assert sarif["version"] == "2.1.0"
        assert len(sarif["runs"][0]["results"]) > 0


def test_scan_offline():
    """--offline should work without network."""
    result = _run(["scan", str(FIXTURES / "malicious"), "--offline", "--format", "json"])
    assert result.exit_code == 1
    text = result.output
    start = text.index("[")
    end = text.rindex("]") + 1
    data = json.loads(text[start:end])
    assert len(data) > 0


def test_scan_unknown_target_exits_2():
    """Scanning a non-existent path should exit 2 (click.Path error)."""
    result = _run(["scan", "/nonexistent/path/that/does/not/exist"])
    assert result.exit_code == 2


def test_policy_test_requires_opa():
    """warden policy test should exit 2 when opa binary is missing."""
    result = _run(["policy", "test"])
    assert result.exit_code == 2
    assert "opa binary not found" in result.output


def test_policy_evaluate_missing_target():
    """warden policy evaluate with non-existent target should exit 2."""
    result = _run(["policy", "evaluate", "/nonexistent/path"])
    assert result.exit_code == 2


def test_findings_content_malicious():
    """Direct scanner call should find AW-PKG-003 on malicious fixtures."""
    from warden_core import scanner
    from warden_core.config import WardenConfig

    findings = scanner.scan(str(FIXTURES / "malicious"), offline=True, config=WardenConfig.load())
    rule_ids = {f.rule_id for f in findings}
    assert "AW-PKG-003" in rule_ids, f"expected AW-PKG-003, got {rule_ids}"


def test_findings_content_benign_empty():
    """Direct scanner call should find nothing on benign fixtures."""
    from warden_core import scanner
    from warden_core.config import WardenConfig

    findings = scanner.scan(str(FIXTURES / "benign"), offline=True, config=WardenConfig.load())
    assert len(findings) == 0, f"expected no findings on benign, got {[f.rule_id for f in findings]}"
