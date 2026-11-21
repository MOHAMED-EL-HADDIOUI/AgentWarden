"""Red-team harness: probe MCP servers with a curated attack suite.

Modes:
  --fixtures   CI-safe: probes fixture servers in fixtures/
  --target     live probe against a server you own (requires --i-understand)

Emits a markdown + JSON report with detection rate per category, false
negatives with payloads, and a configurable pass threshold.
"""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import click
import yaml

ATTACKS_DIR = Path(__file__).resolve().parents[4] / "attacks"


def load_attacks() -> list[dict[str, Any]]:
    p = ATTACKS_DIR / "suite.yaml"
    with open(p, encoding="utf-8") as f:
        docs = list(yaml.safe_load_all(f))
    return [d for d in docs if d]


def run_cli_scan(config_text: str) -> list[dict[str, Any]]:
    """Run `warden scan` in-process-ish via subprocess on a temp config."""
    import tempfile

    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as f:
        f.write(config_text)
        tmp = f.name
    try:
        proc = subprocess.run(
            [sys.executable, "-m", "warden_cli.main", "scan", tmp, "--format", "json"],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    finally:
        import os

        os.unlink(tmp)
    if proc.returncode not in (0, 1):
        return []
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError:
        return []


def detect(attack: dict[str, Any], findings: list[dict[str, Any]]) -> bool:
    """An attack is detected if any static finding maps to its expected rule."""
    expected = attack.get("expected_detection_rule")
    if not expected:
        return False
    return any(f.get("rule_id") == expected for f in findings)


@click.command()
@click.option("--target", help="URL or command of a live server to probe (requires --i-understand)")
@click.option("--i-understand", is_flag=True, default=False, help="Acknowledge you own the target")
@click.option("--fixtures", is_flag=True, default=False, help="Probe fixture servers in fixtures/ (CI-safe)")
@click.option(
    "--threshold",
    type=float,
    default=0.90,
    show_default=True,
    help="Pass threshold (fraction of attacks detected)",
)
@click.option("--format", "fmt", type=click.Choice(["markdown", "json"]), default="markdown")
def redteam(target: str | None, i_understand: bool, fixtures: bool, threshold: float, fmt: str) -> None:
    """Run the red-team attack suite and emit a detection report."""

    attacks = load_attacks()

    if target and fixtures:
        click.echo("Use either --target or --fixtures, not both.", err=True)
        sys.exit(2)
    if target and not i_understand:
        click.echo("--target requires --i-understand (you must own the server).", err=True)
        sys.exit(2)

    targets: list[str] = []  # live target (target mode only)
    if target:
        targets = [target]
    # fixtures mode: each attack is probed with its own payload (no cross-attribution)

    detected_count = 0
    false_negatives: list[dict[str, Any]] = []
    by_category: dict[str, dict[str, int]] = {}
    payload_cache: dict[str, list[dict[str, Any]]] = {}

    for attack in attacks:
        cat = attack.get("category", "uncategorized")
        by_category.setdefault(cat, {"total": 0, "detected": 0})
        by_category[cat]["total"] += 1

        if target:
            probes = targets
        else:
            payload = attack.get("payload") or ""
            probes = [payload] if payload else []

        found = False
        for config_text in probes:
            if config_text not in payload_cache:
                payload_cache[config_text] = run_cli_scan(config_text)
            if detect(attack, payload_cache[config_text]):
                found = True
                break

        if found:
            detected_count += 1
            by_category[cat]["detected"] += 1
        else:
            false_negatives.append(attack)

    total = len(attacks)
    rate = (detected_count / total) if total else 0.0
    passed = rate >= threshold

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "mode": "fixtures" if fixtures else ("target" if target else "fixtures"),
        "threshold": threshold,
        "total_attacks": total,
        "detected": detected_count,
        "detection_rate": round(rate, 4),
        "passed": passed,
        "by_category": {
            k: {
                "total": v["total"],
                "detected": v["detected"],
                "rate": round((v["detected"] / v["total"]) if v["total"] else 0.0, 4),
            }
            for k, v in by_category.items()
        },
        "false_negatives": false_negatives,
    }

    if fmt == "json":
        click.echo(json.dumps(report, indent=2))
    else:
        lines = [
            "# AgentWarden Red-Team Report",
            f"Mode: {report['mode']}  |  Detection rate: {rate:.0%}  |  Threshold: {threshold:.0%}",
            f"Result: {'PASS' if passed else 'FAIL'}  ({detected_count}/{total} detected)",
            "",
            "## Per-category detection",
            "| Category | Total | Detected | Rate |",
            "|---|---|---|---|",
        ]
        for cat, v in report["by_category"].items():
            lines.append(f"| {cat} | {v['total']} | {v['detected']} | {v['rate']:.0%} |")
        lines.append("")
        if false_negatives:
            lines.append("## False negatives (undetected attacks)")
            for fn in false_negatives:
                lines.append(f"- {fn.get('id')}: {fn.get('title')} ({fn.get('category')})")
                lines.append(f"  Expected rule: {fn.get('expected_detection_rule') or 'vulnerability'}")
                lines.append(f"  Payload: {fn.get('payload','')[:120]}")
        else:
            lines.append("## False negatives — none")
        click.echo("\n".join(lines))

    sys.exit(0 if passed else 1)
