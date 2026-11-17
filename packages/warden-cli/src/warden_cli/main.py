"""CLI entry point: warden scan, inventory, policy, redteam, audit, approvals."""

from __future__ import annotations

import sys

import click

from warden_core.config import WardenConfig
from warden_core.finding import Severity
from warden_core.rules import all_rules


@click.group()
@click.option("--config", "-c", default="warden.yaml", show_default=True, help="Path to warden.yaml")
@click.pass_context
def main(ctx: click.Context, config: str) -> None:
    ctx.obj = WardenConfig.load(config)


@main.command()
@click.argument("target", type=click.Path(exists=True))
@click.option("--format", "fmt", type=click.Choice(["table", "json", "sarif"]), default="table")
@click.option("--offline", is_flag=True, default=False, help="Use only cached/local signals")
@click.option(
    "--fail-on",
    type=click.Choice(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "off"]),
    default=None,
    help="Severity threshold for exit code 1 (default: config scan.fail_on, HIGH)",
)
def scan(target: str, fmt: str, offline: bool, fail_on: str | None) -> None:
    """Scan a directory or config file for MCP security issues."""
    from warden_core import scanner

    cfg = click.get_current_context().obj  # type: ignore[attr-defined]
    findings = scanner.scan(target, offline=offline, config=cfg)
    threshold_name = fail_on or cfg.scan.fail_on
    threshold = Severity[threshold_name] if threshold_name != "off" else None

    if fmt == "json":
        import json

        click.echo(json.dumps([f.model_dump() for f in findings], indent=2, default=str))
    elif fmt == "sarif":
        click.echo(_sarif(findings))
    else:
        _table(findings)

    if threshold is not None:
        blocking = [f for f in findings if f.severity.value in _levels_at_or_above(threshold)]
        if blocking:
            click.echo(f"\n{len(blocking)} finding(s) at or above {fail_on}", err=True)
            sys.exit(1)
    sys.exit(0)


def _levels_at_or_above(threshold: Severity) -> set[str]:
    order = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
    start = order.index(threshold.value)
    return set(order[start:])


def _table(findings: list) -> None:
    if not findings:
        click.echo("No findings.")
        return
    for f in findings:
        click.echo(f"[{f.severity.value}] {f.rule_id}: {f.title}  ({f.evidence.file or '-'})")


def _sarif(findings: list) -> str:
    import json

    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif.schema.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "AgentWarden", "version": "0.1.0"}},
                "results": [f.to_sarif() for f in findings],
            }
        ],
    }
    return json.dumps(sarif, indent=2)


if __name__ == "__main__":
    main()


# lazy import to avoid circular import
import warden_core.scanner  # noqa: E402
