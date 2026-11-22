"""CLI entry point: warden scan, inventory, policy, redteam, audit, approvals."""

from __future__ import annotations

import json
import sys

import click
from warden_cli.redteam import redteam
from warden_core.config import WardenConfig
from warden_core.finding import Severity


@click.group()
@click.option("--config", "-c", default="warden.yaml", show_default=True, help="Path to warden.yaml")
@click.version_option(version="0.1.0.dev0", prog_name="warden")
@click.pass_context
def main(ctx: click.Context, config: str) -> None:
    ctx.obj = WardenConfig.load(config)


@main.command()
@click.argument("target", type=click.Path(exists=True))
@click.option("--format", "fmt", type=click.Choice(["table", "json", "sarif"]), default="table")
@click.option("--offline", is_flag=True, default=False, help="Use only cached/local signals")
@click.option("--intel-path", type=click.Path(exists=True), default=None, help="Path to threat-intel JSONL feed")
@click.option(
    "--fail-on",
    type=click.Choice(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "off"]),
    default=None,
    help="Severity threshold for exit code 1 (default: config scan.fail_on, HIGH)",
)
@click.option(
    "--out",
    type=click.Path(dir_okay=False),
    default=None,
    help="Write the report to this file instead of stdout (needed for SARIF upload)",
)
def scan(
    target: str,
    fmt: str,
    offline: bool,
    intel_path: str | None,
    fail_on: str | None,
    out: str | None,
) -> None:
    """Scan a directory or config file for MCP security issues."""
    from warden_core import scanner

    cfg = click.get_current_context().obj  # type: ignore[attr-defined]
    findings = scanner.scan(target, offline=offline, config=cfg, intel_path=intel_path)
    threshold_name = fail_on or cfg.scan.fail_on
    threshold = Severity[threshold_name] if threshold_name != "off" else None

    if fmt == "json":
        import json

        output = json.dumps([f.model_dump() for f in findings], indent=2, default=str)
    elif fmt == "sarif":
        output = _sarif(findings)
    else:
        output = _table(findings)
    _emit(output, out)

    if threshold is not None:
        blocking = [f for f in findings if f.severity.value in _levels_at_or_above(threshold)]
        if blocking:
            click.echo(
                f"\n{len(blocking)} finding(s) at or above {threshold_name}", err=True
            )
            sys.exit(1)
    sys.exit(0)


def _levels_at_or_above(threshold: Severity) -> set[str]:
    order = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
    start = order.index(threshold.value)
    return set(order[start:])


def _table(findings: list) -> str:
    if not findings:
        return "No findings."
    return "\n".join(
        f"[{f.severity.value}] {f.rule_id}: {f.title}  ({f.evidence.file or '-'})"
        for f in findings
    )


def _emit(output: str, out: str | None) -> None:
    if out:
        with open(out, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(output + "\n")
    else:
        click.echo(output)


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


# lazy import to avoid circular import


@main.group()
def policy() -> None:
    """Policy engine commands: test, evaluate."""


@policy.command("test")
@click.option("--pack", default="policies/packs/owasp-mcp-top10", show_default=True, help="Path to a Rego pack")
def policy_test(pack: str) -> None:
    """Run Rego unit tests (data.warden.test_*) for a policy pack."""
    import subprocess

    cmd = ["opa", "test", "--v0-compatible", "-v", pack]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
    except FileNotFoundError:
        click.echo("opa binary not found on PATH (run via docker compose or install opa)", err=True)
        sys.exit(2)
    click.echo(proc.stdout)
    if proc.stderr:
        click.echo(proc.stderr, err=True)
    sys.exit(0 if proc.returncode == 0 else 1)


@policy.command("evaluate")
@click.argument("target", type=click.Path(exists=True))
@click.option("--pack", default="policies/packs/owasp-mcp-top10", show_default=True, help="Path to a Rego pack")
def policy_evaluate(target: str, pack: str) -> None:
    """Evaluate OPA policy against scan findings of `target`; print decision."""
    from warden_core import opa_client, scanner

    cfg = click.get_current_context().obj  # type: ignore[attr-defined]
    findings = scanner.scan(target, offline=True, config=cfg)

    input_doc = {
        "scan": {
            "findings": [
                {
                    "rule_id": f.rule_id,
                    "severity": f.severity.value,
                    "owasp": f.owasp,
                    "title": f.title,
                    "source": f.source,
                    "confidence": f.confidence,
                }
                for f in findings
            ]
        }
    }

    client = opa_client.OPAClient(opa_path="opa", bundle_path=pack)
    try:
        result = client.evaluate(input_doc)
    except RuntimeError as e:
        click.echo(f"policy evaluation unavailable: {e}", err=True)
        sys.exit(2)

    click.echo(json.dumps({
        "decision": result.decision.value,
        "reasons": result.reasons,
        "rule_ids": result.rule_ids,
        "latency_ms": round(result.latency_ms, 2),
    }, indent=2))

    blocking = result.decision in (opa_client.Decision.DENY, opa_client.Decision.REQUIRE_APPROVAL)
    sys.exit(1 if blocking else 0)


main.add_command(redteam)


@main.command("packages")
@click.argument("package", nargs=-1, required=True)
@click.option("--format", "fmt", type=click.Choice(["table", "json", "sarif"]), default="table")
@click.option("--offline", is_flag=True, default=False, help="Use only cached/local signals")
@click.option("--intel-path", type=click.Path(exists=True), default=None, help="Path to threat-intel JSONL feed")
def scan_packages_cmd(package: tuple[str, ...], fmt: str, offline: bool, intel_path: str | None) -> None:
    """Scan package references against registries + threat-intel."""
    from warden_core import scanner

    cfg = click.get_current_context().obj  # type: ignore[attr-defined]
    findings = scanner.scan_packages(list(package), offline=offline, config=cfg, intel_path=intel_path)

    if fmt == "json":
        import json

        click.echo(json.dumps([f.model_dump() for f in findings], indent=2, default=str))
    elif fmt == "sarif":
        click.echo(_sarif(findings))
    else:
        _table(findings)

    threshold_name = cfg.scan.fail_on
    threshold = Severity[threshold_name] if threshold_name != "off" else None
    if threshold is not None:
        blocking = [f for f in findings if f.severity.value in _levels_at_or_above(threshold)]
        if blocking:
            click.echo(f"\n{len(blocking)} finding(s) at or above {threshold_name}", err=True)
            sys.exit(1)
    sys.exit(0)


# lazy import to avoid circular import


if __name__ == "__main__":
    main()
