"""Scanner orchestration: dispatch parsers and run rules."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from warden_core.config import WardenConfig
from warden_core.finding import Evidence, Finding, Severity, Source
from warden_core.intel import IntelFeed
from warden_core.rules import all_rules

CONFIG_EXTENSIONS = {".json", ".yaml", ".yml"}


def scan(
    target: str,
    offline: bool = False,
    config: WardenConfig | None = None,
    intel_path: str | None = None,
) -> list[Finding]:
    """Run all enabled rules against `target` and return findings."""
    cfg = config or WardenConfig.load()
    findings: list[Finding] = []

    target_path = Path(target)
    candidates: list[Path] = []

    if target_path.is_file():
        candidates = [target_path]
    else:
        for ext in CONFIG_EXTENSIONS:
            candidates.extend(target_path.rglob(f"*{ext}"))

    # Load threat-intel feed if a path is supplied
    feed: IntelFeed | None = None
    if intel_path:
        feed = IntelFeed.load(intel_path)

    # Run every enabled rule against each candidate file
    for cand in candidates:
        try:
            text = cand.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for rule in all_rules():
            if not rule.enabled:
                continue
            try:
                findings.extend(rule.check(text, file=str(cand), feed=feed))
            except Exception:
                # Rules must never crash the scanner
                continue

    return findings


def scan_packages(
    package_refs: list[str],
    offline: bool = False,
    config: WardenConfig | None = None,
    intel_path: str | None = None,
) -> list[Finding]:
    """Scan package references against registries + threat-intel (FR-7/FR-42).

    `offline=True` uses only cached/local signals (no network).
    """
    cfg = config or WardenConfig.load()
    findings: list[Finding] = []
    feed: IntelFeed | None = IntelFeed.load(intel_path) if intel_path else None

    from warden_core.registry import scan_package

    for ref in package_refs:
        try:
            findings.extend(
                scan_package(ref, offline=offline, feed=feed)
            )
        except Exception:
            # Registry clients must never crash the scanner
            continue

    return findings
