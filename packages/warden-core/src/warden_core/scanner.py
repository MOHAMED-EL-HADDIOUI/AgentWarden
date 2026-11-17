"""Scanner orchestration: dispatch parsers and run rules."""

from __future__ import annotations

from pathlib import Path

from warden_core.config import WardenConfig
from warden_core.finding import Finding
from warden_core.rules import all_rules

CONFIG_EXTENSIONS = {".json", ".yaml", ".yml"}


def scan(target: str, offline: bool = False, config: WardenConfig | None = None) -> list[Finding]:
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
                findings.extend(rule.check(text, file=str(cand)))
            except Exception:
                # Rules must never crash the scanner
                continue

    return findings
