"""Scanner orchestration: dispatch parsers and run rules."""

from __future__ import annotations

import fnmatch
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from warden_core.config import WardenConfig
from warden_core.finding import Finding
from warden_core.intel import IntelFeed
from warden_core.rules import all_rules

if TYPE_CHECKING:
    from warden_core.llm.provider import Provider

CONFIG_EXTENSIONS = {".json", ".yaml", ".yml"}

# Directories that should never be scanned (vendor, VCS, build outputs).
SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".hg",
    ".svn",
    "dist",
    "build",
    ".next",
}


def _pruned(path: Path) -> bool:
    """True if any path component is a skipped vendor/VCS directory."""
    return any(part in SKIP_DIRS for part in path.parts)


def _is_ignored(rule_id: str, file_path: str, ignore_entries: list) -> bool:
    """True if a finding from `rule_id` on `file_path` is suppressed by ignore.

    Entries may be IgnoreEntry models or plain dicts (Pydantic does not
    validate on direct attribute assignment, so both forms must be accepted).
    """
    return _ignore_reason(rule_id, file_path, ignore_entries) is not None


def _ignore_reason(rule_id: str, file_path: str, ignore_entries: list) -> str | None:
    """Return the matching ignore reason, or None. FR-5: suppression must be
    visible, never silently dropped."""
    for entry in ignore_entries:
        entry_rule = entry.rule if hasattr(entry, "rule") else entry.get("rule")
        entry_path = entry.path if hasattr(entry, "path") else entry.get("path")
        entry_reason = entry.reason if hasattr(entry, "reason") else entry.get("reason")
        if entry_rule != rule_id and entry_rule != "*":
            continue
        if fnmatch.fnmatch(file_path, entry_path or ""):
            return str(entry_reason or "no reason given")
    return None


def _ignore_entries(config: WardenConfig | None) -> list:
    return config.scan.ignore if config is not None else []


def scan(
    target: str,
    offline: bool | None = None,
    config: WardenConfig | None = None,
    intel_path: str | None = None,
    llm: bool | None = None,
    llm_client: Provider | None = None,
) -> list[Finding]:
    """Run all enabled rules against `target` and return findings.

    The optional LLM layer runs only when `llm` (or `config.llm.enabled`) is
    true; it adds advisory findings and never removes static ones (FR-19/FR-23).
    """
    findings: list[Finding] = []

    if config is not None and offline is None:
        offline = config.scan.offline

    ignore_entries = _ignore_entries(config)

    target_path = Path(target)
    candidates: list[Path] = []

    if target_path.is_file():
        candidates = [target_path]
    else:
        for ext in CONFIG_EXTENSIONS:
            for cand in target_path.rglob(f"*{ext}"):
                if not _pruned(cand):
                    candidates.append(cand)

    # Load threat-intel feed if a path is supplied
    feed: IntelFeed | None = None
    if intel_path:
        feed = IntelFeed.load(intel_path)

    # Run every enabled rule against each candidate file
    scanned_texts: list[tuple[str, str]] = []
    for cand in candidates:
        try:
            text = cand.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        scanned_texts.append((str(cand), text))
        for rule in all_rules():
            if not rule.enabled:
                continue
            if offline and rule.network_required:
                continue
            try:
                rule_findings = rule.check(text, file=str(cand), feed=feed)
            except Exception as exc:  # noqa: BLE001 - rules must never crash the scanner
                # A rule that raises is a rule that never reports: make it visible
                # instead of silently dropping its findings (silent skip = false green).
                print(
                    f"warning: rule {rule.id} failed on {cand}: {type(exc).__name__}: {exc}",
                    file=sys.stderr,
                )
                continue
            for f in rule_findings:
                reason = _ignore_reason(rule.id, str(cand), ignore_entries)
                if reason is not None:
                    print(
                        f"suppressed: {rule.id} {cand} ({reason})",
                        file=sys.stderr,
                    )
                    continue
                findings.append(f)

    use_llm = llm if llm is not None else bool(config and config.llm.enabled)
    if use_llm and config is not None and scanned_texts:
        from warden_core.llm.analysis import analyze_tool_definitions

        sources = scanned_texts[: config.llm.max_calls]
        llm_findings, report = analyze_tool_definitions(
            sources,
            config=config,
            client=llm_client,
            static_findings=findings,
        )
        findings.extend(llm_findings)
        print(
            "llm: "
            f"calls={report.calls} tokens={report.budget.get('total_tokens', 0)} "
            f"findings={report.findings} dropped={report.dropped_output + report.dropped_uncited + report.dropped_unknown_rule} "
            f"degraded={report.budget.get('degraded', False)}",
            file=sys.stderr,
        )
        for error in report.errors:
            print(f"warning: llm {error}", file=sys.stderr)

    return findings


def scan_packages(
    package_refs: list[str],
    offline: bool | None = None,
    config: WardenConfig | None = None,
    intel_path: str | None = None,
) -> list[Finding]:
    """Scan package references against registries + threat-intel (FR-7/FR-42).

    `offline=True` uses only cached/local signals (no network).
    """
    if config is not None and offline is None:
        offline = config.scan.offline

    ignore_entries = _ignore_entries(config)

    findings: list[Finding] = []
    feed: IntelFeed | None = IntelFeed.load(intel_path) if intel_path else None

    from warden_core.registry import scan_package

    for ref in package_refs:
        try:
            ref_findings = scan_package(ref, offline=offline, feed=feed)
        except Exception:  # noqa: S112, BLE001 - registry clients must never crash the scanner
            # Registry clients must never crash the scanner
            continue
        for f in ref_findings:
            reason = _ignore_reason(f.rule_id, ref, ignore_entries)
            if reason is not None:
                print(f"suppressed: {f.rule_id} {ref} ({reason})", file=sys.stderr)
                continue
            findings.append(f)

    return findings
