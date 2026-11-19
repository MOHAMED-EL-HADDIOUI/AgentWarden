#!/usr/bin/env python3
"""Validate every rule's OWASP MCP label against a checked-in snapshot.

The snapshot (`scripts/owasp_mcp_top10_2025_snapshot.txt`) contains ONLY ids and
short titles from the official OWASP MCP Top 10 (2025) (CC BY-NC-SA 4.0 — no
descriptive text copied; attribution + link retained in the snapshot header).

Exit codes:
  0 — every rule's `owasp` label is either "" (additional check) or a valid id
      present in the snapshot.
  1 — any rule carries an `owasp` label not in the snapshot (invalid id).
  2 — usage / snapshot missing.

This gate is intentionally independent of the live OWASP repo (network-free).
"""

from __future__ import annotations

import sys
from pathlib import Path

SNAPSHOT = Path("scripts/owasp_mcp_top10_2025_snapshot.txt")
RULES_PKG = Path("packages/warden-core/src/warden_core/rules")


def load_snapshot_ids(path: Path) -> set[str]:
    ids: set[str] = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        id_part = line.split("\t", 1)[0].strip()
        if id_part:
            ids.add(id_part)
    return ids


def collect_labels() -> list[tuple[str, str]]:
    """Return [(rule_id, owasp_label)] for every rule module."""
    labels: list[tuple[str, str]] = []
    for py in sorted(RULES_PKG.rglob("*.py")):
        if py.name == "__init__.py":
            continue
        text = py.read_text(encoding="utf-8")
        for m in __import__("re").finditer(r'owasp="([^"]*)"', text):
            # attribute capture per module: keep first match per module is fine
            pass
        # attribute capture via ast for correctness
        import ast

        tree = ast.parse(text, filename=str(py))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                for kw in node.keywords:
                    if kw.arg == "owasp" and isinstance(kw.value, ast.Constant):
                        labels.append((py.stem, kw.value.value))
    return labels


def main() -> int:
    if not SNAPSHOT.exists():
        print(f"snapshot not found: {SNAPSHOT}", file=sys.stderr)
        return 2
    valid_ids = load_snapshot_ids(SNAPSHOT)
    labels = collect_labels()

    bad: list[tuple[str, str]] = []
    for rule_id, label in labels:
        if label == "":
            continue
        if label not in valid_ids:
            bad.append((rule_id, label))

    for rule_id, label in labels:
        print(f"{rule_id}: owasp={label!r}")

    if bad:
        print()
        print(f"OWASP mapping gate FAILED — {len(bad)} label(s) not in snapshot:")
        for rule_id, label in bad:
            print(f"  {rule_id}: {label!r}")
        print(f"valid snapshot ids: {sorted(valid_ids)}")
        return 1

    print()
    print(f"OWASP mapping gate PASSED — {len(labels)} label(s) checked against snapshot.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
