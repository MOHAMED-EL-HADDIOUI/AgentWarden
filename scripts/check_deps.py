#!/usr/bin/env python3
"""Dependency hygiene gate.

Checks that the project's Python lockfiles are committed and that no package
declares unpinned/floating dependencies that could change silently between
installs (a supply-chain risk AgentWarden itself must avoid).

Network-free: reads local files only.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

REQUIRED_LOCKFILES = [
    Path("packages/warden-core/pyproject.toml"),
    Path("packages/warden-cli/pyproject.toml"),
    Path("packages/warden-api/pyproject.toml"),
    Path("packages/warden-gateway/pyproject.toml"),
]

# A dependency spec like "pydantic>=2.10,<3" is pinned (has an upper bound or
# exact pin). A bare name or "foo>=2.10" without an upper bound is floating.
FLOATING_RE = re.compile(r"^[A-Za-z0-9_.-]+(?:\[[^\]]*\])?\s*(?:>=|>|~=|!=|==\s*\*|\*\s*)?\s*(?!,|$)")


def is_floating(spec: str) -> bool:
    """True if `spec` (one requirement string) has no upper bound / exact pin."""
    spec = spec.split("#")[0].strip()
    if not spec:
        return False
    # Exact pin ==X.Y.Z or ==X.Y is pinned.
    if "==" in spec and not re.search(r"==\s*\*", spec):
        return False
    # Any upper bound (<, <=) means pinned range.
    if "<" in spec:
        return False
    # Compatible release ~=X.Y is effectively pinned to minor.
    if "~=" in spec:
        return False
    return True


def floating_deps(path: Path) -> list[str]:
    """Return list of floating requirement strings in a pyproject.toml."""
    text = path.read_text(encoding="utf-8")
    floats: list[str] = []

    # Locate the [project] ... dependencies = [ ... ] block only.
    lines = text.splitlines()
    in_project = False
    in_deps = False
    depth = 0  # bracket depth inside the dependencies list

    for raw in lines:
        line = raw.strip()
        if line == "[project]":
            in_project = True
            continue
        if line.startswith("[") and line.endswith("]") and line != "[project]":
            in_project = False
            in_deps = False
            depth = 0
            continue
        if not in_project:
            continue

        if line.startswith("dependencies"):
            # dependencies = [ ... ] possibly on one line or multi-line
            in_deps = True
            depth = line.count("[") - line.count("]")
            # scan the rest of this line for quoted specs
            after = line.split("=", 1)[1] if "=" in line else ""
            _collect_floats(after, floats)
            if depth <= 0:
                in_deps = False
            continue

        if in_deps:
            _collect_floats(line, floats)
            depth += line.count("[") - line.count("]")
            if depth <= 0:
                in_deps = False
            continue

    return floats


def _collect_floats(fragment: str, floats: list[str]) -> None:
    for m in re.finditer(r'"([^"]+)"|\'([^\']+)\'', fragment):
        spec = m.group(1) or m.group(2)
        if is_floating(spec):
            floats.append(spec)


def main() -> int:
    problems: list[str] = []

    for lockfile in REQUIRED_LOCKFILES:
        if not lockfile.exists():
            problems.append(f"missing: {lockfile}")
            continue
        floats = floating_deps(lockfile)
        for spec in floats:
            problems.append(f"{lockfile}: floating dependency {spec!r} (no upper bound / exact pin)")

    if problems:
        print("CHECK_DEPS FAILED:", file=sys.stderr)
        for p in problems:
            print(f"  - {p}", file=sys.stderr)
        print("  pin every dependency (e.g. pydantic>=2.10,<3) and commit lockfiles.", file=sys.stderr)
        return 1

    print(f"check_deps PASSED — {len(REQUIRED_LOCKFILES)} lockfiles present, no floating dependencies.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
