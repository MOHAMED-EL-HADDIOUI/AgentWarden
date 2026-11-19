#!/usr/bin/env python3
"""CRAP score gate: change-risk analysis and prediction per module.

Reads a coverage.json (pytest --cov-report=json) and reports the CRAP score
for every module in src/warden_core. Fails (exit 1) when any module's CRAP
score exceeds the threshold (default 6), matching the project's quality bar.

CRAP = complexity^2 * (1 - coverage/100)^3 + complexity
  - complexity: McCabe cyclomatic complexity (computed here via ast)
  - coverage: line coverage from coverage.json
"""

from __future__ import annotations

import ast
import json
import sys
from pathlib import Path

DEFAULT_THRESHOLD = 6.0
COVERAGE_JSON = Path("coverage.json")
PACKAGE_DIR = Path("src/warden_core")


class ComplexityVisitor(ast.NodeVisitor):
    """Compute McCabe cyclomatic complexity per function/method."""

    def __init__(self) -> None:
        self.complexity: dict[str, int] = {}
        self._stack: list[str] = []

    def _push(self, name: str) -> None:
        self._stack.append(name)
        self.complexity.setdefault(name, 1)  # base complexity = 1

    def _pop(self) -> None:
        self._stack.pop()

    def _current(self) -> str | None:
        return self._stack[-1] if self._stack else None

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._push(node.name)
        self.generic_visit(node)
        self._pop()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self.visit_FunctionDef(node)  # type: ignore[arg-type]

    # Each decision point adds +1 to the enclosing function's complexity.
    def _decision(self) -> None:
        cur = self._current()
        if cur is not None:
            self.complexity[cur] = self.complexity.get(cur, 1) + 1

    def visit_If(self, node: ast.If) -> None:
        self._decision()
        self.generic_visit(node)

    def visit_For(self, node: ast.For) -> None:
        self._decision()
        self.generic_visit(node)

    def visit_While(self, node: ast.While) -> None:
        self._decision()
        self.generic_visit(node)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        self._decision()
        self.generic_visit(node)

    def visit_With(self, node: ast.With) -> None:
        self._decision()
        self.generic_visit(node)

    def visit_BoolOp(self, node: ast.BoolOp) -> None:
        # Each `and`/`or` operand beyond the first adds a branch.
        self._decision()
        self.generic_visit(node)

    def visit_IfExp(self, node: ast.IfExp) -> None:
        self._decision()
        self.generic_visit(node)

    def visit_comprehension(self, node: ast.comprehension) -> None:
        self._decision()
        self.generic_visit(node)


def module_complexity(path: Path) -> dict[str, int]:
    """Return {qualified_name: complexity} for every function in `path`."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    visitor = ComplexityVisitor()
    visitor.visit(tree)
    # Qualify names by module so collisions across modules are impossible.
    mod = path.stem
    return {f"{mod}.{name}": cpx for name, cpx in visitor.complexity.items()}


def crap_score(complexity: int, coverage: float) -> float:
    """CRAP = complexity^2 * (1 - coverage/100)^3 + complexity."""
    if complexity <= 0:
        return 0.0
    uncovered = 1.0 - coverage / 100.0
    return complexity ** 2 * uncovered ** 3 + complexity


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    threshold = DEFAULT_THRESHOLD
    coverage_path = COVERAGE_JSON
    package_dir = PACKAGE_DIR

    i = 0
    while i < len(argv):
        if argv[i] == "--threshold" and i + 1 < len(argv):
            threshold = float(argv[i + 1])
            i += 2
        elif argv[i] == "--coverage" and i + 1 < len(argv):
            coverage_path = Path(argv[i + 1])
            i += 2
        elif argv[i] == "--package" and i + 1 < len(argv):
            package_dir = Path(argv[i + 1])
            i += 2
        else:
            print(f"unknown argument: {argv[i]}", file=sys.stderr)
            return 2

    if not coverage_path.exists():
        print(f"coverage report not found: {coverage_path}", file=sys.stderr)
        print("  generate with: pytest --cov=src/warden_core --cov-report=json:coverage.json", file=sys.stderr)
        return 2

    data = json.loads(coverage_path.read_text(encoding="utf-8"))
    files = data.get("files", {})

    # Build module -> line coverage map.
    coverage_by_module: dict[str, float] = {}
    for file_path, info in files.items():
        p = Path(file_path)
        if p.parent.name != "warden_core" and p.parent.parent.name != "warden_core":
            continue
        summary = info.get("summary", {})
        total = summary.get("num_statements", 0)
        missing = summary.get("missing_lines", [])
        if isinstance(missing, int):
            # pytest-cov emits missing_lines as a count of missing lines, not a list.
            missing_count = 0 if missing == 0 else missing
            covered = total - missing_count if total else 0
        else:
            covered = total - len(missing) if total else 0
        coverage_by_module[p.stem] = (covered / total * 100.0) if total else 100.0

    results: list[tuple[str, int, float, float]] = []  # (module, complexity, coverage, crap)
    for py_file in sorted(package_dir.rglob("*.py")):
        if py_file.name == "__init__.py":
            continue
        compl_map = module_complexity(py_file)
        cov = coverage_by_module.get(py_file.stem, 0.0)
        for qual_name, cpx in compl_map.items():
            results.append((qual_name, cpx, cov, crap_score(cpx, cov)))

    bad = [r for r in results if r[3] > threshold]
    for qual_name, cpx, cov, score in sorted(results, key=lambda r: -r[3]):
        flag = "  <-- ABOVE THRESHOLD" if score > threshold else ""
        print(f"{qual_name:40s} complexity={cpx:<3} coverage={cov:5.1f}%  crap={score:5.2f}{flag}")

    print()
    print(f"threshold: {threshold}")
    print(f"modules checked: {len(results)}")
    print(f"above threshold: {len(bad)}")
    if bad:
        print("CRAP gate FAILED:", ", ".join(r[0] for r in bad), file=sys.stderr)
        return 1
    print("CRAP gate PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
