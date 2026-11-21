#!/usr/bin/env python3
"""Mutation test gate for touched warden-core rule modules.

Applies operator mutations (eq->not_eq, and->or, lt->gte, ...) to each module
under packages/warden-core/src/warden_core/rules/ and runs the test suite
against each mutant. A mutant that "survives" (tests still pass) means the
tests don't cover that behavior — the gate fails.

Copies the package into a temp dir ONCE, then mutates one module at a time
and reverts between mutants, so each pytest run reuses the same tree.

Network-free: runs pytest via subprocess, no network access.
"""

from __future__ import annotations

import ast
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

RULES_DIR = Path("packages/warden-core/src/warden_core/rules")
SRC_PKG = Path("packages/warden-core/src/warden_core")
TESTS_DIR = Path("packages/warden-core/tests")
PYPROJECT = Path("packages/warden-core/pyproject.toml")
PYTEST_CMD = ["python", "-m", "pytest", "-q", "-p", "no:cacheprovider"]


class MutantTransformer(ast.NodeTransformer):
    """Apply a single mutation to an AST."""

    def __init__(self, old: ast.AST, new: ast.AST, kind: str) -> None:
        self.old = old
        self.new = new
        self.kind = kind
        self.applied = False

    def visit(self, node: ast.AST) -> ast.AST:
        if not self.applied and isinstance(node, type(self.old)) and ast.dump(node) == ast.dump(self.old):
            self.applied = True
            return self.new
        return super().visit(node)


def collect_mutations(tree: ast.Module) -> list[tuple[str, ast.AST, ast.AST]]:
    """Yield candidate operator mutations found in `tree`."""
    found: list[tuple[str, ast.AST, ast.AST]] = []

    class Collect(ast.NodeVisitor):
        def visit_Compare(self, node: ast.Compare) -> None:
            for op in node.ops:
                if isinstance(op, ast.Eq):
                    found.append(("eq->not_eq", op, ast.NotEq()))
                elif isinstance(op, ast.NotEq):
                    found.append(("not_eq->eq", op, ast.Eq()))
                elif isinstance(op, ast.Lt):
                    found.append(("lt->gte", op, ast.GtE()))
                elif isinstance(op, ast.GtE):
                    found.append(("gte->lt", op, ast.Lt()))
                elif isinstance(op, ast.LtE):
                    found.append(("lte->gt", op, ast.Gt()))
                elif isinstance(op, ast.Gt):
                    found.append(("gt->lte", op, ast.LtE()))
            self.generic_visit(node)

        def visit_BoolOp(self, node: ast.BoolOp) -> None:
            if isinstance(node.op, ast.And):
                found.append(("and->or", node.op, ast.Or()))
            elif isinstance(node.op, ast.Or):
                found.append(("or->and", node.op, ast.And()))
            self.generic_visit(node)

    Collect().visit(tree)
    return found


def mutate_source(source: str, old: ast.AST, new: ast.AST) -> str | None:
    """Apply one mutation to source; return mutated source or None if not found."""
    tree = ast.parse(source)
    transformer = MutantTransformer(old, new, "")
    new_tree = transformer.visit(tree)
    if not transformer.applied:
        return None
    ast.fix_missing_locations(new_tree)
    return ast.unparse(new_tree)


def run_tests_in(root: Path) -> int:
    """Run pytest inside `root`; return its exit code."""
    proc = subprocess.run(
        PYTEST_CMD,
        cwd=root,
        capture_output=True,
        text=True,
        timeout=240,
        check=False,
    )
    return proc.returncode


def main() -> int:
    if not RULES_DIR.exists():
        print(f"rules dir not found: {RULES_DIR}", file=sys.stderr)
        return 2

    # Baseline: tests must pass on unmutated code.
    baseline = run_tests_in(Path("packages/warden-core"))
    if baseline != 0:
        print("BASELINE TESTS FAIL — cannot run mutation gate.", file=sys.stderr)
        return 2

    # Build one temp copy of the package + tests; mutate/revert per mutant.
    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "warden-core-mutant"
        shutil.copytree(SRC_PKG, root / "warden_core")
        shutil.copytree(TESTS_DIR, root / "tests")
        shutil.copy2(PYPROJECT, root / "pyproject.toml")
        pkg_root = root / "warden_core"

        killed = 0
        survived = 0
        total_mutants = 0

        for py_file in sorted(RULES_DIR.rglob("*.py")):
            if py_file.name == "__init__.py":
                continue
            target = pkg_root / "rules" / py_file.relative_to(RULES_DIR)
            original = target.read_text(encoding="utf-8")
            tree = ast.parse(original)
            for kind, old, new in collect_mutations(tree):
                mutated = mutate_source(original, old, new)
                if mutated is None:
                    continue
                total_mutants += 1
                target.write_text(mutated, encoding="utf-8")
                try:
                    rc = run_tests_in(root)
                finally:
                    target.write_text(original, encoding="utf-8")  # revert
                if rc != 0:
                    killed += 1
                else:
                    survived += 1
                    print(f"SURVIVED: {py_file.name} :: {kind}", file=sys.stderr)

    print(f"mutation gate: {total_mutants} mutants, {killed} killed, {survived} survived")
    if survived:
        print("MUTATION GATE FAILED — surviving mutants mean weak test coverage.", file=sys.stderr)
        return 1
    print("MUTATION GATE PASSED — all mutants killed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
