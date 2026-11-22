# Phase 2-A9 — Tasks

1. Add `network_required` attr to `Rule` base class; set True on AW-PKG-001/002/003/006
2. Implement `is_ignored()` helper + apply in `scan()` and `scan_packages()` (R-A9-1)
3. Honor `offline` mode in `scan()` (skip network-requiring rules) (R-A9-2)
4. Honor `config` param: `config.scan.offline` default, `config.scan.ignore` (R-A9-3)
5. Prune SKIP_DIRS from file scan (R-A9-4)
6. Registry: distinguish NetworkError vs NotFound; only NotFound fires AW-PKG-001 (R-A9-5)
7. Ecosystem detection for npm packages (R-A9-6)
8. Write tests: ignore list, offline mode, directory pruning, network-error vs not-found, ecosystem
9. Run ruff, mypy, pytest; confirm coverage ≥80%
10. Update REMEDIATION.md A9 row → done*; commit `fix(A9): ...`
