# Phase 2-A9 — Scan dead config + DoS-by-scan (requirements)

Scope: A9 (High) — Fix scan path issues:
- `config.scan.ignore` never read → suppressions silently don't apply
- `scanner.scan` accepts `offline` and `config` but never uses them
- `target.rglob("*.json|yaml|yml")` scans node_modules/.venv/.git → DoS-by-scan
- Registry-unreachable and package-not-found are the same code path → network error fires AW-PKG-001 HIGH false positive → CI blocked
- `_looks_like_pypi` = "not starting with @" → unscoped npm packages queried against PyPI (wrong ecosystem)

## Ground rules (Phase 0 charter)
- Fail closed: network errors must NOT produce HIGH findings
- `ignore` list honored: rule+path suppressions respected
- `offline` mode = local signals only, no network
- No scanning inside node_modules/.venv/.git (and common VCS dirs)
- One commit per fix `fix(A9): ...`
- Evidence in `docs/audit/REMEDIATION.md`

## Requirements

### R-A9-1: Honor `config.scan.ignore`
A `config.scan.ignore` entry `{rule, path, reason}` suppresses findings from `rule.id` on files matching `path` (glob match against the scanned file path). Ignored findings are not returned.

- R-A9-1.1: `scan()` reads `config.scan.ignore` and skips matching findings
- R-A9-1.2: `scan_packages()` reads `config.scan.ignore` and skips matching package refs
- R-A9-1.3: `path` glob matched against scanned file path (fnmatch-style)

### R-A9-2: Honor `offline` mode in `scan()`
When `offline=True`, `scan()` must not perform any network lookups (currently unused).

- R-A9-2.1: `scan(offline=True)` skips any rule requiring network (static rules only)
- R-A9-2.2: `scan(offline=False)` allows network-requiring rules (registry, intel fetch)

### R-A9-3: Honor `config` in `scan()`
The `config: WardenConfig | None` parameter is currently accepted but ignored.

- R-A9-3.1: `scan()` uses `config.scan.ignore`, `config.scan.fail_on` (for exit-code decisions via CLI), `config.scan.offline` as default when `offline` param is None

### R-A9-4: Prune vendor/VCS directories from file scan
`scan()` must not recurse into: `node_modules`, `.venv`, `venv`, `.git`, `__pycache__`, `.hg`, `.svn`, `dist`, `build`, `.next`.

- R-A9-4.1: Files under pruned dirs are not candidates
- R-A9-4.2: Pruning applies recursively (nested node_modules too)

### R-A9-5: Network error ≠ "not found" for package scan
In `scan_package()`, a registry connection error (httpx.RequestError, timeout, DNS failure) must NOT fire AW-PKG-001 HIGH. Only a confirmed 404/non-200 from the registry indicates "not found".

- R-A9-5.1: `fetch_pypi`/`fetch_npm` distinguish "network error" (return `NetworkError`) from "not found" (return None with 404)
- R-A9-5.2: `scan_package` only fires AW-PKG-001 on confirmed not-found, not on network error
- R-A9-5.3: On network error, scan_package returns empty findings (or a LOW info finding, not HIGH)

### R-A9-6: Correct ecosystem detection for npm packages
`_looks_like_pypi()` currently returns True for any non-`@`-prefixed name, so unscoped npm packages (e.g. `express`, `lodash`) are wrongly queried against PyPI.

- R-A9-6.1: `scan_package` accepts an explicit `ecosystem` hint or detects ecosystem from ref syntax
- R-A9-6.2: Unscoped names are not automatically assumed PyPI; npm packages must be queried against npm registry when ecosystem is npm
- R-A9-6.3: Default behavior preserves backward compat (PyPI for non-@ names) unless ecosystem can be inferred

## Out of scope
- Adding new rules (A12 covers rule quality)
- Actual registry network in tests (all network tests are mocked/fake)

## Acceptance
- `ruff check packages/` clean; `mypy --strict packages/warden-core/src` clean
- `pytest packages/warden-core` passes (including new A9 tests)
- New tests for: ignore list, offline mode, directory pruning, network-error vs not-found, ecosystem detection
