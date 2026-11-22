# Phase 2-A9 — Scan dead config + DoS-by-scan (design)

## 1. Honor `config.scan.ignore` (R-A9-1)

### Implementation
Add `is_ignored(rule_id: str, file_path: str, ignore_entries: list[IgnoreEntry]) -> bool` helper in `scanner.py`.

- For each `IgnoreEntry`: if `entry.rule == rule_id` (or `entry.rule == "*"`) and `fnmatch.fnmatch(file_path, entry.path)` → ignored
- In `scan()`: after computing findings per rule per file, filter out ignored ones before extending
- In `scan_packages()`: filter package-ref findings by ignore entries where `path` matches the package ref string

### Data flow
`WardenConfig.scan.ignore` (list of `IgnoreEntry{rule, path, reason}`) → passed to scan → filter applied.

## 2. Honor `offline` mode in `scan()` (R-A9-2)

- Add `offline`-aware rule gating: rules that require network (AW-PKG-001/002/003/006) are skipped when `offline=True`. Rules that are static (AW-PKG-004 intel, AW-PKG-005 floating version) still run.
- Mark network-requiring rules with a class attribute `network_required: bool = False` on the rule base class; set `True` on AW-PKG-001/002/003/006.
- In `scan()`: `if rule.network_required and offline: continue`
- `offline` param defaults to `config.scan.offline` when `None`.

## 3. Honor `config` in `scan()` (R-A9-3)

- `config.scan.fail_on` → CLI uses for exit code (already handled at CLI layer; no change needed here)
- `config.scan.offline` → default for `offline` param when `None`
- `config.scan.ignore` → R-A9-1

## 4. Prune vendor/VCS directories (R-A9-4)

Add `SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".hg", ".svn", "dist", "build", ".next"}`.

In `scan()` directory traversal: use `os.walk` or filter `rglob` results to skip any path whose parts intersect `SKIP_DIRS`. Use `rglob` + filter `any(part in SKIP_DIRS for part in cand.parts)`.

## 5. Network error ≠ not found (R-A9-5)

### Registry changes
- `fetch_pypi`/`fetch_npm` return a `FetchResult` union: `Ok(PackageInfo)` | `NotFound` | `NetworkError`
- Use a simple dataclass with `status` field ("ok" | "not_found" | "network_error")
- `scan_package`:
  - `NetworkError` → no AW-PKG-001 (return empty findings; network issues are not package problems)
  - `NotFound` → AW-PKG-001 HIGH (as today)
  - `Ok` → proceed with AW-PKG-002/003/005/006

### Fixtures for tests
- Monkeypatch `httpx.Client.get` to simulate: 200 (found), 404 (not found), RequestError (network error)

## 6. Ecosystem detection (R-A9-6)

- `scan_package(ref, offline, feed, ecosystem: str | None = None)` — explicit override
- Auto-detect: if name starts with `@` → npm; if name contains known npm-only markers → npm; otherwise default PyPI (backward compat)
- Add `_detect_ecosystem(name: str) -> str` returning "pypi" | "npm"
- `fetch_pypi` for pypi, `fetch_npm` for npm

## Files touched
- `packages/warden-core/src/warden_core/scanner.py` — ignore, offline, config, pruning
- `packages/warden-core/src/warden_core/registry.py` — FetchResult, network_error vs not_found, ecosystem detection
- `packages/warden-core/src/warden_core/rules/base.py` — `network_required` attribute
- `packages/warden-core/src/warden_core/rules/pkg.py` — set `network_required=True` on AW-PKG-001/002/003/006
- `packages/warden-core/tests/test_scanner.py` — new tests
- `packages/warden-core/tests/test_registry.py` — new file (network error vs not found, ecosystem)
- `docs/audit/REMEDIATION.md` — A9 row → done*

## Acceptance
- `ruff check packages/` clean
- `mypy --strict packages/warden-core/src` clean
- `pytest packages/warden-core` passes (coverage ≥80%)
- New A9 tests pass
