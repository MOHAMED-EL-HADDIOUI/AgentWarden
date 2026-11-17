# ADR-003: Threat-intel feed format and consumption

## Status
Accepted

## Context
FR-41/FR-42 require a curated threat-intel dataset (`intel/`) consumable by the scanner via `--intel-update` / `--intel-path`. We need a simple, auditable format that works offline (CI default) and online.

## Options considered
1. **JSONL** — one JSON object per line, easy to append, stream, and diff-review in PRs; no external parser beyond stdlib `json`.
2. **YAML directory** — human-friendly but slower to load and harder to diff-review.
3. **SQLite** — overkill for a curated feed; adds a dependency.

## Decision
JSONL under `intel/seed.jsonl`. Each entry: `{type, value/name, source_url, confidence, first_seen, citation, tags, active}`. Scanner loads via `IntelFeed.load()` and matches by `(type, value)`. AW-PKG-004 maps package names to the feed.

## Consequences
- Easy PR review of indicator additions/removals (one line per change).
- Offline-safe (no network required).
- 50+ entries at launch covering MCPoison CVE-2025-54136 and documented poisoning PoCs.

## Reviewers
Tech lead
