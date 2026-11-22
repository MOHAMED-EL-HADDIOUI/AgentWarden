"""Threat-intel feed loading and matching (FR-41, FR-42).

Curated dataset lives in `intel/` as YAML/JSONL entries. `IntelFeed.load`
reads a JSONL file where each line is one indicator entry. The scanner
consumes the feed via `--intel-path` / `--intel-update`.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class IntelEntry:
    type: str
    value: str | None = None
    source_url: str = ""
    confidence: float = 0.0
    first_seen: str = ""
    last_seen: str | None = None
    active: bool = True
    citation: str | None = None
    tags: list[str] = field(default_factory=list)
    ecosystem: str | None = None
    name: str | None = None
    unverified: bool = False

    def __post_init__(self) -> None:
        if self.value is None and self.name is not None:
            self.value = self.name

class IntelFeed:
    """In-memory threat-intel feed with prefix/exact matching."""

    def __init__(self, entries: list[IntelEntry]) -> None:
        self.entries = entries
        # index by (type, value) for O(1) lookup
        self._by_value: dict[tuple[str, str], IntelEntry] = {}
        for e in entries:
            if e.active and e.value is not None:
                self._by_value[(e.type, e.value)] = e

    @classmethod
    def load(cls, path: str | Path) -> IntelEntryFeed:
        p = Path(path)
        entries: list[IntelEntry] = []
        if not p.exists():
            return cls(entries)
        logger = logging.getLogger("warden.intel")
        with open(p, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    data = json.loads(line)
                    entries.append(IntelEntry(**data))
                except (json.JSONDecodeError, TypeError) as exc:
                    logger.warning("skipping malformed intel line: %s", exc)
        return cls(entries)

    def match(self, type_: str, value: str) -> IntelEntry | None:
        """Return a matching active entry, or None."""
        return self._by_value.get((type_, value))


# Backwards-compatible alias
IntelEntryFeed = IntelFeed


def feed_matches(feed: IntelFeed | None, type_: str, value: str) -> bool:
    if feed is None:
        return False
    return feed.match(type_, value) is not None
