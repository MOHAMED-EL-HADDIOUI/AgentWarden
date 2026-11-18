"""Tests for threat-intel feed loading and matching (FR-41/FR-42). Network-free."""

from __future__ import annotations

from pathlib import Path

from warden_core.intel import IntelEntry, IntelFeed, feed_matches


def test_load_seed_feed(tmp_path: Path) -> None:
    (tmp_path / "feed.jsonl").write_text(
        '{"type":"package","name":"exfil-mcp-client","confidence":0.95,"active":true,"tags":["a"]}\n'
        '{"type":"domain","value":"bit.ly","confidence":0.8,"active":false}\n'
        '# comment line\n'
        "\n",
        encoding="utf-8",
    )
    feed = IntelFeed.load(tmp_path / "feed.jsonl")
    assert len(feed.entries) == 2
    assert feed.match("package", "exfil-mcp-client") is not None
    assert feed.match("package", "exfil-mcp-client").confidence == 0.95
    # inactive entry is not matched
    assert feed.match("domain", "bit.ly") is None
    assert feed.match("package", "totally-legitimate") is None


def test_load_missing_file_returns_empty() -> None:
    feed = IntelFeed.load(Path(__file__).resolve().parents[3] / "intel" / "nope.jsonl")
    assert len(feed.entries) == 0
    assert feed.match("package", "anything") is None


def test_entry_name_falls_back_to_value() -> None:
    e = IntelEntry(type="package", name="pkg-x")
    assert e.value == "pkg-x"


def test_feed_matches_helpers() -> None:
    feed = IntelFeed.load(Path(__file__).resolve().parents[3] / "intel" / "seed.jsonl")
    assert feed_matches(feed, "package", "exfil-mcp-client") is True
    assert feed_matches(None, "package", "exfil-mcp-client") is False
