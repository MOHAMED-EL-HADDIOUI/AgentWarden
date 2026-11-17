"""warden.yaml config loading (build prompt §8.3)."""

from __future__ import annotations

from enum import Enum
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field


class IgnoreEntry(BaseModel):
    rule: str
    path: str
    reason: str


class ScanConfig(BaseModel):
    fail_on: str = "HIGH"
    offline: bool = False
    ignore: list[IgnoreEntry] = []


class LLMConfig(BaseModel):
    enabled: bool = False
    base_url: str = "http://localhost:11434"
    model: str = "qwen3"


class IntelConfig(BaseModel):
    update: str = "manual"


class WardenConfig(BaseModel):
    version: int = 1
    scan: ScanConfig = Field(default_factory=ScanConfig)
    policies: list[str] = []
    llm: LLMConfig = Field(default_factory=LLMConfig)
    intel: IntelConfig = Field(default_factory=IntelConfig)

    @classmethod
    def load(cls, path: str | Path = "warden.yaml") -> "WardenConfig":
        p = Path(path)
        if not p.exists():
            return cls()
        data = yaml.safe_load(p.read_text()) or {}
        return cls(**data)
