"""warden.yaml config loading (build prompt §8.3)."""

from __future__ import annotations

import os
import re
from pathlib import Path

import yaml
from pydantic import BaseModel, Field

_ENV_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")


def _expand_env(value: str) -> str:
    """Expand ${VAR} / ${VAR:-default} using the environment."""

    def _sub(match: re.Match[str]) -> str:
        return os.environ.get(match.group(1), match.group(2) or "")

    return _ENV_RE.sub(_sub, value)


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
    api_key_env: str = "OPENAI_API_KEY"
    timeout_seconds: float = Field(30.0, gt=0)
    max_tokens: int = Field(1024, gt=0)
    max_concurrency: int = Field(2, ge=1)
    max_calls: int = Field(20, ge=1)
    max_total_tokens: int = Field(50_000, ge=1)
    failure_threshold: int = Field(3, ge=1)
    max_input_chars: int = Field(8000, ge=1)
    max_severity: str = "MEDIUM"
    prompt_version: str = "v1"


class IntelConfig(BaseModel):
    update: str = "manual"


class WardenConfig(BaseModel):
    version: int = 1
    scan: ScanConfig = Field(default_factory=ScanConfig)
    policies: list[str] = []
    llm: LLMConfig = Field(default_factory=LLMConfig)
    intel: IntelConfig = Field(default_factory=IntelConfig)

    @classmethod
    def load(cls, path: str | Path = "warden.yaml") -> WardenConfig:
        p = Path(path)
        if not p.exists():
            return cls()
        data = yaml.safe_load(p.read_text()) or {}
        if isinstance(data.get("llm"), dict) and isinstance(data["llm"].get("base_url"), str):
            data["llm"]["base_url"] = _expand_env(data["llm"]["base_url"])
        return cls(**data)
