"""Canonical finding schema (see build prompt §8.1)."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class Source(str, Enum):
    STATIC = "static"
    POLICY = "policy"
    LLM = "llm"
    INTEL = "intel"


class Evidence(BaseModel):
    file: str | None = None
    path: str | None = None
    quote: str | None = None
    line: int | None = None


class Finding(BaseModel):
    """A single security finding with full evidence and remediation."""

    rule_id: str = Field(..., description="Rule ID, e.g. AW-TOOL-001")
    severity: Severity
    owasp: str = Field(..., description="OWASP MCP category, e.g. MCP-02")
    title: str
    evidence: Evidence
    remediation: str
    source: Source = Source.STATIC
    confidence: float = Field(1.0, ge=0.0, le=1.0)
    fingerprint: str | None = None
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    def model_post_init(self, __context: Any) -> None:
        if self.fingerprint is None:
            self.fingerprint = self._compute_fingerprint()

    def _compute_fingerprint(self) -> str:
        import hashlib

        payload = f"{self.rule_id}|{self.evidence.file}|{self.evidence.path}|{self.evidence.quote}"
        return "sha256:" + hashlib.sha256(payload.encode()).hexdigest()

    def to_sarif(self) -> dict[str, Any]:
        level = {
            Severity.CRITICAL: "error",
            Severity.HIGH: "error",
            Severity.MEDIUM: "warning",
            Severity.LOW: "note",
            Severity.INFO: "note",
        }[self.severity]
        return {
            "ruleId": self.rule_id,
            "level": level,
            "message": {"text": self.title},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": self.evidence.file or ""},
                        "region": {
                            "startLine": self.evidence.line or 1,
                            "snippet": {"text": self.evidence.quote or ""},
                        },
                    }
                }
            ],
            "help": {"text": self.remediation},
            "properties": {
                "owasp": self.owasp,
                "source": self.source,
                "confidence": self.confidence,
            },
        }
