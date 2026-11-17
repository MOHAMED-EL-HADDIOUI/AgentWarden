"""AgentWarden API data models (data model §7 subset)."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field


class ScanStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"


class ScanCreate(BaseModel):
    path: str | None = None
    repo_url: str | None = None
    config: dict[str, Any] | None = None
    fail_on: str = "HIGH"
    offline: bool = False


class ScanRun(BaseModel):
    id: str
    org_id: str
    project_id: str | None = None
    commit_sha: str | None = None
    started_at: datetime
    finished_at: datetime | None = None
    status: ScanStatus
    stats_json: dict[str, Any] = {}
    config_json: dict[str, Any] = {}
    llm_enabled: bool = False


class FindingCreate(BaseModel):
    rule_id: str
    severity: str
    owasp: str
    title: str
    evidence: dict[str, Any]
    remediation: str
    source: str = "static"
    confidence: float = 1.0


class FindingOut(BaseModel):
    id: str
    scan_run_id: str
    rule_id: str
    severity: str
    title: str
    evidence: dict[str, Any]
    owasp: str
    source: str
    fingerprint: str
    suppressed: bool = False
    status: str = "open"


class PolicyEvaluateIn(BaseModel):
    subject_type: str
    subject_id: str
    input: dict[str, Any]


class PolicyDecisionOut(BaseModel):
    decision: str  # allow | deny | require_approval
    reasons: list[str] = []
    rule_ids: list[str] = []


def new_id() -> str:
    return str(uuid4())
