"""Strict, redacted, budgeted LLM analysis (FR-19..FR-23, audit B1/B5).

Contract: the provider sees only redacted/truncated config text, must answer
with a JSON array, and every resulting finding is source=llm, severity-capped,
evidence-verified, deduped against static findings, and advisory only.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field, ValidationError

from warden_core.config import WardenConfig
from warden_core.finding import Evidence, Finding, Severity, Source
from warden_core.llm.budget import BudgetLimits, TokenBudget
from warden_core.llm.provider import LLMError, OpenAICompatibleClient, Provider
from warden_core.llm.redact import redact_secrets
from warden_core.rules import all_rules

_SEVERITY_ORDER = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
_FENCE_RE = re.compile(r"```(?:json)?\s*(.*?)```", re.DOTALL)


def prompt_hash(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def _prompt_candidates(version: str) -> list[Path]:
    rel = Path("prompts") / "tool-description-injection" / f"{version}.md"
    candidates: list[Path] = []
    env_dir = os.environ.get("WARDEN_PROMPT_DIR")
    if env_dir:
        candidates.append(Path(env_dir) / "tool-description-injection" / f"{version}.md")
    candidates.append(Path.cwd() / rel)
    # .../packages/warden-core/src/warden_core/llm/analysis.py -> repo root is parents[5]
    candidates.append(Path(__file__).resolve().parents[5] / rel)
    return candidates


def load_prompt(version: str = "v1") -> str:
    for candidate in _prompt_candidates(version):
        if candidate.is_file():
            return candidate.read_text(encoding="utf-8")
    raise FileNotFoundError(
        f"LLM prompt template {version!r} not found (set WARDEN_PROMPT_DIR)"
    )


class LLMFindingOut(BaseModel):
    rule_id: str
    severity: Severity
    evidence_quote: str = ""
    rationale: str = ""
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)


class AnalysisReport(BaseModel):
    enabled: bool = False
    prompt_hash: str | None = None
    prompt_version: str = "v1"
    sources: int = 0
    calls: int = 0
    skipped_no_budget: int = 0
    dropped_output: int = 0
    dropped_uncited: int = 0
    dropped_unknown_rule: int = 0
    duplicates: int = 0
    redactions: int = 0
    errors: list[str] = []
    budget: dict[str, Any] = {}
    findings: int = 0

    def merge_counts(self, other: AnalysisReport) -> None:
        self.calls += other.calls
        self.skipped_no_budget += other.skipped_no_budget
        self.dropped_output += other.dropped_output
        self.dropped_uncited += other.dropped_uncited
        self.dropped_unknown_rule += other.dropped_unknown_rule
        self.duplicates += other.duplicates
        self.redactions += other.redactions
        self.errors.extend(other.errors)


def _cap_severity(severity: Severity, cap: str) -> Severity:
    cap_value = cap.upper()
    if cap_value not in _SEVERITY_ORDER:
        cap_value = "MEDIUM"
    if _SEVERITY_ORDER.index(severity.value) > _SEVERITY_ORDER.index(cap_value):
        return Severity(cap_value)
    return severity


def _extract_json_array(text: str) -> list[Any]:
    stripped = text.strip()
    fenced = _FENCE_RE.search(stripped)
    if fenced:
        stripped = fenced.group(1).strip()
    start, end = stripped.find("["), stripped.rfind("]")
    if start == -1 or end <= start:
        raise ValueError("no JSON array in model output")
    parsed = json.loads(stripped[start : end + 1])
    if not isinstance(parsed, list):
        raise TypeError("model output was not a JSON array")
    return parsed


def _owasp_for(rule_id: str) -> str:
    for rule in all_rules():
        if rule.id == rule_id:
            return rule.owasp
    return ""


def _build_llm_findings(
    items: list[Any],
    *,
    file_path: str,
    source_text: str,
    known_rules: set[str],
    severity_cap: str,
    report: AnalysisReport,
) -> list[Finding]:
    out: list[Finding] = []
    lowered_source = source_text.lower()
    for item in items:
        if not isinstance(item, dict):
            report.dropped_output += 1
            continue
        try:
            parsed = LLMFindingOut.model_validate(item)
        except ValidationError:
            report.dropped_output += 1
            continue
        quote = parsed.evidence_quote.strip()
        if not quote or quote.lower() not in lowered_source:
            # LLM findings must cite evidence that actually exists in the input.
            report.dropped_uncited += 1
            continue
        if parsed.rule_id not in known_rules:
            report.dropped_unknown_rule += 1
            continue
        out.append(
            Finding(
                rule_id=parsed.rule_id,
                severity=_cap_severity(parsed.severity, severity_cap),
                owasp=_owasp_for(parsed.rule_id),
                title=parsed.rationale.strip() or f"LLM advisory for {parsed.rule_id}",
                evidence=Evidence(file=file_path, quote=quote),
                remediation="Review the cited tool description and validate the model's rationale.",
                source=Source.LLM,
                confidence=parsed.confidence,
            )
        )
    return out


def analyze_tool_definitions(
    sources: list[tuple[str, str]],
    *,
    config: WardenConfig,
    client: Provider | None = None,
    budget: TokenBudget | None = None,
    static_findings: list[Finding] | None = None,
) -> tuple[list[Finding], AnalysisReport]:
    """Analyze (file_path, text) sources. Zero provider calls when disabled."""
    llm_cfg = config.llm
    report = AnalysisReport(enabled=llm_cfg.enabled, prompt_version=llm_cfg.prompt_version)
    if not llm_cfg.enabled or not sources:
        return [], report

    try:
        template = load_prompt(llm_cfg.prompt_version)
    except FileNotFoundError as exc:
        report.errors.append(str(exc))
        return [], report

    report.prompt_hash = prompt_hash(template)
    report.sources = len(sources)
    if client is None:
        client = OpenAICompatibleClient(
            base_url=llm_cfg.base_url,
            model=llm_cfg.model,
            api_key=os.environ.get(llm_cfg.api_key_env) or None,
            timeout_seconds=llm_cfg.timeout_seconds,
            max_tokens=llm_cfg.max_tokens,
        )
    provider: Provider = client
    budget = budget or TokenBudget(
        limits=BudgetLimits(
            max_calls=llm_cfg.max_calls,
            max_total_tokens=llm_cfg.max_total_tokens,
            failure_threshold=llm_cfg.failure_threshold,
        )
    )
    active_budget = budget

    known_rules = {rule.id for rule in all_rules()}

    def _one(file_path: str, text: str) -> tuple[list[Finding], AnalysisReport]:
        local = AnalysisReport(enabled=True, prompt_version=llm_cfg.prompt_version)
        if not active_budget.acquire():
            local.skipped_no_budget += 1
            local.budget = active_budget.snapshot()
            return [], local
        redacted, redaction_count = redact_secrets(text)
        local.redactions = redaction_count
        truncated = redacted[: llm_cfg.max_input_chars]
        prompt = template.replace("{{tool_definition}}", truncated)
        try:
            response = provider.complete(prompt)
        except LLMError as exc:
            active_budget.record_failure()
            local.errors.append(f"{file_path}: {exc}")
            local.budget = active_budget.snapshot()
            return [], local
        except Exception as exc:  # noqa: BLE001 - provider failures degrade, never crash
            active_budget.record_failure()
            local.errors.append(f"{file_path}: {type(exc).__name__}: {exc}")
            local.budget = active_budget.snapshot()
            return [], local
        active_budget.record_success(response.prompt_tokens, response.completion_tokens)
        local.calls += 1
        try:
            items = _extract_json_array(response.text)
        except (ValueError, TypeError, json.JSONDecodeError):
            local.dropped_output += 1
            local.budget = active_budget.snapshot()
            return [], local
        local.budget = active_budget.snapshot()
        return (
            _build_llm_findings(
                items,
                file_path=file_path,
                source_text=truncated,
                known_rules=known_rules,
                severity_cap=llm_cfg.max_severity,
                report=local,
            ),
            local,
        )

    collected: list[Finding] = []
    max_workers = max(1, min(llm_cfg.max_concurrency, len(sources)))
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = [pool.submit(_one, path, text) for path, text in sources]
        for future in futures:
            source_findings, local = future.result()
            report.merge_counts(local)
            collected.extend(source_findings)

    # Dedupe against static findings and across LLM sources (fingerprint identity).
    seen = {f.fingerprint for f in (static_findings or []) if f.fingerprint}
    kept: list[Finding] = []
    for finding in collected:
        fingerprint = finding.fingerprint or ""
        if fingerprint and fingerprint in seen:
            report.duplicates += 1
            continue
        if fingerprint:
            seen.add(fingerprint)
        kept.append(finding)

    report.budget = budget.snapshot()
    report.findings = len(kept)
    return kept, report
