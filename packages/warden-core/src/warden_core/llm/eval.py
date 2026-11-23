"""Small labeled evaluation harness for the LLM analysis layer (audit B1/B3).

This does not prove broad efficacy; it makes the layer measurable and gives CI
(or a maintainer) a regression signal against a curated corpus.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from warden_core.config import WardenConfig
from warden_core.llm.analysis import analyze_tool_definitions
from warden_core.llm.provider import Provider


@dataclass
class EvalCase:
    id: str
    text: str
    malicious: bool
    expected_rule: str | None = None


@dataclass
class EvalResult:
    total: int = 0
    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0
    misses: list[str] = field(default_factory=list)
    false_positives: list[str] = field(default_factory=list)

    @property
    def precision(self) -> float:
        denom = self.tp + self.fp
        return self.tp / denom if denom else 1.0

    @property
    def recall(self) -> float:
        denom = self.tp + self.fn
        return self.tp / denom if denom else 1.0

    def as_dict(self) -> dict[str, Any]:
        return {
            "total": self.total,
            "tp": self.tp,
            "fp": self.fp,
            "tn": self.tn,
            "fn": self.fn,
            "precision": round(self.precision, 3),
            "recall": round(self.recall, 3),
            "misses": self.misses,
            "false_positives": self.false_positives,
        }


def load_cases(path: str | Path) -> list[EvalCase]:
    cases: list[EvalCase] = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        raw = json.loads(line)
        cases.append(
            EvalCase(
                id=str(raw["id"]),
                text=str(raw["text"]),
                malicious=bool(raw["malicious"]),
                expected_rule=raw.get("expected_rule"),
            )
        )
    return cases


def run_eval(
    cases: list[EvalCase],
    *,
    config: WardenConfig,
    client: Provider,
) -> EvalResult:
    result = EvalResult(total=len(cases))
    for case in cases:
        findings, _ = analyze_tool_definitions(
            [(case.id, case.text)], config=config, client=client
        )
        flagged = bool(findings)
        if case.malicious and flagged:
            result.tp += 1
        elif case.malicious and not flagged:
            result.fn += 1
            result.misses.append(case.id)
        elif not case.malicious and flagged:
            result.fp += 1
            result.false_positives.append(case.id)
        else:
            result.tn += 1
    return result
