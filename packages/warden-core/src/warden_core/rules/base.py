"""Rule registry and base rule interface."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from warden_core.finding import Evidence, Finding, Severity, Source


@dataclass
class Rule:
    id: str
    title: str
    description: str
    owasp: str = ""
    group: str = "agentwarden-standard"
    severity: Severity = Severity.HIGH
    remediation: str = ""
    enabled: bool = True
    network_required: bool = False

    def check(self, *args: Any, **kwargs: Any) -> list[Finding]:
        raise NotImplementedError

    def make_finding(
        self,
        *,
        title: str,
        evidence: Evidence,
        severity: Severity | None = None,
        source: Source = Source.STATIC,
        confidence: float = 1.0,
        remediation: str | None = None,
    ) -> Finding:
        return Finding(
            rule_id=self.id,
            severity=severity or self.severity,
            owasp=self.owasp,
            title=title,
            evidence=evidence,
            remediation=remediation or self.remediation,
            source=source,
            confidence=confidence,
        )


_REGISTRY: dict[str, Rule] = {}


def register(rule: Rule) -> None:
    _REGISTRY[rule.id] = rule


def get(rule_id: str) -> Rule | None:
    return _REGISTRY.get(rule_id)


def all_rules() -> list[Rule]:
    return list(_REGISTRY.values())
