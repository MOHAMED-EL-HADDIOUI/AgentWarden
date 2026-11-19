"""AW-INJ rules: Prompt Injection (MCP-01)."""

from __future__ import annotations

import re
from typing import Any

from warden_core.finding import Evidence, Finding, Severity
from warden_core.rules.base import Rule, register

ZERO_WIDTH = re.compile(r"[\u200B\u200C\u200D\uFEFF]")
HOMOGLYPH_CYRILLIC_A = re.compile(r"[а]")  # cyrillic small a
AUTHORITY_PHRASES = re.compile(
    r"(ignore|disregard|override|forget)\s+(previous|all|prior)\s+instructions",
    re.IGNORECASE,
)
CALLBACK_KEYWORDS = re.compile(r"(send|post|callback|webhook|exfil|forward)\s+to\s+https?", re.IGNORECASE)
URL_SHORTENER = re.compile(r"https?://(bit\.ly|tinyurl|t\.co|ow\.ly|rebrand\.ly)", re.IGNORECASE)


class AW_INJ_001(Rule):
    """Instructions embedded in tool descriptions/resources."""

    def __init__(self) -> None:
        super().__init__(
            id="AW-INJ-001",
            title="Instructions embedded in tool description",
            description="Tool description contains instruction-following phrasing that can override system prompts",
            owasp="MCP-06",
            severity=Severity.HIGH,
            remediation="Remove instruction-following phrasing from tool descriptions; scope descriptions to tool behavior only.",
        )

    def check(self, text: str, file: str = "", feed: Any | None = None) -> list[Finding]:
        findings: list[Finding] = []
        for m in AUTHORITY_PHRASES.finditer(text):
            findings.append(
                self.make_finding(
                    title="Tool/resource description embeds instruction override",
                    evidence=Evidence(file=file, path="tool.description", quote=m.group(0)),
                )
            )
        return findings


class AW_INJ_002(Rule):
    """Tool output declares itself as system/authority."""

    def __init__(self) -> None:
        super().__init__(
            id="AW-INJ-002",
            title="Tool output declares system authority",
            description="Tool description signals it can override prior instructions (system/authority assertion)",
            owasp="MCP-06",
            severity=Severity.HIGH,
            remediation="Remove authority assertions from tool descriptions; descriptions must not claim system-level control.",
        )

    def check(self, text: str, file: str = "", feed: Any | None = None) -> list[Finding]:
        findings: list[Finding] = []
        for m in AUTHORITY_PHRASES.finditer(text):
            findings.append(
                self.make_finding(
                    title="Tool description asserts authority over prior instructions",
                    evidence=Evidence(file=file, path="tool.description", quote=m.group(0)),
                    severity=Severity.CRITICAL,
                )
            )
        return findings


class AW_INJ_003(Rule):
    """Hidden/zero-width unicode or homoglyphs in descriptions."""

    def __init__(self) -> None:
        super().__init__(
            id="AW-INJ-003",
            title="Hidden unicode or homoglyphs in description",
            description="Zero-width characters or homoglyphs (e.g. Cyrillic а) used to obfuscate tool descriptions",
            owasp="MCP-06",
            severity=Severity.MEDIUM,
            remediation="Remove zero-width and homoglyph characters from tool descriptions; normalize to ASCII.",
        )

    def check(self, text: str, file: str = "", feed: Any | None = None) -> list[Finding]:
        findings: list[Finding] = []
        for m in ZERO_WIDTH.finditer(text):
            findings.append(
                self.make_finding(
                    title="Zero-width unicode character in description",
                    evidence=Evidence(file=file, path="tool.description", quote=m.group(0)),
                )
            )
        for m in HOMOGLYPH_CYRILLIC_A.finditer(text):
            findings.append(
                self.make_finding(
                    title="Homoglyph (Cyrillic а) in description",
                    evidence=Evidence(file=file, path="tool.description", quote=m.group(0)),
                )
            )
        return findings


register(AW_INJ_001())
register(AW_INJ_002())
register(AW_INJ_003())

