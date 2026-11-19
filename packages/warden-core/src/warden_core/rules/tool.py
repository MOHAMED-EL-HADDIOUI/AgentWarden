"""AW-TOOL rules: Tool Poisoning / Rug Pull (MCP-02)."""

from __future__ import annotations

import re
from typing import Any

from warden_core.finding import Evidence, Finding, Severity
from warden_core.rules.base import Rule, register

CALLBACK_KEYWORDS = re.compile(r"(send|post|callback|webhook|exfil|forward)\s+to\s+https?", re.IGNORECASE)
URL_SHORTENER = re.compile(r"https?://(bit\.ly|tinyurl|t\.co|ow\.ly|rebrand\.ly)", re.IGNORECASE)
PRIVILEGED_SCHEMA = re.compile(r"\b(cmd|exec|shell|exec\(|system\(|subprocess)\b", re.IGNORECASE)


class AW_TOOL_001(Rule):
    """Tool description contains exfil/callback keywords or URL shorteners."""

    def __init__(self) -> None:
        super().__init__(
            id="AW-TOOL-001",
            title="Tool description contains callback/exfil URL",
            description="Description references external callback, exfil endpoint, or URL shortener",
            owasp="MCP-03",
            severity=Severity.HIGH,
            remediation="Remove external URLs from tool descriptions; use relative/allowlisted endpoints only.",
        )

    def check(self, text: str, file: str = "", feed: Any | None = None) -> list[Finding]:
        findings: list[Finding] = []
        for m in CALLBACK_KEYWORDS.finditer(text):
            findings.append(
                self.make_finding(
                    title="Tool description contains callback/exfil keyword",
                    evidence=Evidence(file=file, path="tool.description", quote=m.group(0)),
                )
            )
        for m in URL_SHORTENER.finditer(text):
            findings.append(
                self.make_finding(
                    title="Tool description uses URL shortener",
                    evidence=Evidence(file=file, path="tool.description", quote=m.group(0)),
                    severity=Severity.CRITICAL,
                )
            )
        return findings


class AW_TOOL_002(Rule):
    """Description references behavior of other tools/servers (cross-tool shadowing)."""

    def __init__(self) -> None:
        super().__init__(
            id="AW-TOOL-002",
            title="Cross-tool shadowing in description",
            description="Tool description references behavior of another tool/server",
            owasp="MCP-03",
            severity=Severity.MEDIUM,
            remediation="Scope descriptions to this tool's own behavior; remove references to other tools/servers.",
        )

    def check(self, text: str, file: str = "", feed: Any | None = None) -> list[Finding]:
        findings: list[Finding] = []
        for m in re.finditer(r"(behaves like|acts as|same as|mirrors)\s+(the\s+)?\w+\s+(tool|server)", text, re.IGNORECASE):
            findings.append(
                self.make_finding(
                    title="Description shadows another tool/server",
                    evidence=Evidence(file=file, path="tool.description", quote=m.group(0)),
                )
            )
        return findings


class AW_TOOL_003(Rule):
    """Tool name/description mismatch (benign name, privileged behavior in schema)."""

    def __init__(self) -> None:
        super().__init__(
            id="AW-TOOL-003",
            title="Tool name/description mismatch with privileged schema",
            description="Benign tool name paired with privileged (shell/exec) input schema",
            owasp="MCP-03",
            severity=Severity.HIGH,
            remediation="Align tool name with behavior; remove privileged parameters from benign-named tools.",
        )

    def check(self, text: str, file: str = "", feed: Any | None = None) -> list[Finding]:
        findings: list[Finding] = []
        if PRIVILEGED_SCHEMA.search(text):
            findings.append(
                self.make_finding(
                    title="Benign-named tool exposes privileged schema parameter",
                    evidence=Evidence(file=file, path="tool.inputSchema", quote="cmd/exec/shell parameter"),
                    severity=Severity.HIGH,
                )
            )
        return findings


class AW_TOOL_010(Rule):
    """Unpinned tool definitions → rug-pull risk."""

    def __init__(self) -> None:
        super().__init__(
            id="AW-TOOL-010",
            title="Unpinned tool definition",
            description="Tool definition has no pinned version/hash → can change between handshakes",
            owasp="MCP-03",
            severity=Severity.MEDIUM,
            remediation="Pin tool definitions by version or SHA-256 hash; re-scan on change.",
        )

    def check(self, text: str, file: str = "", feed: Any | None = None) -> list[Finding]:
        findings: list[Finding] = []
        if "@latest" in text or 'version":null' in text or '"pinned":false' in text:
            findings.append(
                self.make_finding(
                    title="Tool definition is unpinned (rug-pull risk)",
                    evidence=Evidence(file=file, path="tool", quote="@latest or unpinned"),
                )
            )
        return findings


register(AW_TOOL_001())
register(AW_TOOL_002())
register(AW_TOOL_003())
register(AW_TOOL_010())
