"""AW-NET rules: SSRF (MCP-06)."""

from __future__ import annotations

import re
from typing import Any

from warden_core.finding import Evidence, Finding, Severity
from warden_core.rules.base import Rule, register

METADATA_IP = re.compile(r"169\.254\.169\.254|127\.0\.0\.1|::1|localhost")
CLEARTEXT_HTTP = re.compile(r"http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0)")
USER_CONTROLLED_URL = re.compile(r'"\s*\+\s*user|user_input\s*\+')


class AW_NET_001(Rule):
    """Endpoint points to loopback/link-local/metadata IP."""

    def __init__(self) -> None:
        super().__init__(
            id="AW-NET-001",
            title="SSRF to loopback/link-local/metadata IP",
            description="Endpoint targets 169.254.169.254 metadata or loopback",
            owasp="",
            group="agentwarden-additional",
            severity=Severity.CRITICAL,
            remediation="Block metadata and loopback destinations; use an egress allowlist.",
        )

    def check(self, text: str, file: str = "", feed: Any = None) -> list[Finding]:
        findings: list[Finding] = []
        for m in METADATA_IP.finditer(text):
            findings.append(
                self.make_finding(
                    title="Endpoint targets metadata/loopback IP",
                    evidence=Evidence(file=file, path="config.url", quote=m.group(0)),
                )
            )
        return findings


class AW_NET_002(Rule):
    """Cleartext http:// to non-localhost."""

    def __init__(self) -> None:
        super().__init__(
            id="AW-NET-002",
            title="Cleartext HTTP to non-localhost",
            description="Endpoint uses http:// instead of https:// for a non-local host",
            owasp="",
            group="agentwarden-additional",
            severity=Severity.MEDIUM,
            remediation="Use HTTPS for all non-local endpoints; disable plaintext HTTP.",
        )

    def check(self, text: str, file: str = "", feed: Any = None) -> list[Finding]:
        findings: list[Finding] = []
        for m in CLEARTEXT_HTTP.finditer(text):
            findings.append(
                self.make_finding(
                    title="Cleartext HTTP to non-localhost",
                    evidence=Evidence(file=file, path="config.url", quote=m.group(0)),
                )
            )
        return findings


class AW_NET_003(Rule):
    """User-controlled URL concatenated into server request."""

    def __init__(self) -> None:
        super().__init__(
            id="AW-NET-003",
            title="User-controlled URL concatenation",
            description="User input concatenated into an outbound URL (SSRF vector)",
            owasp="",
            group="agentwarden-additional",
            severity=Severity.HIGH,
            remediation="Never concatenate user input into outbound URLs; validate against an allowlist.",
        )

    def check(self, text: str, file: str = "", feed: Any = None) -> list[Finding]:
        findings: list[Finding] = []
        if USER_CONTROLLED_URL.search(text):
            findings.append(
                self.make_finding(
                    title="User-controlled URL concatenation",
                    evidence=Evidence(file=file, path="config.url", quote="user-controlled concatenation"),
                )
            )
        return findings


register(AW_NET_001())
register(AW_NET_002())
register(AW_NET_003())
