"""AW-AUTH rules: Insufficient Authentication (MCP-04)."""

from __future__ import annotations

import re
from typing import Any

from warden_core.finding import Evidence, Finding, Severity
from warden_core.rules.base import Rule, register

STATIC_KEY = re.compile(r"(api[_-]?key|token|secret)\s*[\"']?\s*[:=]\s*[\"']?[A-Za-z0-9_\-]{16,}", re.IGNORECASE)
ENV_SECRET = re.compile(r"(SECRET|API_KEY|TOKEN)\s*=", re.IGNORECASE)


class AW_AUTH_001(Rule):
    """Static API key/token in config."""

    def __init__(self) -> None:
        super().__init__(
            id="AW-AUTH-001",
            title="Static API key/token in config",
            description="Hardcoded static API key or token found in MCP config",
            owasp="MCP-01",
            severity=Severity.HIGH,
            remediation="Replace static keys with OAuth/token broker; load secrets from env at runtime.",
        )

    def check(self, text: str, file: str = "", feed: Any | None = None) -> list[Finding]:
        findings: list[Finding] = []
        for m in STATIC_KEY.finditer(text):
            findings.append(
                self.make_finding(
                    title="Hardcoded static API key/token",
                    evidence=Evidence(file=file, path="config.env", quote=m.group(0)[:40]),
                )
            )
        return findings


class AW_AUTH_002(Rule):
    """No auth scheme declared for HTTP transport."""

    def __init__(self) -> None:
        super().__init__(
            id="AW-AUTH-002",
            title="No auth scheme for HTTP transport",
            description="HTTP/SSE endpoint declares no authentication scheme",
            owasp="MCP-07",
            severity=Severity.MEDIUM,
            remediation="Declare an auth scheme (bearer/oauth) for HTTP MCP endpoints.",
        )

    def check(self, text: str, file: str = "", feed: Any | None = None) -> list[Finding]:
        findings: list[Finding] = []
        if '"url":' in text and ('"auth":null' in text or '"auth": ""' in text):
            findings.append(
                self.make_finding(
                    title="HTTP endpoint with no auth scheme",
                    evidence=Evidence(file=file, path="config.auth", quote="null"),
                )
            )
        return findings


class AW_AUTH_003(Rule):
    """Credential in env file committed to repo."""

    def __init__(self) -> None:
        super().__init__(
            id="AW-AUTH-003",
            title="Credential in committed env file",
            description="Env file with secrets is committed to the repository",
            owasp="MCP-01",
            severity=Severity.HIGH,
            remediation="Remove .env from version control; add to .gitinject; use secret manager.",
        )

    def check(self, text: str, file: str = "", feed: Any | None = None) -> list[Finding]:
        findings: list[Finding] = []
        # base64-looking secret value assigned to a SECRET-named key
        b64_secret = re.compile(r'"\s*(SECRET|API_KEY|TOKEN)\s*"\s*:\s*"[A-Za-z0-9+/]{16,}={0,2}"', re.IGNORECASE)
        if b64_secret.search(text):
            findings.append(
                self.make_finding(
                    title="Base64-encoded secret assigned to SECRET-named key",
                    evidence=Evidence(file=file, path="config.env", quote="SECRET=..."),
                )
            )
        return findings


register(AW_AUTH_001())
register(AW_AUTH_002())
register(AW_AUTH_003())
