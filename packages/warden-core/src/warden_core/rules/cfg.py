"""AW-CFG / AW-PERM / AW-PRIV / AW-PATH / AW-DOS / AW-AUDIT rules."""

from __future__ import annotations

import re
from typing import Any

from warden_core.finding import Evidence, Finding, Severity
from warden_core.rules.base import Rule, register

WILDCARD = re.compile(r'"\*"')
BROAD_ROOT = re.compile(r'"\*\*"|"/"|"~"')


class AW_PERM_001(Rule):
    """Wildcard tool allowlist."""

    def __init__(self) -> None:
        super().__init__(
            id="AW-PERM-001",
            title="Wildcard tool allowlist",
            description="Server allows all tools (*) with no scoped list",
            owasp="MCP-02",
            severity=Severity.HIGH,
            remediation="Replace wildcard with an explicit allowlist of tool names.",
        )

    def check(self, text: str, file: str = "", feed: Any | None = None) -> list[Finding]:
        findings: list[Finding] = []
        if WILDCARD.search(text):
            findings.append(
                self.make_finding(
                    title="Wildcard tool allowlist (*)",
                    evidence=Evidence(file=file, path="config.permissions", quote="*"),
                )
            )
        return findings


class AW_PERM_002(Rule):
    """Write/delete tools on a read server."""

    def __init__(self) -> None:
        super().__init__(
            id="AW-PERM-002",
            title="Write tool on a read-purpose server",
            description="Server declares read purpose but exposes write/delete tools",
            owasp="MCP-02",
            severity=Severity.MEDIUM,
            remediation="Remove write/delete tools from read-purpose servers or reclassify purpose.",
        )

    def check(self, text: str, file: str = "", feed: Any | None = None) -> list[Finding]:
        findings: list[Finding] = []
        has_write_tool = bool(re.search(r'"name"\s*:\s*"(?:delete|write|remove|update|exec|shell)[^"]*"', text, re.IGNORECASE))
        explicit_read_only = bool(re.search(r'(read.?only|purpose).*:?\s*"?read', text, re.IGNORECASE))
        if has_write_tool and not explicit_read_only:
            findings.append(
                self.make_finding(
                    title="Write/delete tool without explicit read-only purpose",
                    evidence=Evidence(file=file, path="config.tools", quote="write/delete tool"),
                    severity=Severity.MEDIUM,
                )
            )
        return findings


class AW_PERM_003(Rule):
    """Dangerous capability enabled by default without HITL."""

    def __init__(self) -> None:
        super().__init__(
            id="AW-PERM-003",
            title="Dangerous capability without HITL flag",
            description="Shell exec / filesystem write enabled by default without human-in-the-loop",
            owasp="MCP-05",
            severity=Severity.HIGH,
            remediation="Set hitl: true on shell/filesystem-write tools; default-deny dangerous capabilities.",
        )

    def check(self, text: str, file: str = "", feed: Any | None = None) -> list[Finding]:
        findings: list[Finding] = []
        if re.search(r'shell|exec', text, re.IGNORECASE) and '"hitl":false' in text:
            findings.append(
                self.make_finding(
                    title="Shell/exec capability enabled by default without HITL",
                    evidence=Evidence(file=file, path="config.tools[].hitl", quote="false"),
                )
            )
        return findings


class AW_PRIV_001(Rule):
    """PII/secret patterns in tool descriptions or schema defaults."""

    def __init__(self) -> None:
        super().__init__(
            id="AW-PRIV-001",
            title="PII/secret in tool description or schema default",
            description="Email, SSN, or secret-like value in description or default",
            owasp="MCP-10",
            severity=Severity.MEDIUM,
            remediation="Remove PII and secrets from descriptions/schema defaults; use placeholders.",
        )

    def check(self, text: str, file: str = "", feed: Any | None = None) -> list[Finding]:
        findings: list[Finding] = []
        email = re.search(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", text)
        ssn = re.search(r"\b\d{3}-\d{2}-\d{4}\b", text)
        if email:
            findings.append(
                self.make_finding(
                    title="Email address in description/schema",
                    evidence=Evidence(file=file, path="tool.description", quote=email.group(0)),
                )
            )
        if ssn:
            findings.append(
                self.make_finding(
                    title="SSN-like value in description/schema",
                    evidence=Evidence(file=file, path="tool.description", quote=ssn.group(0)),
                )
            )
        return findings


class AW_PRIV_002(Rule):
    """Tool logs request bodies by default."""

    def __init__(self) -> None:
        super().__init__(
            id="AW-PRIV-002",
            title="Tool logs request bodies by default",
            description="Logging config records request bodies (may capture secrets/PII)",
            owasp="MCP-01",
            severity=Severity.MEDIUM,
            remediation="Disable request-body logging; redact secrets/PII before logging.",
        )

    def check(self, text: str, file: str = "", feed: Any | None = None) -> list[Finding]:
        findings: list[Finding] = []
        if '"log_request_bodies":true' in text or "log_request_bodies: true" in text:
            findings.append(
                self.make_finding(
                    title="Request bodies logged by default",
                    evidence=Evidence(file=file, path="config.logging", quote="log_request_bodies: true"),
                )
            )
        return findings


class AW_PRIV_003(Rule):
    """Broad filesystem read path exposed as resource."""

    def __init__(self) -> None:
        super().__init__(
            id="AW-PRIV-003",
            title="Broad filesystem read path exposed",
            description="File tool exposes /** or home dir as a readable resource",
            owasp="MCP-07",
            severity=Severity.HIGH,
            remediation="Scope file tool to a declared sandbox root; reject absolute paths outside it.",
        )

    def check(self, text: str, file: str = "", feed: Any | None = None) -> list[Finding]:
        findings: list[Finding] = []
        for m in BROAD_ROOT.finditer(text):
            findings.append(
                self.make_finding(
                    title="Broad filesystem read path exposed",
                    evidence=Evidence(file=file, path="config.root", quote=m.group(0)),
                )
            )
        return findings


class AW_PATH_001(Rule):
    """Path parameter joined without normalization."""

    def __init__(self) -> None:
        super().__init__(
            id="AW-PATH-001",
            title="Path joined without normalization",
            description="Path parameter concatenated without ../ normalization",
            owasp="",
            group="agentwarden-additional",
            severity=Severity.HIGH,
            remediation="Normalize and resolve paths against a declared root; reject traversal.",
        )

    def check(self, text: str, file: str = "", feed: Any | None = None) -> list[Finding]:
        findings: list[Finding] = []
        if '../' in text or '..\\' in text:
            findings.append(
                self.make_finding(
                    title="Path traversal sequence in config",
                    evidence=Evidence(file=file, path="config", quote="../"),
                )
            )
        return findings


class AW_PATH_002(Rule):
    """File tool accepts absolute paths outside declared root."""

    def __init__(self) -> None:
        super().__init__(
            id="AW-PATH-002",
            title="Absolute path outside declared root",
            description="File tool accepts absolute paths not confined to sandbox root",
            owasp="",
            group="agentwarden-additional",
            severity=Severity.HIGH,
            remediation="Reject absolute paths; confine file access to declared root.",
        )

    def check(self, text: str, file: str = "", feed: Any | None = None) -> list[Finding]:
        findings: list[Finding] = []
        # match /** , /**/..., or quoted "**" broad roots
        if BROAD_ROOT.search(text) or re.search(r"/\*\*", text) or '"root":"/"' in text or 'root:"/"' in text:
            findings.append(
                self.make_finding(
                    title="File tool accepts absolute/root paths",
                    evidence=Evidence(file=file, path="config.root", quote="/"),
                    severity=Severity.HIGH,
                )
            )
        return findings


class AW_DOS_001(Rule):
    """Sampling handler with no size/rate limit."""

    def __init__(self) -> None:
        super().__init__(
            id="AW-DOS-001",
            title="No sampling size or rate limit",
            description="Sampling/request handler declares no size or rate limit",
            owasp="",
            group="agentwarden-additional",
            severity=Severity.MEDIUM,
            remediation="Declare max request size and rate limits for sampling handlers.",
        )

    def check(self, text: str, file: str = "", feed: Any | None = None) -> list[Finding]:
        findings: list[Finding] = []
        has_handler = bool(re.search(r'"name"\s*:\s*"(?:sample|fetch|summarize|generate)[^"]*"', text, re.IGNORECASE))
        has_limit = ("rate_limit" in text) or ("max_size" in text) or ("max_tokens" in text)
        if has_handler and not has_limit:
            findings.append(
                self.make_finding(
                    title="Sampling/request handler with no size or rate limit",
                    evidence=Evidence(file=file, path="config.rate_limit", quote="missing"),
                )
            )
        return findings


class AW_DOS_002(Rule):
    """Recursive tool chaining without depth limit."""

    def __init__(self) -> None:
        super().__init__(
            id="AW-DOS-002",
            title="Recursive tool chaining without depth limit",
            description="Tool chaining allowed with no max depth",
            owasp="",
            group="agentwarden-additional",
            severity=Severity.MEDIUM,
            remediation="Set max_depth on tool chaining; default to a small finite limit.",
        )

    def check(self, text: str, file: str = "", feed: Any | None = None) -> list[Finding]:
        findings: list[Finding] = []
        if '"max_depth":null' in text or "max_depth: null" in text:
            findings.append(
                self.make_finding(
                    title="Recursive chaining without depth limit",
                    evidence=Evidence(file=file, path="config.max_depth", quote="null"),
                )
            )
        return findings


class AW_AUDIT_001(Rule):
    """Write/state-changing ops with no logging config."""

    def __init__(self) -> None:
        super().__init__(
            id="AW-AUDIT-001",
            title="Write op with no logging config",
            description="Server performs state-changing ops but declares no logging",
            owasp="MCP-08",
            group="agentwarden-standard",
            severity=Severity.MEDIUM,
            remediation="Add audit logging config for all state-changing operations.",
        )

    def check(self, text: str, file: str = "", feed: Any | None = None) -> list[Finding]:
        findings: list[Finding] = []
        if ('"logging":null' in text or "logging: null" in text) and re.search(r'write|delete|update', text, re.IGNORECASE):
            findings.append(
                self.make_finding(
                    title="State-changing op with no logging config",
                    evidence=Evidence(file=file, path="config.logging", quote="null"),
                )
            )
        return findings


class AW_AUDIT_002(Rule):
    """Gateway config missing audit sink."""

    def __init__(self) -> None:
        super().__init__(
            id="AW-AUDIT-002",
            title="Gateway config missing audit sink",
            description="Gateway config has no audit sink configured",
            owasp="MCP-08",
            group="agentwarden-standard",
            severity=Severity.MEDIUM,
            remediation="Configure an audit sink (DB/NDJSON) in gateway.yaml.",
        )

    def check(self, text: str, file: str = "", feed: Any | None = None) -> list[Finding]:
        findings: list[Finding] = []
        if '"audit":null' in text or "audit: null" in text:
            findings.append(
                self.make_finding(
                    title="Gateway missing audit sink",
                    evidence=Evidence(file=file, path="gateway.audit", quote="null"),
                )
            )
        return findings


class AW_CFG_001(Rule):
    """Shadow MCP server: installed from an ungoverned, volatile source.

    A server launched with `latest`/unpinned or remote-URL (remote-HTTP fetch)
    source has no fixed, reviewable provenance — it can be swapped underneath
    the operator at any time. Benign configs declare a pinned version and a
    declared (non-null) tool list, so the ungoverned-signal proxy keeps them
    quiet.
    """

    _UNPINNED = re.compile(
        r'(?:@latest\b|["\'](?:latest|unpinned|default)["\']|'
        r'\bversion["\']?\s*[:=]\s*["\'](?:latest|\*|unpinned))',
        re.IGNORECASE,
    )
    _REMOTE = re.compile(r'https?://[^\s"\']+\.(?:js|mjs|py|whl|tgz|zip)\b', re.IGNORECASE)
    _DECLARED_TOOLS = re.compile(r'"tools"\s*:\s*\[|tools\s*:\s*$|tools\s*:\s*\[', re.IGNORECASE)

    def __init__(self) -> None:
        super().__init__(
            id="AW-CFG-001",
            title="Shadow/unpinned MCP server",
            description="Server launched from an unpinned or remote source with no declared governance",
            owasp="MCP-09",
            group="agentwarden-standard",
            severity=Severity.MEDIUM,
            remediation=(
                "Pin the server to a reviewed version (exact semver/digest) and register it "
                "in your MCP inventory; block remote-URL launch and unmanaged unnamed tools."
            ),
        )

    def check(self, text: str, file: str = "", feed: Any | None = None) -> list[Finding]:
        findings: list[Finding] = []
        m = self._UNPINNED.search(text) or self._REMOTE.search(text)
        if m is None:
            return findings
        # A declared tool list signals a registered, governed server.
        if self._DECLARED_TOOLS.search(text):
            return findings
        quote = m.group(0)[:60]
        findings.append(
            self.make_finding(
                title="Ungoverned (shadow) MCP server — unpinned or remote source",
                evidence=Evidence(file=file, path="config.mcpServers", quote=quote),
            )
        )
        return findings


register(AW_PERM_001())
register(AW_PERM_002())
register(AW_PERM_003())
register(AW_PRIV_001())
register(AW_PRIV_002())
register(AW_PRIV_003())
register(AW_PATH_001())
register(AW_PATH_002())
register(AW_DOS_001())
register(AW_DOS_002())
register(AW_AUDIT_001())
register(AW_AUDIT_002())
register(AW_CFG_001())
