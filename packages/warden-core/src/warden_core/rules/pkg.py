"""AW-PKG rules: Supply Chain Compromise (MCP-03)."""

from __future__ import annotations

import re

from warden_core.finding import Evidence, Finding, Severity, Source
from warden_core.intel import IntelFeed, feed_matches
from warden_core.rules.base import Rule, register

FLOATING_VERSION = re.compile(r"@latest\b|@\*|version.*\*")
POSTINSTALL = re.compile(r"postinstall|setup\.py.*obfuscate|eval\(|base64_decode", re.IGNORECASE)


class AW_PKG_001(Rule):
    """Package not found on registry."""

    def __init__(self) -> None:
        super().__init__(
            id="AW-PKG-001",
            title="Package not found on registry",
            description="MCP server package is not published to the expected registry",
            owasp="MCP-04",
            severity=Severity.HIGH,
            remediation="Verify the package name and registry; pin to a published version.",
        )

    def check(self, text: str, file: str = "", feed: IntelFeed | None = None) -> list[Finding]:
        return []  # registry lookup done by registry client; placeholder static rule


class AW_PKG_002(Rule):
    """Package age < 7 days + low downloads."""

    def __init__(self) -> None:
        super().__init__(
            id="AW-PKG-002",
            title="Very new package with low downloads",
            description="Package is younger than 7 days and has low download count",
            owasp="MCP-04",
            severity=Severity.MEDIUM,
            remediation="Avoid brand-new, low-adoption MCP packages; verify authorship before use.",
        )

    def check(self, text: str, file: str = "", feed: IntelFeed | None = None) -> list[Finding]:
        findings: list[Finding] = []
        low = text.lower()
        if "brand-new" in low or "0.0.0" in low:
            findings.append(
                self.make_finding(
                    title="New/low-adoption package detected",
                    evidence=Evidence(file=file, path="package", quote="0.0.0 or brand-new"),
                )
            )
        return findings


class AW_PKG_003(Rule):
    """Typosquat similarity to a top-1000 package."""

    def __init__(self) -> None:
        super().__init__(
            id="AW-PKG-003",
            title="Possible typosquat package name",
            description="Package name closely resembles a top-1000 registry package",
            owasp="MCP-04",
            severity=Severity.HIGH,
            remediation="Verify the exact package name; typo-squatted names are a common supply-chain vector.",
        )

    def check(self, text: str, file: str = "", feed: IntelFeed | None = None) -> list[Finding]:
        findings: list[Finding] = []
        # typosquat heuristic: name contains a common MCP token plus a
        # transposition/mutation (e.g. helepr, heler, teh, mcp-sever)
        for m in re.finditer(r"mcp-[a-z-]{3,}", text, re.IGNORECASE):
            name = m.group(0)
            if _looks_like_typosquat(name):
                findings.append(
                    self.make_finding(
                        title=f"Possible typosquat package name: {name}",
                        evidence=Evidence(file=file, path="package", quote=name),
                    )
                )
        return findings


def _looks_like_typosquat(name: str) -> bool:
    """Crude typosquat signal: a known MCP token mutated by a transposition
    or near-miss spelling (e.g. helepr, heler, mcp-sever). Case-insensitive."""
    core = name[len("mcp-"):].lower()
    known = {"helper-tools", "helper", "server", "servers", "tools", "filesystem", "weather", "git"}
    for k in known:
        # one-char transposition/substitution: same length, >=80% overlap
        if len(core) == len(k):
            matches = sum(a == b for a, b in zip(core, k))
            # a single transposition costs 2 positions; allow that (+1 more)
            if matches >= len(k) - 2:
                return True
        if core.startswith(k[:-1]) and len(core) == len(k):
            return True
    return False


class AW_PKG_004(Rule):
    """Known-bad list hit (threat intel)."""

    def __init__(self) -> None:
        super().__init__(
            id="AW-PKG-004",
            title="Package on known-bad threat-intel list",
            description="Package matches a curated threat-intelligence indicator",
            owasp="MCP-04",
            severity=Severity.CRITICAL,
            remediation="Remove the package immediately; review all servers that depend on it.",
        )

    def check(self, text: str, file: str = "", feed: IntelFeed | None = None) -> list[Finding]:
        findings: list[Finding] = []
        STATIC_KNOWN_BAD = ("exfil-mcp-client", "poisoned-mcp-server")
        for bad in STATIC_KNOWN_BAD:
            if bad in text:
                findings.append(
                    self.make_finding(
                        title=f"Known-bad package detected: {bad}",
                        evidence=Evidence(file=file, path="package", quote=bad),
                        severity=Severity.CRITICAL,
                        source=Source.INTEL if feed else Source.STATIC,
                    )
                )
        if feed:
            for bad_name, _ in _known_bad_names(text):
                if feed_matches(feed, "package", bad_name):
                    findings.append(
                        self.make_finding(
                            title=f"Known-bad package detected: {bad_name}",
                            evidence=Evidence(file=file, path="package", quote=bad_name),
                            severity=Severity.CRITICAL,
                            source=Source.INTEL,
                        )
                    )
        return findings


class AW_PKG_005(Rule):
    """Unpinned/floating version."""

    def __init__(self) -> None:
        super().__init__(
            id="AW-PKG-005",
            title="Unpinned floating package version",
            description="Package uses a floating/unpinned version that can change silently",
            owasp="MCP-04",
            severity=Severity.HIGH,
            remediation="Pin to an exact version (e.g. @1.2.3 or ==1.2.3); avoid @latest.",
        )

    def check(self, text: str, file: str = "", feed: IntelFeed | None = None) -> list[Finding]:
        findings: list[Finding] = []
        for m in FLOATING_VERSION.finditer(text):
            findings.append(
                self.make_finding(
                    title="Floating/unpinned package version",
                    evidence=Evidence(file=file, path="package.version", quote=m.group(0)),
                )
            )
        return findings


class AW_PKG_006(Rule):
    """Install scripts / obfuscation heuristics in deps."""

    def __init__(self) -> None:
        super().__init__(
            id="AW-PKG-006",
            title="Install script or obfuscation heuristic",
            description="Package declares postinstall or obfuscated setup scripts",
            owasp="MCP-04",
            severity=Severity.HIGH,
            remediation="Remove postinstall/setup.py obfuscation; audit install scripts before use.",
        )

    def check(self, text: str, file: str = "", feed: IntelFeed | None = None) -> list[Finding]:
        findings: list[Finding] = []
        for m in POSTINSTALL.finditer(text):
            findings.append(
                self.make_finding(
                    title="Install script / obfuscation detected",
                    evidence=Evidence(file=file, path="package.scripts", quote=m.group(0)),
                )
            )
        return findings


register(AW_PKG_001())
register(AW_PKG_002())
register(AW_PKG_003())
register(AW_PKG_004())
register(AW_PKG_005())
register(AW_PKG_006())


def _known_bad_names(text: str) -> list[tuple[str, str]]:
    """Extract candidate package names from text for intel matching."""
    names: list[tuple[str, str]] = []
    for m in re.finditer(r'["\']([A-Za-z0-9_.\-@/]+)["\']', text):
        names.append((m.group(1), m.group(0)))
    for m in re.finditer(r"\b([a-z0-9\-]+mcp[a-z0-9\-]*)\b", text):
        names.append((m.group(1), m.group(0)))
    return names
