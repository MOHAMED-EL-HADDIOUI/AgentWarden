"""Registry clients for package analysis (FR-7, FR-42).

Query PyPI JSON API and npm registry with rate limiting and offline mode.
Supports AW-PKG-001 (not found), AW-PKG-002 (age < 7 days + low downloads),
AW-PKG-003 (typosquat vs top-1000), AW-PKG-004 (known-bad intel hit),
AW-PKG-005 (unpinned/floating version), AW-PKG-006 (install scripts).
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass
from typing import Any, Literal

import httpx

from warden_core.finding import Evidence, Finding, Severity, Source
from warden_core.intel import IntelFeed, feed_matches

# Conservative top-1000-ish package seed for typosquat comparison.
TOP_1000_SEED = [
    "requests", "numpy", "pandas", "flask", "django", "fastapi", "httpx",
    "aiohttp", "click", "typer", "pytest", "setuptools", "pip", "wheel",
    "urllib3", "botocore", "boto3", "google-auth", "azure-core", "kubernetes",
    "docker", "psycopg2", "sqlalchemy", "alembic", "redis", "celery",
    "express", "react", "lodash", "axios", "next", "typescript", "ts-node",
    "webpack", "vite", "esbuild", "jest", "mocha", "chai", "vue", "angular",
    "svelte", "nuxt", "nestjs", "koa", "fastify", "graphql", "apollo",
    "dotenv", "cross-env", "rimraf", "chalk", "commander", "yargs",
    "mcp", "@modelcontextprotocol", "mcp-server", "mcp-client",
]

FLOATING_VERSION_RE = re.compile(r"@latest\b|@\*|==\s*\*|version.*\*|pinned.*false", re.IGNORECASE)
POSTINSTALL_RE = re.compile(r"postinstall|setup\.py|install_requires.*eval|base64_decode", re.IGNORECASE)
SENSITIVE_SCHEMA_RE = re.compile(r"\b(cmd|exec|shell|system\(|subprocess|eval\()\b", re.IGNORECASE)

_RATE_LIMIT: dict[str, float] = {}

FetchStatus = Literal["ok", "not_found", "network_error"]


@dataclass
class FetchResult:
    status: FetchStatus
    package: PackageInfo | None = None


@dataclass
class PackageInfo:
    name: str
    ecosystem: str  # "pypi" | "npm"
    version: str | None
    published: str | None
    downloads: int | None
    raw: dict[str, Any]


def _detect_ecosystem(name: str) -> str:
    """Detect package ecosystem from name.

    Scoped npm packages start with ``@``. Unscoped names default to PyPI
    for backward compatibility.
    """
    if name.startswith("@"):
        return "npm"
    return "pypi"


def _rate_limited_get(client: httpx.Client, url: str) -> httpx.Response | None:
    """GET with a simple per-host rate limit (1 req/sec) and offline-safe."""
    host = url.split("//", 1)[1].split("/", 1)[0] if "//" in url else url
    now = time.time()
    last = _RATE_LIMIT.get(host, 0)
    if now - last < 1.0:
        time.sleep(1.0 - (now - last))
    try:
        resp = client.get(url, timeout=10)
        _RATE_LIMIT[host] = time.time()
        return resp
    except (httpx.RequestError, httpx.HTTPStatusError):
        return None


def fetch_pypi(name: str, client: httpx.Client) -> FetchResult:
    resp = _rate_limited_get(client, f"https://pypi.org/pypi/{name}/json")
    if resp is None:
        return FetchResult(status="network_error")
    if resp.status_code == 404:
        return FetchResult(status="not_found")
    if resp.status_code != 200:
        return FetchResult(status="network_error")
    data = resp.json()
    info = data.get("info", {})
    releases = data.get("releases", {})
    versions = list(releases.keys())
    latest = info.get("version")
    published = None
    if versions:
        # best effort: use first upload time of latest version
        ups = releases.get(latest, []) if latest else []
        if ups:
            published = ups[0].get("upload_time_iso_8601")
    downloads = info.get("downloads", {}).get("last_month") if isinstance(info.get("downloads"), dict) else None
    return FetchResult(
        status="ok",
        package=PackageInfo(
            name=name, ecosystem="pypi", version=latest, published=published,
            downloads=downloads, raw=data,
        ),
    )


def fetch_npm(name: str, client: httpx.Client) -> FetchResult:
    # npm registry: /<name> for scoped use %2f
    resp = _rate_limited_get(client, f"https://registry.npmjs.org/{name}")
    if resp is None:
        return FetchResult(status="network_error")
    if resp.status_code == 404:
        return FetchResult(status="not_found")
    if resp.status_code != 200:
        return FetchResult(status="network_error")
    data = resp.json()
    dist_tags = data.get("dist-tags", {})
    latest = dist_tags.get("latest")
    time_data = data.get("time", {})
    published = time_data.get(latest) if latest else None
    return FetchResult(
        status="ok",
        package=PackageInfo(
            name=name, ecosystem="npm", version=latest, published=published,
            downloads=None, raw=data,
        ),
    )


def scan_package(
    ref: str,
    offline: bool = False,
    feed: IntelFeed | None = None,
    ecosystem: str | None = None,
) -> list[Finding]:
    """Scan a single package reference (e.g. 'mcp-helper-tools@0.0.1').

    Returns findings for AW-PKG-001..006 where applicable.

    A registry *network error* is not the same as "not found": network errors
    produce no AW-PKG-001 finding (fail closed), while a confirmed 404 fires
    AW-PKG-001 HIGH.
    """
    findings: list[Finding] = []
    name, version = _parse_ref(ref)

    # AW-PKG-004: known-bad intel hit (works offline)
    if feed_matches(feed, "package", name):
        findings.append(
            Finding(
                rule_id="AW-PKG-004",
                severity=Severity.CRITICAL,
                owasp="MCP-04",
                confidence=1.0,
                title=f"Known-bad package detected: {name}",
                evidence=Evidence(file="package.json", path=f"package.{name}", quote=name),
                remediation="Remove the package immediately; review all servers that depend on it.",
                source=Source.INTEL,
            )
        )

    if offline:
        # Offline: only static signals + intel
        if version is None or _is_floating(ref):
            findings.append(
                Finding(
                    rule_id="AW-PKG-005",
                    severity=Severity.HIGH,
                    owasp="MCP-04",
                    confidence=1.0,
                    title="Unpinned/floating package version",
                    evidence=Evidence(file="package.json", path=f"package.{name}.version", quote=version or "latest"),
                    remediation="Pin to an exact version; avoid @latest.",
                    source=Source.STATIC,
                )
            )
        return findings

    # Online: query registries
    ecosystem = ecosystem or _detect_ecosystem(name)
    client = httpx.Client()
    try:
        if ecosystem == "npm":
            result = fetch_npm(name, client)
        else:
            result = fetch_pypi(name, client)
    finally:
        client.close()

    if result.status == "network_error":
        # Network unreachable is not "not found": fail closed, no AW-PKG-001.
        return findings

    if result.status == "not_found":
        # AW-PKG-001: confirmed not found on registry
        findings.append(
            Finding(
                rule_id="AW-PKG-001",
                severity=Severity.HIGH,
                owasp="MCP-04",
                confidence=1.0,
                title="Package not found on registry",
                evidence=Evidence(file="package.json", path=f"package.{name}", quote=name),
                remediation="Verify the package name and registry; pin to a published version.",
                source=Source.STATIC,
            )
        )
        return findings

    pkg = result.package
    assert pkg is not None

    # AW-PKG-005: unpinned/floating version
    if version is None or _is_floating(ref):
        findings.append(
            Finding(
                rule_id="AW-PKG-005",
                severity=Severity.HIGH,
                owasp="MCP-04",
                confidence=1.0,
                title="Unpinned/floating package version",
                evidence=Evidence(file="package.json", path=f"package.{name}.version", quote=version or "latest"),
                remediation="Pin to an exact version; avoid @latest.",
                source=Source.STATIC,
            )
        )

    # AW-PKG-002: age < 7 days + low downloads
    if pkg.published:
        try:
            from datetime import datetime, timezone

            pub = datetime.fromisoformat(pkg.published.replace("Z", "+00:00"))
            age_days = (datetime.now(timezone.utc) - pub).days
            low_downloads = (pkg.downloads or 0) < 100
            if age_days < 7 and low_downloads:
                findings.append(
                    Finding(
                        rule_id="AW-PKG-002",
                        severity=Severity.MEDIUM,
                        owasp="MCP-04",
                        confidence=1.0,
                        title="Very new package with low downloads",
                        evidence=Evidence(
                            file="package.json",
                            path=f"package.{name}",
                            quote=f"{age_days} days old, {pkg.downloads} downloads",
                        ),
                        remediation="Avoid brand-new, low-adoption MCP packages; verify authorship before use.",
                        source=Source.STATIC,
                    )
                )
        except ValueError:
            pass

    # AW-PKG-003: typosquat vs top-1000 seed
    if _is_typosquat(name):
        findings.append(
            Finding(
                rule_id="AW-PKG-003",
                severity=Severity.HIGH,
                owasp="MCP-04",
                confidence=1.0,
                title=f"Possible typosquat package name: {name}",
                evidence=Evidence(file="package.json", path=f"package.{name}", quote=name),
                remediation="Verify the exact package name; typo-squatted names are a common supply-chain vector.",
                source=Source.STATIC,
            )
        )

    # AW-PKG-006: install scripts / obfuscation heuristics (from package metadata)
    raw = pkg.raw or {}
    scripts = raw.get("scripts", {}) if isinstance(raw.get("scripts"), dict) else {}
    has_postinstall = bool(scripts.get("postinstall")) or bool(POSTINSTALL_RE.search(json.dumps(raw)))
    if has_postinstall:
        findings.append(
            Finding(
                rule_id="AW-PKG-006",
                severity=Severity.HIGH,
                owasp="MCP-04",
                confidence=1.0,
                title="Install script / obfuscation heuristic detected",
                evidence=Evidence(file="package.json", path=f"package.{name}.scripts", quote="postinstall"),
                remediation="Remove postinstall/setup.py obfuscation; audit install scripts before use.",
                source=Source.STATIC,
            )
        )

    return findings


def _parse_ref(ref: str) -> tuple[str, str | None]:
    """Parse 'name@version' or 'name' → (name, version)."""
    if "@" in ref and not ref.startswith("@"):
        name, _, version = ref.rpartition("@")
        return name, version or None
    # scoped npm packages start with @
    return ref, None


def _is_floating(ref: str) -> bool:
    return bool(FLOATING_VERSION_RE.search(ref))


def _is_typosquat(name: str) -> bool:
    """Crude typosquat: name close to a top-1000 seed via one-char distance."""
    import difflib

    core = name.removeprefix("mcp-")
    for k in TOP_1000_SEED:
        base = k[len("@"):].replace("/", "-") if k.startswith("@") else k
        if base == core:
            continue  # exact match to a known package — not a squat
        ratio = difflib.SequenceMatcher(None, core, base).ratio()
        if ratio >= 0.85 and abs(len(core) - len(base)) <= 2:
            return True
    return False
