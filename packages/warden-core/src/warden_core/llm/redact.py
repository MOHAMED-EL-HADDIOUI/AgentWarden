"""Secret redaction that MUST run before any content leaves for an LLM (B2/B1)."""

from __future__ import annotations

import re

# Ordered: specific credential shapes first, then assignment-style secrets.
_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.DOTALL),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bnpm_[A-Za-z0-9]{20,}\b"),
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{12,}"),
    re.compile(
        r"(?i)\b(api[_-]?key|secret|token|password|passwd|client[_-]?secret|access[_-]?key)"
        r"(['\"]?)(\s*[:=]\s*)(['\"]?)[^\s'\"]{8,}\4"
    ),
    re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@"),  # URL userinfo
)


def redact_secrets(text: str) -> tuple[str, int]:
    """Return (redacted_text, replacement_count). Redaction is conservative:
    only well-known credential shapes and assignment-style secrets are masked.
    """
    count = 0
    out = text
    for pattern in _PATTERNS:
        def _sub(match: re.Match[str]) -> str:
            nonlocal count
            count += 1
            if match.re.groups >= 4:
                # Assignment-style secret: keep the key/quoting, mask the value.
                return (
                    f"{match.group(1)}{match.group(2)}"
                    f"{match.group(3)}{match.group(4)}[REDACTED]"
                )
            return "[REDACTED]"

        out = pattern.sub(_sub, out)
    return out, count
