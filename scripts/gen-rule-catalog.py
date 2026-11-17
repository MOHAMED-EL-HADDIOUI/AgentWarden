#!/usr/bin/env python3
"""Generate docs/rule-catalog.md from rule metadata."""

from __future__ import annotations

import sys

from warden_core.rules import all_rules


def main() -> int:
    rules = all_rules()
    lines = ["# Rule Catalog (auto-generated)", "", "Rule | OWASP | Severity | Remediation", "---|---|---|---"]
    for r in rules:
        lines.append(f"{r.id} | {r.owasp} | {r.severity.value} | {r.remediation}")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
