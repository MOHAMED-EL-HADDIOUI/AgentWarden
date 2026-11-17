# AgentWarden Risk Score

## Formula

The org risk score is a weighted sum of open findings by severity, multiplied by an asset-exposure factor:

```
risk_score = sum(severity_weight[finding.severity] * exposure_factor[asset]) for each open finding
```

| Severity | Weight |
|----------|--------|
| CRITICAL | 10 |
| HIGH     | 7  |
| MEDIUM   | 4  |
| LOW      | 2  |
| INFO     | 1  |

| Exposure | Factor |
|----------|--------|
| internet-facing | 1.5 |
| internal        | 1.0 |

The score is capped at 100.

## Severity × Exposure examples

| Finding | Severity | Weight | Exposure | Factor | Contribution |
|---------|----------|--------|----------|--------|--------------|
| AW-NET-001 (SSRF to metadata) | CRITICAL | 10 | internet-facing | 1.5 | 15 |
| AW-TOOL-001 (callback URL) | HIGH | 7 | internet-facing | 1.5 | 10.5 |
| AW-PERM-001 (wildcard allowlist) | HIGH | 7 | internal | 1.0 | 7 |
| AW-PRIV-001 (PII in description) | MEDIUM | 4 | internal | 1.0 | 4 |

## Implementation

The risk score is computed server-side by `warden-api` (org-scoped query over open findings) and exposed on the dashboard **Overview** page. Unit tests verify the formula:

```
test_risk_score():
    findings = [CRITICAL internet-facing (15), HIGH internal (7)]
    assert score == min(100, 15 + 7) == 22
```

## Why weighted by severity × exposure

A CRITICAL finding on an internet-facing asset is more dangerous than the same finding on an isolated internal asset. The exposure factor lets platform leads prioritize internet-facing MCP gateways first.
