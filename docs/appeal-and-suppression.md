# Bias, false positives, and appeals (B6)

AgentWarden findings are **advisory**. Nothing in the scanner blocks a merge or
execution by itself; the operator chooses the threshold (`fail_on`, default
HIGH), so a human decides what is gating.

## Known sources of false positives

- Rules are keyword/regex heuristics over configuration text, not a semantic
  analysis. Ambiguous descriptions can match.
- `AW-PKG-003` (typosquat) compares names against popular packages; it can flag
  legitimate small projects. Evidence includes the similarity rationale, and
  registry failures degrade to `unknown` rather than a finding.
- LLM findings are capped at `MEDIUM` in severity and require an exact evidence
  quote; they are supplementary, never gating on their own.
- Threat-intel signals are marked `unverified` when a source cannot be
  resolved; absence of a source is never presented as proof.

## Suppression / appeal path

1. Triage the finding (rule ID, file, evidence quote).
2. If it is a false positive, add an `ignore` entry in `warden.yaml` with a
   written reason:

   ```yaml
   scan:
     ignore:
       - rule: AW-PKG-003
         path: "servers/acme-internal/*"
         reason: "internal package, reviewed 2026-11-23"
   ```

3. Re-run the scan. Suppressed findings are **not silently dropped**: each one
   is reported on stderr as `suppressed: <rule> <path> (<reason>)`, so CI logs
   retain the decision and its justification.
4. A reason is required by convention and is surfaced verbatim; an appeal
   without a reason is not accepted in review.

## Fairness

The scanner analyzes MCP server configuration and tool metadata only. It does
not infer or use demographic attributes, so outcome differences between
projects stem from configuration content, not people. Popularity-based signals
are the main fairness risk and are mitigated by exposing the evidence and by
treating "unknown" (registry unreachable) as unknown, not malicious.

## Limits

There is no ticketing integration or formal appeal SLA. Teams should route
disputed findings through their normal security review and keep the ignore
reason current.
