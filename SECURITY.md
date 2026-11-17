# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| v0.1.0  | :white_check_mark: |
| < v0.1.0 | :x: |

## Reporting a Vulnerability

AgentWarden is a security product. We take the security of our own codebase seriously. If you discover a vulnerability, please disclose it responsibly.

**Contact:** security@agentwarden.dev (preferred) or open a private GitHub Security Advisory.

Please include:
- A description of the issue and affected component
- Steps to reproduce
- The potential impact
- Any mitigations you are aware of

## Our commitments

- We will acknowledge your report within 5 business days.
- We will keep you informed of our remediation timeline.
- We will credit you (if you wish) in our security advisories and release notes.
- Releases are signed with cosign/sigstore from v0.1.0 onward.

## Scope

In scope: AgentWarden scanner, CLI, gateway, API, dashboard, GitHub Action, and policies.
Out of scope: third-party MCP servers scanned by AgentWarden (we do not run untrusted code — static + registry signals only).

## Policy

- No hardcoded secrets; secrets are env-only.
- Scanner paths never execute scanned content (SR-2).
- Gateway default config is deny-all (SR-5).
- Audit log is append-only and hash-chained (FR-34).
