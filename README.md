<div align="center">

  <h1>AgentWarden</h1>
  <p><strong>Find the risk. Enforce the policy. Keep the evidence.</strong></p>
  <p>Security controls for Model Context Protocol (MCP) servers, tools, packages, and agent runtimes.</p>

  [![CI](https://github.com/MOHAMED-EL-HADDIOUI/AgentWarden/actions/workflows/ci.yml/badge.svg)](https://github.com/MOHAMED-EL-HADDIOUI/AgentWarden/actions/workflows/ci.yml)
  ![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
  ![FastAPI](https://img.shields.io/badge/API-FastAPI-009688?logo=fastapi&logoColor=white)
  ![Next.js](https://img.shields.io/badge/Dashboard-Next.js-000000?logo=nextdotjs)
  ![OPA](https://img.shields.io/badge/Policy-OPA-7D9BFF?logo=openpolicyagent&logoColor=white)
  [![Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

  **32 rule identifiers** · **31 red-team fixtures** · **SARIF** · **OPA** · **Runtime gateway**

</div>

---

## MCP is a new trust boundary. Treat it like one.

An MCP configuration can launch local commands, connect to remote endpoints, declare tools, and pass data between an agent and external systems. A malicious description, an unsafe package reference, an over-broad permission, or an unreviewed outbound destination can turn a useful integration into a security problem.

**AgentWarden is a security toolkit for the MCP lifecycle.** It inspects MCP configurations and package references, evaluates policy, runs repeatable red-team fixtures, and provides a runtime gateway for controlled tool access.

The design goal is to connect security findings to enforceable decisions — not merely produce another dashboard of alerts.

## One workflow, from discovery to enforcement

    MCP configs / package references
                |
                v
         Static scanner
      rules + optional intel + optional LLM analysis
                |
                v
         JSON / table / SARIF findings
                |
                v
          OPA policy gate
       allow / deny / require_approval
                |
                v
        Runtime gateway controls
      default-deny · egress allowlist · HITL
                |
                v
      Hash-chained audit evidence

The platform also includes a FastAPI service, a Next.js dashboard, PostgreSQL persistence, Redis-backed workflow state, ClickHouse infrastructure, and a GitHub Action package.

## What is included

| Component | Responsibility |
| --- | --- |
| **warden-core** | MCP configuration parsing, finding models, static rule registry, package registry clients, threat-intel parsing, optional LLM analysis. |
| **warden-cli** | Scan, package, red-team, OPA policy, and evaluation commands; table, JSON, and SARIF output. |
| **warden-api** | FastAPI service for scans, inventory, policies, approvals, findings, audit events, and threat intelligence. |
| **warden-gateway** | HTTP proxy and STDIO sidecar with policy checks, egress controls, human approval hooks, and response redaction. |
| **apps/web** | Next.js dashboard for scans, findings, inventory, policies, approvals, audit, and status. |
| **policies/** | Rego policy pack for OPA decisions. |
| **packages/warden-action** | GitHub Action integration for scanning and exposing result outputs. |
| **attacks/** | Fixture-based red-team suite for repeatable detection regression checks. |

## Scan an MCP project

The CLI scans local JSON/YAML configuration without executing the scanned server code.

    # Human-readable findings
    warden scan ./my-mcp-project

    # Machine-readable JSON
    warden scan ./my-mcp-project --format json

    # SARIF for GitHub code scanning
    warden scan ./my-mcp-project --format sarif --out warden.sarif

    # Fail on HIGH or above (the default threshold)
    warden scan ./my-mcp-project --fail-on HIGH

The scanner currently has **32 rule identifiers** in its generated catalog, mapped to OWASP MCP Top 10 categories and supporting checks. Rule families cover authentication, configuration, injection, network exposure, permissions, privacy, paths, denial of service, audit posture, tool definitions, and package supply-chain signals.

A finding includes a rule identifier, severity, evidence, source, remediation guidance, and confidence metadata. Ignore/suppression entries require a reason and are reported rather than silently disappearing.

### Package reference checks

    # Registry and local threat-feed checks
    warden packages exfil-mcp-client@1.0.0 --intel-path intel/seed.jsonl

    # Offline / deterministic input sources only
    warden packages mcp-helper-tools@1.0.0 --intel-path intel/seed.jsonl --offline

Registry unavailability is not treated as proof that a package does not exist. The scanner distinguishes confirmed registry responses from network uncertainty.

### Important threat-intelligence caveat

The committed seed file contains 50 entries, and they are explicitly marked **unverified** in the data. Treat this file as a development/test seed, not as a vetted or authoritative threat-intelligence feed. Verify source URLs, package identities, and CVE references independently before using any entry for a security decision.

## Red-team regression checks

    warden redteam --fixtures

The fixture suite contains **31 scenarios** covering MCP-oriented attack patterns. The default CI threshold is 90%; the local release-candidate verification record reports 31/31 fixture detections at that checkpoint.

Fixture detection is a regression signal against the included test corpus. It is not proof that every real-world attack, malicious server, or novel payload will be detected. Live probing is separate and requires an explicit acknowledgement that you own or are authorized to test the target:

    warden redteam --target YOUR_OWN_TEST_TARGET --i-understand

## Policy as code with OPA

    # Test the Rego pack
    warden policy test --pack policies/packs/owasp-mcp-top10

    # Scan locally and evaluate the resulting findings
    warden policy evaluate ./my-mcp-project --pack policies/packs/owasp-mcp-top10

The policy engine returns an explicit decision:

- **allow** — policy conditions are satisfied.
- **deny** — a blocking condition is present.
- **require_approval** — a human decision is required.

The CLI policy commands require the OPA executable on PATH. The Docker Compose stack includes an OPA service for the API/runtime stack.

The policy integration is designed to fail closed when policy evaluation is unavailable. Review and test the Rego pack against your own risk tolerance before enforcing it in production.

## Runtime gateway: default-deny by design

The gateway is intended to sit between an agent runtime and MCP tools. The example configuration demonstrates:

- HTTP proxy and STDIO sidecar modes.
- Default-deny tool authorization.
- Explicit egress destination allowlists.
- Human-in-the-loop approval hooks for protected actions.
- Redaction of sensitive tool-response content before forwarding.
- Audit events linked to organization and request context.

A gateway configuration is a security policy. Start from the example and explicitly allow only the tools and destinations your environment needs:

    warden-gateway run --config packages/warden-gateway/config/gateway.yaml.example

Do not expose the example configuration as a production policy without reviewing tool permissions, outbound hosts, secrets, and approval requirements.

## Optional LLM analysis — additive, bounded, and off by default

The static scanner remains the baseline. LLM analysis is opt-in and designed to add context, not remove deterministic findings.

- Provider access uses an OpenAI-compatible API configuration.
- Sensitive values are redacted before provider calls.
- Model output is schema-validated and checked against existing evidence and known rule identifiers.
- Severity is bounded by the static finding context.
- Token/call budgets and a circuit breaker constrain provider use.
- Provider failure degrades to static-only findings.
- The default configuration makes no model calls.

Use the evaluation command with a labeled corpus when changing prompts or model behavior:

    warden llm-eval --cases evals/tool-poisoning.jsonl --threshold 0.8

LLM-assisted analysis is advisory. It does not replace static checks, policy gates, or security review.

## Architecture

    packages/
      warden-core/       parsers · rules · findings · intel · LLM
      warden-cli/        command-line interface
      warden-api/        FastAPI · SQLAlchemy · Alembic
      warden-gateway/    HTTP / STDIO runtime controls
      warden-action/     GitHub Action
    apps/
      web/               Next.js security dashboard
    policies/
      packs/             OPA Rego policy bundles
    attacks/             red-team fixtures
    intel/               threat-intel seed data
    docs/                architecture · threat model · audits

The API uses PostgreSQL for persistent state and Redis for bounded workflow/approval state. ClickHouse is included in the full local stack. Organization-scoped access checks belong at the API boundary; the gateway must use server-side policy decisions rather than trust client-supplied organization identity.

## Run locally

### Requirements

- Python 3.12 or later.
- Docker Compose for the full platform stack.
- Node.js 20 and pnpm/Corepack for the dashboard.
- OPA on PATH for direct CLI policy test/evaluate commands.

### 1. Clone the correct repository and install the CLI

    git clone https://github.com/MOHAMED-EL-HADDIOUI/AgentWarden.git
    cd AgentWarden

    python -m venv .venv
    # Linux/macOS:
    source .venv/bin/activate
    # Windows PowerShell:
    # .venv\Scripts\Activate.ps1

    python -m pip install -e packages/warden-core -e packages/warden-cli

Then run:

    warden --help
    warden scan ./my-mcp-project

### 2. Install API and gateway components

    python -m pip install -e packages/warden-api -e packages/warden-gateway

### 3. Start the full stack

    docker compose up -d --build --wait

The Compose file starts PostgreSQL, Redis, ClickHouse, OPA, the API, dashboard, and a demo gateway. Local endpoints are configured in docker-compose.yml:

| Service | Local address |
| --- | --- |
| Dashboard | http://localhost:3000 |
| API | http://localhost:8000 |
| API health | http://localhost:8000/healthz |
| OPA | http://localhost:8181 |
| Demo gateway | http://localhost:8787 |

Stop the stack with:

    docker compose down

Use a dedicated local development environment. The Compose defaults are not production credentials or production network policy.

## CI, tests, and release status

The GitHub Actions workflow is intended to check:

- Ruff and strict mypy for the Python core.
- Core, API, and gateway pytest suites.
- Fixture-based red-team detection threshold.
- OPA syntax and Rego tests.
- OWASP mapping, dependency, and generated rule-catalog gates.
- Gitleaks scanning.
- Dashboard TypeScript, Vitest, and Next.js build.
- Playwright accessibility / happy-path tests.
- Docker Compose health and API / OPA / dashboard smoke tests.

The repository's remediation records document successful local verification for these gates. **The latest README-triggered hosted run is not fully green:** the Python lint job failed on Ruff findings (including `UP017` datetime-UTC modernization and `EXE001` shebang/file-mode mismatches). The docs/OWASP/dependency/catalog, pytest + red-team, Gitleaks, OPA, and web jobs had passed when inspected; Docker Compose and Playwright were still running at that point. Check the [Actions page](https://github.com/MOHAMED-EL-HADDIOUI/AgentWarden/actions) for the final run outcome.

### Release candidate

The repository has a published [v0.1.0-rc1 pre-release](https://github.com/MOHAMED-EL-HADDIOUI/AgentWarden/releases/tag/v0.1.0-rc1) with Python distributions and SHA-256 checksums.

<badge>UNSIGNED PRE-RELEASE</badge>

The release notes explicitly state that the artifacts are not cosign-signed and have no provenance attestation. SHA-256 checksums detect accidental corruption; they are not a publisher signature. Do not mistake this release candidate for a signed production release.

## Security notes and operational follow-ups

Before using AgentWarden to protect real environments:

- Rotate any credential that may have been exposed in repository history; the audit/remediation tracker records this as an owner action.
- Re-run dependency and container-image audits against the exact commit and deployment environment.
- Replace development secrets and review the API authentication, organization membership, gateway egress, and OPA policies.
- Verify the audit chain and retention configuration in the target database.
- Review and independently validate any threat-intelligence entries before enabling them as decision inputs.
- Run the red-team suite against owned fixtures and add tests for the MCP servers and tools you actually deploy.

See [the threat model](docs/threat-model.md), [architecture](docs/architecture.md), [rule catalog](docs/rule-catalog.md), [remediation tracker](docs/audit/REMEDIATION.md), and [audit closeout](docs/audit/CLOSEOUT.md).

## Contributing

1. Create a focused branch from main.
2. Add or update a rule with its OWASP mapping, evidence, remediation, and fixture.
3. Update the generated rule catalog when rule metadata changes.
4. Add red-team fixtures for meaningful detection changes.
5. Run the relevant Python, OPA, web, and Compose gates.

Never commit API tokens, private MCP configuration, customer prompts, production audit logs, or live credentials.

## License

Apache-2.0 — see [LICENSE](LICENSE).

---

<div align="center">

**AgentWarden** — security that follows the agent from configuration to runtime.

</div>
