# Contributing to AgentWarden

Thank you for helping secure the MCP ecosystem!

## How we work

- Build milestone by milestone (M0–M6 per the build prompt).
- Never start the next milestone before the current acceptance checklist passes.
- One logical change per commit; conventional commit messages.
- Every rule ships with at least one malicious fixture and one benign fixture.
- Security is not a phase — fix vulnerabilities immediately and note them in PROGRESS.md.

## Prerequisites

- Python 3.12+
- Node 20+ and pnpm
- Docker + docker-compose

## Local development

```bash
# Python packages (editable)
cd packages/warden-core && pip install -e . && cd ../warden-cli && pip install -e .

# Node / dashboard
pnpm install
cd apps/web && pnpm dev

# Full stack
docker compose up -d
```

## Testing

```bash
# Core rules + fixtures
cd packages/warden-core && pytest

# Red-team regression (CI gate)
warden redteam --fixtures

# Lint / type
ruff check packages/
mypy --strict packages/warden-core
cd apps/web && pnpm tsc --noEmit
```

## Submitting a PR

- Open a draft PR early, link the milestone issue.
- Include fixture pairs for any new rule.
- Update docs/rule-catalog.md if you add or change a rule.
- Sign off with the DCO (we use conventional commits).

## Code of conduct

Be respectful, assume good faith, and focus on making the product more secure.
