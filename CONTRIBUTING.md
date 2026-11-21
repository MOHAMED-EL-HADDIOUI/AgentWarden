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
# Python packages (editable) — run from the repo root
pip install -e packages/warden-core -e packages/warden-cli -e packages/warden-api -e packages/warden-gateway

# Node / dashboard — there is no root package.json; install inside apps/web
cd apps/web && pnpm install && pnpm dev

# Full stack
docker compose up -d --wait
```

## Testing

```bash
# Core rules + fixtures (pytest addopts enforce --cov-fail-under=80)
cd packages/warden-core && pytest
cd packages/warden-api && pytest
cd packages/warden-gateway && pytest

# Red-team regression (CI gate; >=90%, non-zero exit below)
warden redteam --fixtures

# Policy unit tests (needs an `opa` binary on PATH; v0 pack)
opa test --v0-compatible policies/packs/owasp-mcp-top10
# or: warden policy test

# Lint / type
ruff check packages/ scripts/
mypy --strict packages/warden-core/src
cd apps/web && pnpm tsc --noEmit && pnpm test
```

## Submitting a PR

- Open a draft PR early, link the milestone issue.
- Include fixture pairs for any new rule.
- Regenerate `docs/rule-catalog.md` (`python scripts/gen-rule-catalog.py > docs/rule-catalog.md`); CI runs `gen-rule-catalog.py --check`, so hand edits will fail the build.
- New rules need an `owasp` label from `scripts/owasp_mcp_top10_2025_snapshot.txt` (or `""` for additional checks) and a fixture pair; `check_owasp_mapping.py` gates the labels.
- Sign off with the DCO (we use conventional commits).

## Code of conduct

Be respectful, assume good faith, and focus on making the product more secure.
