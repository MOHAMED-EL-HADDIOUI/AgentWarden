# PROGRESS — AgentWarden build log

Format: one line per milestone/decision. Updated after each milestone. Newest first.

## 2026-11-17 — M0 scaffold complete, M1 scanner core complete
- Scaffolded repo root: README.md, LICENSE (Apache-2.0), SECURITY.md, CONTRIBUTING.md, warden.yaml.example, .gitignore, docker-compose.yml (postgres/redis/clickhouse/opa/api/web/gateway-demo)
- Tooling verified: Python 3.12.10, Node 26.13.1, pnpm 10.34.5, Docker 29.9.3 (daemon not running), no OPA binary locally (compose provides it)
- packages/warden-core (pyproject, finding schema, config loader, rule registry/base, scanner, 26 rules across AW-INJ/AW-TOOL/AW-PKG/AW-AUTH/AW-NET/AW-CFG families)
- packages/warden-cli (pyproject, Click CLI: scan with table/json/sarif output, exit codes, warden.yaml fail_on)
- docs/architecture.md, docs/threat-model.md v0, docs/adr/001-opa-policy-engine.md, docs/adr/002-finding-schema.md
- docs/policy-input.schema.json, prompts/tool-description-injection/v1.md
- policies/packs/owasp-mcp-top10 (pack.yaml v1.0.0, rules.rego, test_rules.rego)
- attacks/suite.yaml (30 attacks), intel/seed.jsonl (10 entries)
- fixtures/malicious (5) + fixtures/benign (7) clearly labeled
- scripts/gen-rule-catalog.py, seed-db.sh, make-fixtures.sh
- .github/workflows/ci.yml (lint+type+test-core+docker-compose)

## M0 acceptance (done except docker daemon)
- [x] CI pipeline files present
- [x] architecture doc written
- [ ] docker compose up healthy — blocked: Docker daemon not running on this machine

## M1 acceptance (done)
- [x] >= 25 rules implemented (26)
- [x] warden scan CLI with table/json/sarif output
- [x] exit codes: 0 clean / 1 findings >= fail_on(HIGH default) / 2 internal (scanner never crashes on rule errors)
- [x] warden.yaml loading + fail_on threshold
- [x] all rules have fixture pairs (malicious fire, benign silent)
- [x] warden scan fixtures/malicious exits 1 with CRITICAL findings
- [x] coverage >= 80% on warden-core (87.8%)

## Next: M1 report then M2 (OPA integration, policy test, GitHub Action stub, webhook receiver)

