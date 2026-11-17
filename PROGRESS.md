# PROGRESS — AgentWarden build log

Format: one line per milestone/decision. Updated after each milestone. Newest first.

## 2026-11-17 — M2 policy engine + GitHub Action done
- packages/warden-core: warden_core/opa_client.py (local `opa eval` binary + OPA HTTP sidecar, structured decision/reasons/rule_ids output; degrades gracefully without binary)
- packages/warden-cli: `warden policy test` (opa test on a pack), `warden policy evaluate` (scan target → OPA → print decision JSON; exit 1 on deny/require_approval)
- policies/packs/owasp-mcp-top10/rules.rego rewritten: structured deny (> require_approval > allow) covering MCP-01,02,03,04,05,06,08 + approval reasons MCP-05/07/10; default allow
- policies/packs/owasp-mcp-top10/test_rules.rego: 7 unit tests (deny/approval/allow/precedence)
- packages/warden-api: FastAPI skeleton /healthz /readyz /webhooks/github stub /api/v1/intel/feed stub; tests (4 passed)
- packages/warden-action/action.yml: composite GitHub Action (scan + SARIF upload)
- Dockerfiles for warden-api + warden-gateway; packages/warden-gateway/config/gateway.yaml.example (deny-all default per SR-5)

## M2 acceptance (partially verifiable locally)
- [x] OPA client implemented + unit-tested (mocked subprocess)
- [x] warden policy test / evaluate commands implemented
- [x] Rego pack structured output + 7 unit tests
- [x] GitHub Action action.yml (scan + SARIF upload)
- [x] webhook receiver stub in warden-api
- [ ] Rego tests via `opa test` — blocked: no OPA binary locally (Docker compose provides it; daemon not running)
- [ ] SARIF visible in GH code scanning on test repo — requires GitHub run

## Next: M3 red-team harness + LLM layer


