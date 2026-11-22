# Phase 2-C2 — Dashboard is a mock (requirements)

Scope: C2 (High) — Replace all mock data in the dashboard with real API calls to `warden-api`, add loading/empty/error states, and make buttons functional.

Findings from audit:
- Every page renders module-level constant arrays (risk score "42", 3 servers, 2 pending approvals)
- Zero `fetch`/`NEXT_PUBLIC_API_URL` usage (verified)
- Buttons inert ("Export NDJSON" has no handler)
- Settings LLM toggle persists nothing
- No loading/empty/error states
- No confirm dialogs

Requirements (R-C2-*):
- R-C2-1: Create an API client (`lib/api.ts`) that fetches from `NEXT_PUBLIC_API_URL` with error handling
- R-C2-2: Overview page — fetch real scan findings, risk score, server count, pending approvals from API
- R-C2-3: Inventory page — fetch real server list from `/inventory/servers`
- R-C2-4: Scans page — fetch real scan list from `/scans`
- R-C2-5: Approvals page — fetch real approvals from `/approvals`; approve/deny buttons call `POST /approvals/{id}/decision` with confirm dialog
- R-C2-6: Audit page — fetch real audit events from `/audit`; "Export NDJSON" button downloads audit data
- R-C2-7: All pages show loading state while fetching, empty state when no data, error state on failure
- R-C2-8: No module-level constant mock data arrays remain in any page

Acceptance:
- `pnpm tsc --noEmit` clean in `apps/web/`
- `pnpm test` passes in `apps/web/`
- `pnpm build` passes in `apps/web/`
- All pages fetch from API (no mock data arrays)
