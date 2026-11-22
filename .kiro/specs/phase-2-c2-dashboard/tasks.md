# Phase 2-C2 — Tasks

1. Create `apps/web/lib/api.ts` — fetch wrapper with NEXT_PUBLIC_API_URL, error handling
2. Update `apps/web/app/page.tsx` — Overview: fetch scans/servers/approvals/audit from API
3. Update `apps/web/app/inventory/page.tsx` — Inventory: fetch servers from API
4. Update `apps/web/app/scans/page.tsx` — Scans: fetch scans from API
5. Update `apps/web/app/approvals/page.tsx` — Approvals: fetch + approve/deny with confirm dialog
6. Update `apps/web/app/audit/page.tsx` — Audit: fetch events + Export NDJSON button
7. Check `apps/web/app/settings/page.tsx` for mock data; wire up if needed
8. Run `pnpm tsc --noEmit` — clean
9. Run `pnpm test` — passes
10. Run `pnpm build` — passes
11. Update REMEDIATION.md C2 row → done*
12. Commit `fix(C2): dashboard fetches real data from API`
