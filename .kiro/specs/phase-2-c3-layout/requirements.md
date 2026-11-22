# Phase 2-C3 — Navigation & interaction quality (requirements)

Scope: C3 (Medium) — Fix navigation and interaction issues in the dashboard.

Findings from audit:
- Native `<a href>` in sidebar.tsx → full page reloads instead of client-side navigation
- Table rows not linked → users can't navigate to detail views from table rows
- No breadcrumbs → users can't tell their location in the app
- Sonner mounted as stub (`Toaster(){return null}`) → no toast/notifications feedback

Requirements (R-C3-*):
- R-C3-1: Sidebar navigation links use Next.js `<Link>` for client-side transitions
- R-C3-2: Table rows in scans/approvals/audit are clickable and navigate to detail views
- R-C3-3: Add breadcrumb navigation showing current location
- R-C3-4: Replace stub Sonner Toaster with functional toast notifications
- R-C3-5: Show toast notifications on key actions (approve/deny, export, scan start)

Acceptance:
- `pnpm tsc --noEmit` clean in `apps/web/`
- `pnpm test` passes in `apps/web/`
- `pnpm build` passes in `apps/web/`
