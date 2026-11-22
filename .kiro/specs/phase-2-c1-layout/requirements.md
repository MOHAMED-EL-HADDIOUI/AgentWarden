# Phase 2-C1 — Layout actively broken (requirements)

Scope: C1 (High) — Fix dashboard layout so the sidebar does not overlap page content, and add mobile responsiveness.

Findings from audit:
- `components/sidebar.tsx:17` uses `fixed w-64` (256px fixed sidebar)
- `app/layout.tsx:23` content wrapper has no `pl-64`/`ml-64` to offset the sidebar
- On mobile there is no collapse/drawer for the sidebar

Requirements (R-C1-*):
- R-C1-1: Sidebar must not overlap main content on desktop; content area must start to the right of the sidebar
- R-C1-2: On mobile (below lg breakpoint), sidebar must not overlap content (hide sidebar or collapse to drawer)
- R-C1-3: Layout must not break existing navigation links or dashboard widgets
- R-C1-4: All existing page routes (`/`, `/inventory`, `/scans`, `/policies`, `/approvals`, `/audit`, `/settings`) must render correctly with the new layout

Acceptance:
- `pnpm tsc` clean in `apps/web/`
- `pnpm test` passes in `apps/web/`
- `pnpm build` passes in `apps/web/`
- Manual verification: sidebar visible on desktop, content not overlapped; sidebar hidden on mobile
