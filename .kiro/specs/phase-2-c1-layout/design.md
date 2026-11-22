# Phase 2-C1 — Layout actively broken (design)

## 1. Layout fix (R-C1-1, R-C1-2)

### Current (broken)
`app/layout.tsx`:
```tsx
<Sidebar />
<div className="flex-1 p-8">
  <main>{children}</main>
  <Toaster />
</div>
```
`Sidebar` renders `<aside className="fixed left-0 top-0 h-screen w-64 ...">` — fixed position, removed from document flow, 256px wide. The content div starts at the left edge of the viewport and slides underneath the sidebar.

### Fixed
- Sidebar: `hidden lg:flex fixed left-0 top-0 h-screen w-64 ...` — hidden on mobile (below `lg` breakpoint), visible on desktop
- Content wrapper: `<div className="flex-1 p-8 lg:pl-64">` — `pl-64` (256px left padding) only on desktop to clear the sidebar; `p-8` always for inner padding

### Mobile behavior
- Sidebar is hidden (`hidden lg:flex`) — no overlap, full-width content
- A hamburger/drawer can be added in a follow-up; hiding is the safe minimal fix

### Files touched
- `apps/web/app/layout.tsx` — sidebar class + content div padding class

## 2. Files NOT touched (out of scope for C1)
- `apps/web/components/sidebar.tsx` — component itself is fine; only its usage in layout needs the class change
- Individual page files — they render inside `<main>{children}</main>` and inherit the layout width

## 3. Acceptance (exit criteria)
- `pnpm tsc` clean in `apps/web/`
- `pnpm test` passes in `apps/web/`
- `pnpm build` passes in `apps/web/`
