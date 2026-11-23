# Phase 2-C4 — Accessibility (WCAG) — Medium (design)

## Changes

### 1. Skip-to-content link (R-C4-1)
Add a visually-hidden skip link at the top of `<body>` in `layout.tsx` that jumps to `#main-content`.

### 2. `aria-current="page"` on active nav item (R-C4-2)
Pass `currentPath` to `Sidebar` component; add `aria-current="page"` and `font-semibold text-primary` styling to the matching nav item.

### 3. Sidebar aria-label (R-C4-3)
Add `aria-label="Main navigation"` to the `<aside>` element.

### 4. Settings input labels (R-C4-4)
Add `<label>` elements to both settings inputs (base URL, model).

### 5. Settings checkbox label (R-C4-5)
The checkbox already has a `<label>` wrapper - verify it's properly associated.

### 6. Table caption & scope (R-C4-6)
Add `<caption>` and `scope="col"`/`scope="row"` to all tables (scans, approvals, audit, inventory).

### 7. Color contrast (R-C4-7)
Replace `text-muted-foreground` with `text-foreground-secondary` (darker) on critical small text.

### 8. prefers-reduced-motion (R-C4-8)
Add CSS media query in `globals.css` to disable animations when user prefers reduced motion.

### 9. Decorative icons aria-hidden (R-C4-9)
Add `aria-hidden="true"` to decorative icon elements.

## Files touched
- `apps/web/app/layout.tsx` — skip-to-content link
- `apps/web/components/sidebar.tsx` — aria-label, aria-current on active nav item
- `apps/web/app/inventory/page.tsx` — table caption/scope, aria-hidden icons
- `apps/web/app/scans/page.tsx` — table caption/scope
- `apps/web/app/approvals/page.tsx` — table caption/scope
- `apps/web/app/audit/page.tsx` — table caption/scope
- `apps/web/app/settings/page.tsx` — label elements for inputs/checkbox
- `apps/web/app/globals.css` — prefers-reduced-motion, contrast improvements
