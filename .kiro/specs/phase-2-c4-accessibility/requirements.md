# Phase 2-C4 — Accessibility (WCAG) — Medium (requirements)

Scope: C4 (Medium) — Fix accessibility issues across the dashboard.

Findings from audit:
- No skip-to-content link → keyboard users must tab through sidebar to reach main content
- Nav items lack `aria-current="page"` → screen reader users can't tell current page
- `<aside>` without accessible name → screen readers can't identify sidebar purpose
- Settings inputs placeholder-only → no accessible labels for inputs
- Checkbox unlabeled → checkbox has no associated label text
- Tables missing `<caption>`/`scope` → tables lack proper semantic structure
- `text-muted-foreground` on white ≈4.5:1 borderline at 12px → contrast issues
- `prefers-reduced-motion` unhandled → no respect for user motion preferences
- Decorative icons not hidden from AT → screen readers announce decorative icons

Requirements (R-C4-*):
- R-C4-1: Add skip-to-content link at top of each page
- R-C4-2: Add `aria-current="page"` to active nav item in sidebar
- R-C4-3: Add `aria-label` to sidebar `<aside>`
- R-C4-4: Add `<label>` elements to all settings inputs
- R-C4-5: Add `<label>` to settings checkbox
- R-C4-6: Add `<caption>` and `scope` attributes to all tables
- R-C4-7: Improve color contrast for muted text
- R-C4-8: Add `prefers-reduced-motion` media query handling
- R-C4-9: Add `aria-hidden` to decorative icons

Acceptance:
- `pnpm tsc --noEmit` clean in `apps/web/`
- `pnpm test` passes in `apps/web/`
- `pnpm build` passes in `apps/web/`
