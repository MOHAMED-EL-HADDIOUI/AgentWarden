# Phase 2-C2 — Dashboard is a mock (design)

## 1. API client layer (R-C2-1)

Create `apps/web/lib/api.ts`:
- `API_BASE_URL` from `process.env.NEXT_PUBLIC_API_URL` (default `http://localhost:8000`)
- `apiGet<T>(path)` helper using `fetch` with proper error handling, returns typed data
- Throws on non-2xx responses (callers catch and show error state)

## 2. Page-by-page changes

### Overview page (`app/page.tsx`)
- Fetch `GET /scans` → count findings, compute risk score from findings
- Fetch `GET /inventory/servers` → count servers
- Fetch `GET /approvals` → count pending approvals
- Fetch `GET /audit?limit=5` → top findings for table
- Replace mockFindings with real data
- Loading/empty/error states

### Inventory page (`app/inventory/page.tsx`)
- Fetch `GET /inventory/servers` → real server list
- Replace mock `servers` array with fetched data
- Loading/empty/error states

### Scans page (`app/scans/page.tsx`)
- Fetch `GET /scans` → real scan list
- Replace mock `scans` array with fetched data
- Loading/empty/error states

### Approvals page (`app/approvals/page.tsx`)
- Fetch `GET /approvals` → real approvals list
- Approve/Deny buttons → `POST /approvals/{id}/decision` with confirm dialog
- Loading/empty/error states

### Audit page (`app/audit/page.tsx`)
- Fetch `GET /audit` → real audit events
- "Export NDJSON" button → fetch `GET /audit` and download as `.ndjson` file
- Loading/empty/error states

### Settings page (`app/settings/page.tsx`)
- Check if page exists and uses mock data; wire up if needed

## 3. Loading/empty/error states

Each page:
- **Loading**: Show skeleton or spinner while fetching
- **Empty**: Show "No data" message when array is empty
- **Error**: Show error message with retry option

## 4. Files touched

- `apps/web/lib/api.ts` — NEW: API client
- `apps/web/app/page.tsx` — Overview: real data from API
- `apps/web/app/inventory/page.tsx` — Inventory: real data from API
- `apps/web/app/scans/page.tsx` — Scans: real data from API
- `apps/web/app/approvals/page.tsx` — Approvals: real data + approve/deny
- `apps/web/app/audit/page.tsx` — Audit: real data + export
- `apps/web/app/settings/page.tsx` — Settings: check for mock data

## 5. Acceptance
- `pnpm tsc --noEmit` clean in `apps/web/`
- `pnpm test` passes in `apps/web/`
- `pnpm build` passes in `apps/web/`
- No mock data arrays in any page file
