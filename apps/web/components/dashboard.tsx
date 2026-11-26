"use client"

import * as React from "react"
import { cn } from "@/lib/utils"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { SeverityBadge } from "@/components/ui/severity"
import { EmptyState } from "@/components/ui/states"
import { ShieldCheck } from "lucide-react"

export interface Finding {
  rule_id: string
  severity: string
  owasp: string
  title: string
  evidence: { file?: string; path?: string; quote?: string; line?: number }
  remediation: string
  source: string
}

const RISK_TONE = (score: number) => {
  if (score >= 70) return { label: "Critical", cls: "text-sev-critical", ring: "hsl(var(--sev-critical))" }
  if (score >= 40) return { label: "Elevated", cls: "text-sev-high", ring: "hsl(var(--sev-high))" }
  if (score >= 15) return { label: "Guarded", cls: "text-sev-medium", ring: "hsl(var(--sev-medium))" }
  return { label: "Healthy", cls: "text-success", ring: "hsl(var(--success))" }
}

/** Radial risk gauge — the page's single focal element. */
export function RiskGauge({ score }: { score: number }) {
  const pct = Math.max(0, Math.min(100, score))
  const tone = RISK_TONE(pct)
  const r = 42
  const c = 2 * Math.PI * r
  const offset = c - (pct / 100) * c

  return (
    <div className="flex items-center gap-5">
      <div className="relative h-28 w-28 shrink-0">
        <svg viewBox="0 0 100 100" className="h-full w-full -rotate-90" role="img" aria-label={`Risk score ${pct} out of 100, ${tone.label}`}>
          <circle cx="50" cy="50" r={r} fill="none" stroke="hsl(var(--border))" strokeWidth="8" />
          <circle
            cx="50" cy="50" r={r} fill="none"
            stroke={tone.ring}
            strokeWidth="8"
            strokeLinecap="round"
            strokeDasharray={c}
            strokeDashoffset={offset}
            style={{ transition: "stroke-dashoffset 700ms cubic-bezier(0.16,1,0.3,1)" }}
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className={cn("tabular text-2xl font-semibold leading-none", tone.cls)}>{pct}</span>
          <span className="mt-1 text-[10px] uppercase tracking-[0.12em] text-muted-foreground">/ 100</span>
        </div>
      </div>
      <div className="space-y-1">
        <p className="text-sm font-medium">Organisation risk</p>
        <p className={cn("text-xs font-semibold uppercase tracking-wide", tone.cls)}>{tone.label}</p>
        <p className="max-w-[16rem] text-xs text-muted-foreground">
          Severity-weighted across every finding from all scans.
        </p>
      </div>
    </div>
  )
}

export function StatCard({
  label,
  value,
  hint,
  icon: Icon,
  tone = "primary",
  href,
}: {
  label: string
  value: number | string
  hint?: string
  icon: React.ComponentType<{ className?: string }>
  tone?: "primary" | "critical" | "warning" | "success" | "muted"
  href?: string
}) {
  const tones: Record<string, string> = {
    primary: "bg-primary/10 text-primary ring-primary/20",
    critical: "bg-sev-critical/10 text-sev-critical ring-sev-critical/20",
    warning: "bg-sev-medium/10 text-sev-medium ring-sev-medium/20",
    success: "bg-success/10 text-success ring-success/20",
    muted: "bg-muted text-muted-foreground ring-border",
  }
  const body = (
    <div className="surface group flex items-start justify-between gap-3 p-5 transition-all duration-200 hover:shadow-[var(--shadow-raised)]">
      <div className="min-w-0 space-y-1">
        <p className="text-xs font-medium uppercase tracking-[0.06em] text-muted-foreground">{label}</p>
        <p className="tabular text-2xl font-semibold leading-tight">{value}</p>
        {hint && <p className="truncate text-xs text-muted-foreground">{hint}</p>}
      </div>
      <span className={cn("flex h-9 w-9 shrink-0 items-center justify-center rounded-lg ring-1 ring-inset", tones[tone])}>
        <Icon className="h-[18px] w-[18px]" aria-hidden="true" />
      </span>
    </div>
  )
  return href ? (
    <a href={href} className="block rounded-[var(--radius)] focus-visible:ring-2 focus-visible:ring-ring">{body}</a>
  ) : (
    body
  )
}

const SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] as const

/** Stacked distribution bar + legend. Color is paired with a label and count. */
export function SeverityBar({ findings }: { findings: Finding[] }) {
  const counts = React.useMemo(() => {
    const m: Record<string, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 }
    for (const f of findings) {
      const k = (f.severity || "INFO").toUpperCase()
      m[k] = (m[k] ?? 0) + 1
    }
    return m
  }, [findings])

  const total = findings.length
  const fills: Record<string, string> = {
    CRITICAL: "bg-sev-critical",
    HIGH: "bg-sev-high",
    MEDIUM: "bg-sev-medium",
    LOW: "bg-sev-low",
    INFO: "bg-sev-info",
  }

  return (
    <div className="surface p-5">
      <div className="mb-3 flex items-baseline justify-between">
        <h3 className="text-sm font-semibold">Findings by severity</h3>
        <span className="tabular text-xs text-muted-foreground">{total} total</span>
      </div>
      <div className="flex h-2.5 w-full overflow-hidden rounded-full bg-muted" role="img" aria-label={SEV_ORDER.map((s) => `${counts[s]} ${s}`).join(", ")}>
        {total > 0 &&
          SEV_ORDER.map((s) =>
            counts[s] > 0 ? (
              <div key={s} className={cn("h-full", fills[s])} style={{ width: `${(counts[s] / total) * 100}%` }} />
            ) : null
          )}
      </div>
      <ul className="mt-4 grid grid-cols-2 gap-2 sm:grid-cols-5">
        {SEV_ORDER.map((s) => (
          <li key={s} className="flex items-center gap-2">
            <span className={cn("h-2 w-2 shrink-0 rounded-full", fills[s])} aria-hidden="true" />
            <div className="min-w-0">
              <p className="tabular text-sm font-medium leading-none">{counts[s]}</p>
              <p className="mt-1 text-[10px] uppercase tracking-wide text-muted-foreground">{s}</p>
            </div>
          </li>
        ))}
      </ul>
    </div>
  )
}

export function FindingsTable({ findings, limit }: { findings: Finding[]; limit?: number }) {
  const rows = limit ? findings.slice(0, limit) : findings
  if (rows.length === 0) {
    return (
      <EmptyState
        icon={ShieldCheck}
        title="No findings"
        description="No issues detected in the latest scans. Run `warden scan` to refresh results."
      />
    )
  }
  return (
    <Table>
      <caption className="sr-only">Findings detected by the scanner</caption>
      <TableHeader>
        <TableRow>
          <TableHead>Severity</TableHead>
          <TableHead>Rule</TableHead>
          <TableHead className="w-full">Title</TableHead>
          <TableHead>OWASP</TableHead>
          <TableHead className="hidden lg:table-cell">Evidence</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {rows.map((f, i) => (
          <TableRow key={`${f.rule_id}-${i}`}>
            <TableCell><SeverityBadge severity={f.severity} /></TableCell>
            <TableCell className="whitespace-nowrap font-mono text-xs text-muted-foreground">{f.rule_id}</TableCell>
            <TableCell className="font-medium">{f.title}</TableCell>
            <TableCell className="whitespace-nowrap text-xs text-muted-foreground">{f.owasp || "—"}</TableCell>
            <TableCell className="hidden max-w-[22rem] truncate font-mono text-xs text-muted-foreground lg:table-cell">
              {f.evidence?.file ?? "—"}
              {f.evidence?.line ? `:#${f.evidence.line}` : ""}
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  )
}
