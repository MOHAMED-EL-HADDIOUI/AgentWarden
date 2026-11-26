"use client"

import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { PageHeader, ErrorState } from "@/components/ui/states"
import { getAuditVerify, API_BASE_URL } from "@/lib/api"
import { Activity, CheckCircle2, RefreshCw, XCircle } from "lucide-react"
import { useCallback, useEffect, useState } from "react"

type Probe = { name: string; path: string; description: string }

const PROBES: Probe[] = [
  { name: "Health", path: "/healthz", description: "Process liveness" },
  { name: "Readiness", path: "/readyz", description: "Dependency readiness" },
  { name: "Scans", path: "/scans", description: "Scan history endpoint" },
  { name: "Inventory", path: "/inventory/servers", description: "Server inventory endpoint" },
  { name: "Policies", path: "/policies", description: "Policy registry endpoint" },
  { name: "Approvals", path: "/approvals", description: "HITL queue endpoint" },
  { name: "Audit", path: "/audit", description: "Audit log endpoint" },
  { name: "Intel feed", path: "/intel/feed", description: "Threat intel endpoint" },
]

type Result = { status: "ok" | "fail" | "loading"; code?: number; ms?: number }

export default function Status() {
  const [results, setResults] = useState<Record<string, Result>>({})
  const [chain, setChain] = useState<any | null>(null)
  const [checkedAt, setCheckedAt] = useState<string | null>(null)

  const run = useCallback(async () => {
    const initial: Record<string, Result> = {}
    PROBES.forEach((p) => (initial[p.name] = { status: "loading" }))
    setResults(initial)

    await Promise.all(
      PROBES.map(async (p) => {
        const start = performance.now()
        try {
          const res = await fetch(`${API_BASE_URL}${p.path}`, { cache: "no-store" })
          setResults((prev) => ({
            ...prev,
            [p.name]: { status: res.ok ? "ok" : "fail", code: res.status, ms: Math.round(performance.now() - start) },
          }))
        } catch {
          setResults((prev) => ({
            ...prev,
            [p.name]: { status: "fail", ms: Math.round(performance.now() - start) },
          }))
        }
      })
    )

    const verify = await getAuditVerify().catch(() => null)
    setChain(verify)
    setCheckedAt(new Date().toLocaleTimeString())
  }, [])

  useEffect(() => {
    run()
  }, [run])

  const values = Object.values(results)
  const okCount = values.filter((r) => r.status === "ok").length
  const failed = values.filter((r) => r.status === "fail").length
  const settled = values.length === PROBES.length && values.every((r) => r.status !== "loading")
  const allOk = settled && failed === 0

  return (
    <div className="space-y-6">
      <PageHeader
        title="System status"
        description="Live probes against this dashboard's API surface, plus audit-chain verification."
        actions={
          <Button variant="outline" size="sm" onClick={run}>
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" /> Re-check
          </Button>
        }
      />

      <div className="surface flex flex-col gap-1 p-5 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex items-center gap-3">
          <span
            className={`flex h-10 w-10 items-center justify-center rounded-full ${
              allOk ? "bg-success/10 text-success" : failed > 0 ? "bg-destructive/10 text-destructive" : "bg-muted text-muted-foreground"
            }`}
          >
            <Activity className="h-5 w-5" aria-hidden="true" />
          </span>
          <div>
            <p className="text-sm font-medium">
              {allOk ? "All systems operational" : failed > 0 ? `${failed} endpoint(s) failing` : "Checking…"}
            </p>
            <p className="text-xs text-muted-foreground">
              {okCount}/{PROBES.length} endpoints healthy
              {checkedAt ? ` · checked ${checkedAt}` : ""}
            </p>
          </div>
        </div>
        <Badge variant={allOk ? "success" : failed > 0 ? "destructive" : "secondary"}>
          {allOk ? "operational" : failed > 0 ? "degraded" : "checking"}
        </Badge>
      </div>

      <ul className="grid gap-3 sm:grid-cols-2 animate-fade-up">
        {PROBES.map((p) => {
          const r = results[p.name] ?? { status: "loading" as const }
          const ok = r.status === "ok"
          return (
            <li key={p.name} className="surface flex items-center justify-between p-4">
              <div className="min-w-0">
                <p className="flex items-center gap-2 text-sm font-medium">
                  {r.status === "loading" ? (
                    <span className="h-4 w-4 animate-spin rounded-full border-2 border-muted border-t-primary" aria-hidden="true" />
                  ) : ok ? (
                    <CheckCircle2 className="h-4 w-4 text-success" aria-hidden="true" />
                  ) : (
                    <XCircle className="h-4 w-4 text-destructive" aria-hidden="true" />
                  )}
                  {p.name}
                </p>
                <p className="mt-0.5 truncate font-mono text-[11px] text-muted-foreground">{p.path} · {p.description}</p>
              </div>
              <span className="ml-3 shrink-0 text-right">
                <span className={`tabular text-xs font-medium ${ok ? "text-success" : r.status === "fail" ? "text-destructive" : "text-muted-foreground"}`}>
                  {r.status === "loading" ? "…" : r.code ? `${r.code}` : "unreachable"}
                </span>
                {typeof r.ms === "number" && <span className="block tabular text-[10px] text-muted-foreground">{r.ms}ms</span>}
              </span>
            </li>
          )
        })}
      </ul>

      {chain && (
        <div className={`surface flex items-start gap-3 p-4 ${chain.valid ? "" : "border-destructive/40"}`}>
          <span className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-full ${chain.valid ? "bg-success/10 text-success" : "bg-destructive/10 text-destructive"}`}>
            {chain.valid ? <CheckCircle2 className="h-5 w-5" aria-hidden="true" /> : <XCircle className="h-5 w-5" aria-hidden="true" />}
          </span>
          <div>
            <p className="text-sm font-medium">Audit chain {chain.valid ? "verified" : "broken"}</p>
            <p className="text-xs text-muted-foreground">
              {chain.valid
                ? `${chain.row_count} row(s) hash-linked for ${chain.org_id}.`
                : `First broken row at index ${chain.first_broken_row}.`}
            </p>
          </div>
        </div>
      )}
    </div>
  )
}
