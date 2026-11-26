"use client"

import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { Badge } from "@/components/ui/badge"
import { PageHeader, TableSkeleton, EmptyState, ErrorState } from "@/components/ui/states"
import { StatCard } from "@/components/dashboard"
import { Button } from "@/components/ui/button"
import { getScans } from "@/lib/api"
import { FileText, ShieldAlert, ShieldCheck } from "lucide-react"
import { useCallback, useEffect, useState } from "react"

export default function Scans() {
  const [scans, setScans] = useState<any[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const loadData = useCallback(async () => {
    try {
      setLoading(true)
      setError(null)
      const data = await getScans()
      setScans(Array.isArray(data) ? data : [])
    } catch (err: any) {
      setError(err.message || "Failed to load scans")
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    loadData()
  }, [loadData])

  const totalFindings = scans.reduce((s, x) => s + (x.findings ?? 0), 0)
  const clean = scans.filter((s) => (s.findings ?? 0) === 0 && s.status === "done").length

  const header = (
    <PageHeader
      title="Scans"
      description="Every scan run with commit, status, finding count and whether LLM analysis contributed."
      actions={
        <Button variant="outline" size="sm" onClick={loadData} disabled={loading}>
          Refresh
        </Button>
      }
    />
  )

  if (loading) {
    return (
      <div className="space-y-6">
        {header}
        <TableSkeleton rows={7} cols={6} />
      </div>
    )
  }

  if (error) {
    return (
      <div className="space-y-6">
        {header}
        <ErrorState message={error} onRetry={loadData} />
      </div>
    )
  }

  return (
    <div className="space-y-6">
      {header}

      {scans.length > 0 && (
        <div className="grid gap-4 sm:grid-cols-3 animate-fade-up">
          <StatCard label="Scans" value={scans.length} icon={FileText} tone="primary" />
          <StatCard label="Total findings" value={totalFindings} icon={ShieldAlert} tone="critical" />
          <StatCard label="Clean scans" value={clean} icon={ShieldCheck} tone="success" />
        </div>
      )}

      {scans.length === 0 ? (
        <EmptyState
          icon={FileText}
          title="No scans yet"
          description="Run `warden scan ./target` or trigger a scan from the API to populate history."
        />
      ) : (
        <div className="surface overflow-hidden animate-fade-up">
          <Table>
            <caption className="sr-only">Scan history and results</caption>
            <TableHeader>
              <TableRow>
                <TableHead>Scan ID</TableHead>
                <TableHead className="hidden md:table-cell">Commit</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Findings</TableHead>
                <TableHead className="hidden sm:table-cell">Duration</TableHead>
                <TableHead className="hidden lg:table-cell">LLM</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {scans.map((s, i) => {
                const n = s.findings ?? 0
                return (
                  <TableRow key={s.id ?? i}>
                    <TableCell className="max-w-[10rem] truncate font-mono text-xs">{s.id}</TableCell>
                    <TableCell className="hidden font-mono text-xs text-muted-foreground md:table-cell">{s.commit || "—"}</TableCell>
                    <TableCell>
                      <Badge variant={s.status === "done" ? "success" : s.status === "running" ? "warning" : "secondary"}>
                        {s.status === "done" ? "Done" : s.status === "running" ? "Running" : (s.status ?? "—")}
                      </Badge>
                    </TableCell>
                    <TableCell>
                      <span className={n > 0 ? "font-semibold text-sev-high tabular" : "tabular text-muted-foreground"}>{n}</span>
                    </TableCell>
                    <TableCell className="hidden tabular text-xs text-muted-foreground sm:table-cell">{s.duration ?? "—"}</TableCell>
                    <TableCell className="hidden lg:table-cell">
                      {s.llm ? <Badge variant="default">LLM</Badge> : <span className="text-xs text-muted-foreground">static</span>}
                    </TableCell>
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
        </div>
      )}
    </div>
  )
}
