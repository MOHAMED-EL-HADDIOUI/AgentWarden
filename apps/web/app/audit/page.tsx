"use client"

import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { PageHeader, TableSkeleton, EmptyState, ErrorState, Skeleton } from "@/components/ui/states"
import { getAudit, getAuditVerify } from "@/lib/api"
import { toast } from "sonner"
import { CheckCircle2, Download, Link2, ShieldAlert, XCircle } from "lucide-react"
import { useCallback, useEffect, useState } from "react"

export default function Audit() {
  const [events, setEvents] = useState<any[]>([])
  const [chain, setChain] = useState<any | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const loadData = useCallback(async () => {
    try {
      setLoading(true)
      setError(null)
      const [data, verify] = await Promise.all([
        getAudit().catch(() => []),
        getAuditVerify().catch(() => null),
      ])
      setEvents(Array.isArray(data) ? data : [])
      setChain(verify)
    } catch (err: any) {
      setError(err.message || "Failed to load audit events")
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    loadData()
  }, [loadData])

  async function exportNDJSON() {
    try {
      const data = await getAudit()
      const arr = Array.isArray(data) ? data : []
      const ndjson = arr.map((e) => JSON.stringify(e)).join("\n")
      const blob = new Blob([ndjson], { type: "application/x-ndjson" })
      const url = URL.createObjectURL(blob)
      const a = document.createElement("a")
      a.href = url
      a.download = "warden-audit.ndjson"
      document.body.appendChild(a)
      a.click()
      document.body.removeChild(a)
      URL.revokeObjectURL(url)
      toast.success("Audit log exported")
    } catch (err: any) {
      toast.error(err.message || "Failed to export audit log")
    }
  }

  const header = (
    <PageHeader
      title="Audit"
      description="Append-only, hash-chained event log. Each row commits to the previous hash, so tampering breaks verification."
      actions={
        <div className="flex gap-2">
          <Button variant="outline" size="sm" onClick={loadData} disabled={loading}>Refresh</Button>
          <Button size="sm" onClick={exportNDJSON} disabled={events.length === 0}>
            <Download className="h-3.5 w-3.5" aria-hidden="true" /> Export NDJSON
          </Button>
        </div>
      }
    />
  )

  if (loading) {
    return (
      <div className="space-y-6">
        {header}
        <div className="surface flex items-center gap-3 p-4">
          <Skeleton className="h-9 w-9 rounded-full" />
          <div className="flex-1 space-y-2"><Skeleton className="h-3 w-40" /><Skeleton className="h-3 w-64" /></div>
        </div>
        <TableSkeleton rows={8} cols={6} />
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

      {chain && (
        <div
          className={`surface flex items-start gap-3 p-4 ${chain.valid ? "" : "border-destructive/40"}`}
          role="status"
        >
          <span
            className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-full ${
              chain.valid ? "bg-success/10 text-success" : "bg-destructive/10 text-destructive"
            }`}
          >
            {chain.valid ? <CheckCircle2 className="h-5 w-5" aria-hidden="true" /> : <XCircle className="h-5 w-5" aria-hidden="true" />}
          </span>
          <div className="space-y-0.5">
            <p className="text-sm font-medium">
              {chain.valid ? "Chain verified" : "Chain integrity failure"}
            </p>
            <p className="text-xs text-muted-foreground">
              {chain.valid
                ? `${chain.row_count} row(s) hash-linked end to end for ${chain.org_id}.`
                : `First broken row at index ${chain.first_broken_row}. Investigate before trusting this log.`}
            </p>
          </div>
        </div>
      )}

      {events.length === 0 ? (
        <EmptyState
          icon={Link2}
          title="No audit events"
          description="Gateway decisions and API actions are appended here automatically as they occur."
        />
      ) : (
        <div className="surface overflow-hidden animate-fade-up">
          <Table>
            <caption className="sr-only">Hash-chained audit log</caption>
            <TableHeader>
              <TableRow>
                <TableHead>Time</TableHead>
                <TableHead className="hidden md:table-cell">Actor</TableHead>
                <TableHead>Tool</TableHead>
                <TableHead>Decision</TableHead>
                <TableHead className="hidden w-40 xl:table-cell">Rule IDs</TableHead>
                <TableHead className="w-24 text-right">Hash</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {events.map((e, i) => (
                <TableRow key={e.row_hash ?? e.id ?? i}>
                  <TableCell className="whitespace-nowrap font-mono text-xs text-muted-foreground">
                    {(e.ts ?? "").toString().slice(5, 10)} {(e.ts ?? "").toString().slice(11, 19)}
                  </TableCell>
                  <TableCell className="hidden text-sm md:table-cell">{e.actor}</TableCell>
                  <TableCell className="whitespace-nowrap font-mono text-xs">{e.tool}</TableCell>
                  <TableCell>
                    <Badge variant={e.decision === "deny" ? "destructive" : e.decision === "require_approval" ? "warning" : "success"}>
                      {e.decision === "deny" && <ShieldAlert className="h-3 w-3" aria-hidden="true" />}
                      {e.decision}
                    </Badge>
                  </TableCell>
                  <TableCell className="hidden w-40 font-mono text-xs text-muted-foreground xl:table-cell">
                    <span className="block truncate">{e.rule_ids?.join(", ") || "—"}</span>
                  </TableCell>
                  <TableCell className="whitespace-nowrap text-right">
                    <code
                      className="rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground"
                      title={e.row_hash ?? undefined}
                    >
                      {(e.row_hash ?? "—").toString().slice(0, 6)}
                    </code>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
    </div>
  )
}
