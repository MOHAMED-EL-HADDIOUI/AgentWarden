"use client"

import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import Button from "@/components/ui/button"
import { Breadcrumb } from "@/components/breadcrumb"
import { getAudit } from "@/lib/api"
import { toast } from "sonner"
import { useEffect, useState } from "react"

export default function Audit() {
  const [events, setEvents] = useState<any[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  async function loadData() {
    try {
      setLoading(true)
      setError(null)
      const data = await getAudit()
      setEvents(Array.isArray(data) ? data : [])
    } catch (err: any) {
      setError(err.message || "Failed to load audit events")
    } finally {
      setLoading(false)
    }
  }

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
      setError(err.message || "Failed to export audit log")
    }
  }

  useEffect(() => {
    loadData()
  }, [])

  if (loading) {
    return (
      <div className="space-y-4">
        <h1 className="text-2xl font-bold">Audit</h1>
        <p className="text-muted-foreground">Searchable, cursor-paginated, exportable audit log.</p>
        <Breadcrumb items={[{ label: "Overview", href: "/" }, { label: "Audit", href: "/audit" }]} />
        <div className="flex gap-2">
          <Button
            onClick={exportNDJSON}
            className="px-4 py-2 bg-primary text-primary-foreground rounded-md text-sm hover:bg-primary/90"
          >
            Export NDJSON
          </Button>
        </div>
        <div className="rounded-xl border border-border bg-card p-6">
          <div className="text-center py-10 text-muted-foreground">Loading audit log…</div>
        </div>
      </div>
    )
  }

  if (error) {
    return (
      <div className="space-y-4">
        <h1 className="text-2xl font-bold">Audit</h1>
        <p className="text-muted-foreground">Searchable, cursor-paginated, exportable audit log.</p>
        <Breadcrumb items={[{ label: "Overview", href: "/" }, { label: "Audit", href: "/audit" }]} />
        <div className="flex gap-2">
          <Button
            onClick={exportNDJSON}
            className="px-4 py-2 bg-primary text-primary-foreground rounded-md text-sm hover:bg-primary/90"
          >
            Export NDJSON
          </Button>
        </div>
        <div className="rounded-xl border border-border bg-card p-6">
          <div className="text-center py-10">
            <p className="text-destructive">{error}</p>
            <button
              onClick={() => window.location.reload()}
              className="mt-4 px-4 py-2 bg-primary text-primary-foreground rounded-md text-sm hover:bg-primary/90"
            >
              Retry
            </button>
          </div>
        </div>
      </div>
    )
  }

  return (
    <div className="space-y-4">
      <h1 className="text-2xl font-bold">Audit</h1>
      <p className="text-muted-foreground">Searchable, cursor-paginated, exportable audit log.</p>
      <Breadcrumb items={[{ label: "Overview", href: "/" }, { label: "Audit", href: "/audit" }]} />
      <div className="flex gap-2">
        <Button
          onClick={exportNDJSON}
          className="px-4 py-2 bg-primary text-primary-foreground rounded-md text-sm hover:bg-primary/90"
        >
          Export NDJSON
        </Button>
      </div>
      {events.length === 0 ? (
        <div className="rounded-xl border border-border bg-card p-6">
          <div className="text-center py-10 text-muted-foreground">No audit events.</div>
        </div>
      ) : (
        <Table>
          <caption className="text-left text-muted-foreground text-sm">Audit log events</caption>
          <TableHeader>
            <TableRow>
              <TableHead scope="col">Timestamp</TableHead>
              <TableHead scope="col">Actor</TableHead>
              <TableHead scope="col">Server</TableHead>
              <TableHead scope="col">Tool</TableHead>
              <TableHead scope="col">Decision</TableHead>
              <TableHead scope="col">Rule IDs</TableHead>
              <TableHead scope="col">Row Hash</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {events.map((e) => (
              <TableRow key={e.row_hash || e.id}>
                <TableCell className="text-xs font-mono text-muted-foreground">{e.ts}</TableCell>
                <TableCell>{e.actor}</TableCell>
                <TableCell>{e.server}</TableCell>
                <TableCell className="text-xs font-mono">{e.tool}</TableCell>
                <TableCell className={`font-medium ${e.decision === "deny" ? "text-destructive" : "text-green-700 dark:text-green-400"}`}>{e.decision}</TableCell>
                <TableCell className="text-xs text-muted-foreground font-mono">{e.rule_ids?.join(", ") || "-"}</TableCell>
                <TableCell className="text-xs font-mono text-muted-foreground">{e.row_hash}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
    </div>
  )
}
