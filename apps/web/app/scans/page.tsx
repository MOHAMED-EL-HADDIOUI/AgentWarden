"use client"

import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { getScans } from "@/lib/api"
import { Breadcrumb } from "@/components/breadcrumb"
import { useEffect, useState } from "react"

export default function Scans() {
  const [scans, setScans] = useState<any[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  async function loadData() {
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
  }

  useEffect(() => {
    loadData()
  }, [])

  if (loading) {
    return (
      <div className="space-y-4">
        <h1 className="text-2xl font-bold">Scans</h1>
        <p className="text-muted-foreground">Scan history with filterable findings and evidence viewer.</p>
        <Breadcrumb items={[{ label: "Overview", href: "/" }, { label: "Scans", href: "/scans" }]} />
        <div className="rounded-xl border border-border bg-card p-6">
          <div className="text-center py-10 text-muted-foreground">Loading scans…</div>
        </div>
      </div>
    )
  }

  if (error) {
    return (
      <div className="space-y-4">
        <h1 className="text-2xl font-bold">Scans</h1>
        <p className="text-muted-foreground">Scan history with filterable findings and evidence viewer.</p>
        <Breadcrumb items={[{ label: "Overview", href: "/" }, { label: "Scans", href: "/scans" }]} />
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
      <h1 className="text-2xl font-bold">Scans</h1>
      <p className="text-muted-foreground">Scan history with filterable findings and evidence viewer.</p>
      <Breadcrumb items={[{ label: "Overview", href: "/" }, { label: "Scans", href: "/scans" }]} />
      {scans.length === 0 && (
        <div className="rounded-xl border border-border bg-card p-6">
          <div className="text-center py-10 text-muted-foreground">No scans found.</div>
        </div>
      )}
      {scans.length > 0 && (
        <Table>
          <caption className="text-left text-muted-foreground text-sm">Scan history and results</caption>
          <TableHeader>
            <TableRow>
              <TableHead scope="col">Scan ID</TableHead>
              <TableHead scope="col">Commit</TableHead>
              <TableHead scope="col">Status</TableHead>
              <TableHead scope="col">Findings</TableHead>
              <TableHead scope="col">Duration</TableHead>
              <TableHead scope="col">LLM</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {scans.map((s) => (
              <TableRow key={s.id}>
                <TableCell className="font-mono text-xs">{s.id}</TableCell>
                <TableCell className="text-xs font-mono text-muted-foreground">{s.commit}</TableCell>
                <TableCell>{s.status === "done" ? "Done" : s.status === "running" ? "Running" : s.status}</TableCell>
                <TableCell>{s.findings ?? 0}</TableCell>
                <TableCell className="text-muted-foreground">{s.duration ?? "-"}</TableCell>
                <TableCell className="text-muted-foreground">{String(s.llm ?? false)}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
    </div>
  )
}
