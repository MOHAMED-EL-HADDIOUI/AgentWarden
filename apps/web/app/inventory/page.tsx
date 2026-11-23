"use client"

import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { Badge } from "@/components/ui/badge"
import { getServers } from "@/lib/api"
import { Breadcrumb } from "@/components/breadcrumb"
import { useEffect, useState } from "react"

export default function Inventory() {
  const [servers, setServers] = useState<any[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  async function loadData() {
    try {
      setLoading(true)
      setError(null)
      const data = await getServers()
      setServers(Array.isArray(data) ? data : [])
    } catch (err: any) {
      setError(err.message || "Failed to load servers")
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
        <h1 className="text-2xl font-bold">Inventory</h1>
        <p className="text-muted-foreground">Discovered MCP servers, tool hashes, last-seen, rug-pull diffs.</p>
        <Breadcrumb items={[{ label: "Overview", href: "/" }, { label: "Inventory", href: "/inventory" }]} />
        <div className="rounded-xl border border-border bg-card p-6">
          <div className="text-center py-10 text-muted-foreground">Loading servers…</div>
        </div>
      </div>
    )
  }

  if (error) {
    return (
      <div className="space-y-4">
        <h1 className="text-2xl font-bold">Inventory</h1>
        <p className="text-muted-foreground">Discovered MCP servers, tool hashes, last-seen, rug-pull diffs.</p>
        <Breadcrumb items={[{ label: "Overview", href: "/" }, { label: "Inventory", href: "/inventory" }]} />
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
      <h1 className="text-2xl font-bold">Inventory</h1>
      <p className="text-muted-foreground">Discovered MCP servers, tool hashes, last-seen, rug-pull diffs.</p>
      <Breadcrumb items={[{ label: "Overview", href: "/" }, { label: "Inventory", href: "/inventory" }]} />
      {servers.length === 0 && (
        <div className="rounded-xl border border-border bg-card p-6">
          <div className="text-center py-10 text-muted-foreground">No servers found.</div>
        </div>
      )}
      {servers.length > 0 && (
        <Table>
          <caption className="text-left text-muted-foreground text-sm">MCP servers discovered by scanner</caption>
          <TableHeader>
            <TableRow>
              <TableHead scope="col">Server</TableHead>
              <TableHead scope="col">Transport</TableHead>
              <TableHead scope="col">Endpoint / Command</TableHead>
              <TableHead scope="col">Exposure</TableHead>
              <TableHead scope="col">Definition Hash</TableHead>
              <TableHead scope="col">Last seen</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {servers.map((s) => (
              <TableRow key={s.name}>
                <TableCell className="font-medium">{s.name}</TableCell>
                <TableCell>{s.transport}</TableCell>
                <TableCell className="text-xs text-muted-foreground font-mono">{s.endpoint}</TableCell>
                <TableCell>
                  <Badge variant={s.exposure === "internet-facing" ? "destructive" : "default"}>{s.exposure}</Badge>
                </TableCell>
                <TableCell className="text-xs font-mono text-muted-foreground">{s.hash}</TableCell>
                <TableCell className="text-muted-foreground">{s.last_seen}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
    </div>
  )
}
