"use client"

import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { Badge } from "@/components/ui/badge"
import { PageHeader, TableSkeleton, EmptyState, ErrorState } from "@/components/ui/states"
import { Button } from "@/components/ui/button"
import { getServers } from "@/lib/api"
import { Server } from "lucide-react"
import { useCallback, useEffect, useState } from "react"

export default function Inventory() {
  const [servers, setServers] = useState<any[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const loadData = useCallback(async () => {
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
  }, [])

  useEffect(() => {
    loadData()
  }, [loadData])

  const exposed = servers.filter((s) => s.exposure === "internet-facing").length

  const header = (
    <PageHeader
      title="Inventory"
      description="Discovered MCP servers with transport, exposure, definition hash and last-seen time — the baseline for rug-pull detection."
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

      {servers.length > 0 && (
        <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
          <Badge variant="secondary">{servers.length} servers</Badge>
          {exposed > 0 && <Badge variant="destructive">{exposed} internet-facing</Badge>}
        </div>
      )}

      {servers.length === 0 ? (
        <EmptyState
          icon={Server}
          title="No servers discovered yet"
          description="Run a scan against your MCP configuration to populate the inventory."
          action={<Button size="sm" variant="outline" onClick={loadData}>Rescan</Button>}
        />
      ) : (
        <div className="surface overflow-hidden animate-fade-up">
          <Table>
            <caption className="sr-only">MCP servers discovered by the scanner</caption>
            <TableHeader>
              <TableRow>
                <TableHead>Server</TableHead>
                <TableHead>Transport</TableHead>
                <TableHead className="w-full">Endpoint / command</TableHead>
                <TableHead>Exposure</TableHead>
                <TableHead className="hidden md:table-cell">Definition hash</TableHead>
                <TableHead className="hidden sm:table-cell">Last seen</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {servers.map((s, i) => (
                <TableRow key={s.name ?? i}>
                  <TableCell className="font-medium">{s.name}</TableCell>
                  <TableCell>
                    <Badge variant="outline" className="font-mono">{s.transport || "—"}</Badge>
                  </TableCell>
                  <TableCell className="max-w-[20rem] truncate font-mono text-xs text-muted-foreground">{s.endpoint || "—"}</TableCell>
                  <TableCell>
                    <Badge variant={s.exposure === "internet-facing" ? "destructive" : "success"}>
                      {s.exposure || "internal"}
                    </Badge>
                  </TableCell>
                  <TableCell className="hidden max-w-[12rem] truncate font-mono text-xs text-muted-foreground md:table-cell">{s.hash || "—"}</TableCell>
                  <TableCell className="hidden whitespace-nowrap text-xs text-muted-foreground sm:table-cell">{s.last_seen || "—"}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
    </div>
  )
}
