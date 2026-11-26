"use client"

import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { PageHeader, TableSkeleton, EmptyState, ErrorState } from "@/components/ui/states"
import { getPolicies } from "@/lib/api"
import { ShieldAlert } from "lucide-react"
import { useCallback, useEffect, useState } from "react"

const PACK_INFO: Record<string, { categories: string; note: string }> = {
  "owasp-mcp-top10": { categories: "MCP-01…MCP-10", note: "Official OWASP MCP Top 10 (2025) pack" },
  "org-default": { categories: "org", note: "Organisation baseline policy" },
}

export default function Policies() {
  const [policies, setPolicies] = useState<any[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const loadData = useCallback(async () => {
    try {
      setLoading(true)
      setError(null)
      const data = await getPolicies()
      setPolicies(Array.isArray(data) ? data : [])
    } catch (err: any) {
      setError(err.message || "Failed to load policies")
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    loadData()
  }, [loadData])

  const header = (
    <PageHeader
      title="Policies"
      description="Rego packs evaluated by OPA for every scanned finding and every gateway tool call. Deny rules take precedence."
      actions={<Button variant="outline" size="sm" onClick={loadData} disabled={loading}>Refresh</Button>}
    />
  )

  if (loading) {
    return (
      <div className="space-y-6">
        {header}
        <TableSkeleton rows={4} cols={5} />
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

      {policies.length === 0 ? (
        <EmptyState
          icon={ShieldAlert}
          title="No policies registered"
          description="Register a Rego pack via POST /policies to start enforcing decisions at the gateway."
        />
      ) : (
        <div className="surface overflow-hidden animate-fade-up">
          <Table>
            <caption className="sr-only">Registered Rego policy packs</caption>
            <TableHeader>
              <TableRow>
                <TableHead className="w-full">Pack</TableHead>
                <TableHead>Version</TableHead>
                <TableHead className="hidden sm:table-cell">Categories</TableHead>
                <TableHead>Status</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {policies.map((p, i) => {
                const info = PACK_INFO[p.pack_ref ?? p.name] ?? { categories: "custom", note: "Custom pack" }
                return (
                  <TableRow key={p.id ?? p.name ?? i}>
                    <TableCell>
                      <div className="space-y-0.5">
                        <p className="font-medium">{p.pack_ref ?? p.name}</p>
                        <p className="text-xs text-muted-foreground">{info.note}</p>
                      </div>
                    </TableCell>
                    <TableCell className="font-mono text-xs text-muted-foreground">{p.version ?? "—"}</TableCell>
                    <TableCell className="hidden font-mono text-xs text-muted-foreground sm:table-cell">{info.categories}</TableCell>
                    <TableCell>
                      <Badge variant="success">enforced</Badge>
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
