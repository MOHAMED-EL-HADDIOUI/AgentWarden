"use client"

import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { PageHeader, TableSkeleton, EmptyState, ErrorState } from "@/components/ui/states"
import { StatCard } from "@/components/dashboard"
import { getIntelFeed } from "@/lib/api"
import { Package, Rss, ShieldAlert, Globe } from "lucide-react"
import { useCallback, useEffect, useMemo, useState } from "react"

export default function ThreatIntel() {
  const [entries, setEntries] = useState<any[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [typeFilter, setTypeFilter] = useState<string>("all")

  const loadData = useCallback(async () => {
    try {
      setLoading(true)
      setError(null)
      const data = await getIntelFeed()
      setEntries(Array.isArray(data?.entries) ? data.entries : Array.isArray(data) ? data : [])
    } catch (err: any) {
      setError(err.message || "Failed to load threat intelligence")
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    loadData()
  }, [loadData])

  const types = useMemo(() => ["all", ...Array.from(new Set(entries.map((e) => e.type).filter(Boolean)))], [entries])
  const visible = typeFilter === "all" ? entries : entries.filter((e) => e.type === typeFilter)
  const pkgCount = entries.filter((e) => e.type === "package").length
  const domainCount = entries.filter((e) => e.type === "domain").length

  const header = (
    <PageHeader
      title="Threat intel"
      description="Indicators of compromise consumed by the scanner and package checks. Entries are cited and marked unverified until independently confirmed."
      actions={<Button variant="outline" size="sm" onClick={loadData} disabled={loading}>Refresh</Button>}
    />
  )

  if (loading) {
    return (
      <div className="space-y-6">
        {header}
        <TableSkeleton rows={7} cols={4} />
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

      {entries.length > 0 && (
        <div className="grid gap-4 sm:grid-cols-3 animate-fade-up">
          <StatCard label="Indicators" value={entries.length} icon={Rss} tone="primary" />
          <StatCard label="Packages" value={pkgCount} icon={Package} tone="critical" />
          <StatCard label="Domains" value={domainCount} icon={Globe} tone="warning" />
        </div>
      )}

      {entries.length === 0 ? (
        <EmptyState
          icon={Rss}
          title="No indicators published"
          description="The intel feed is empty. Populate intel/seed.jsonl or point the scanner at your own feed."
        />
      ) : (
        <>
          <div className="flex flex-wrap gap-1.5" role="group" aria-label="Filter by indicator type">
            {types.map((t) => (
              <button
                key={t}
                type="button"
                onClick={() => setTypeFilter(t)}
                aria-pressed={typeFilter === t}
                className={`rounded-full px-3 py-1 text-xs font-medium transition-colors duration-150 ${
                  typeFilter === t
                    ? "bg-primary text-primary-foreground"
                    : "bg-muted text-muted-foreground hover:bg-accent hover:text-foreground"
                }`}
              >
                {t}
              </button>
            ))}
          </div>

          <div className="surface overflow-hidden animate-fade-up">
            <Table>
              <caption className="sr-only">Threat intelligence indicators</caption>
              <TableHeader>
                <TableRow>
                  <TableHead>Type</TableHead>
                  <TableHead className="w-full">Indicator</TableHead>
                  <TableHead>Confidence</TableHead>
                  <TableHead className="hidden md:table-cell">First seen</TableHead>
                  <TableHead className="hidden lg:table-cell">Source</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {visible.map((e, i) => {
                  const conf = typeof e.confidence === "number" ? Math.round(e.confidence * 100) : null
                  return (
                    <TableRow key={`${e.value ?? e.name ?? i}`}>
                      <TableCell>
                        <Badge variant={e.type === "package" ? "destructive" : "warning"}>
                          {e.type === "package" ? <Package className="h-3 w-3" aria-hidden="true" /> : <Globe className="h-3 w-3" aria-hidden="true" />}
                          {e.type ?? "indicator"}
                        </Badge>
                      </TableCell>
                      <TableCell className="font-mono text-xs font-medium">{e.value ?? e.name ?? "—"}</TableCell>
                      <TableCell>
                        {conf !== null ? (
                          <div className="flex items-center gap-2">
                            <div className="h-1.5 w-16 overflow-hidden rounded-full bg-muted">
                              <div className="h-full rounded-full bg-sev-high" style={{ width: `${conf}%` }} />
                            </div>
                            <span className="tabular text-xs text-muted-foreground">{conf}%</span>
                          </div>
                        ) : (
                          <span className="text-xs text-muted-foreground">—</span>
                        )}
                      </TableCell>
                      <TableCell className="hidden whitespace-nowrap text-xs text-muted-foreground md:table-cell">
                        {(e.first_seen ?? "—").toString().slice(0, 10)}
                      </TableCell>
                      <TableCell className="hidden max-w-[18rem] truncate lg:table-cell">
                        {e.source_url ? (
                          <a href={e.source_url} target="_blank" rel="noopener noreferrer" className="text-xs text-primary hover:underline">
                            {e.source_url}
                          </a>
                        ) : (
                          <span className="text-xs text-muted-foreground">—</span>
                        )}
                      </TableCell>
                    </TableRow>
                  )
                })}
              </TableBody>
            </Table>
          </div>
          <p className="flex items-center gap-1.5 text-xs text-muted-foreground">
            <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
            Indicators are advisory; the scanner reports a match but never executes fetched content.
          </p>
        </>
      )}
    </div>
  )
}
