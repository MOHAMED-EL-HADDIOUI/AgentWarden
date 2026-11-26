"use client"

import { FindingsTable, RiskGauge, SeverityBar, StatCard } from "@/components/dashboard"
import { PageHeader, StatSkeleton, TableSkeleton, ErrorState } from "@/components/ui/states"
import { Button } from "@/components/ui/button"
import { ShieldAlert, ShieldCheck, Clock, Server, ArrowRight } from "lucide-react"
import { getScan, getScans, getServers, getApprovals } from "@/lib/api"
import Link from "next/link"
import { useCallback, useEffect, useState } from "react"

export default function Overview() {
  const [findings, setFindings] = useState<any[]>([])
  const [riskScore, setRiskScore] = useState(0)
  const [serverCount, setServerCount] = useState(0)
  const [pendingApprovals, setPendingApprovals] = useState(0)
  const [scanCount, setScanCount] = useState(0)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const loadData = useCallback(async () => {
    try {
      setLoading(true)
      setError(null)
      const [scansRes, serversRes, approvalsRes] = await Promise.all([
        getScans(),
        getServers(),
        getApprovals(),
      ])

      const allFindings: any[] = []
      for (const scan of scansRes) {
        try {
          const detail = await getScan(scan.id)
          allFindings.push(...(detail.findings || []))
        } catch {
          // one bad scan shouldn't blank the dashboard
        }
      }
      setFindings(allFindings)
      setScanCount(scansRes.length)

      const weights: Record<string, number> = { CRITICAL: 10, HIGH: 7, MEDIUM: 4, LOW: 2, INFO: 1 }
      setRiskScore(Math.min(100, allFindings.reduce((s, f) => s + (weights[f.severity] || 0), 0)))
      setServerCount(Array.isArray(serversRes) ? serversRes.length : 0)
      setPendingApprovals(
        Array.isArray(approvalsRes) ? approvalsRes.filter((a: any) => a.status === "pending").length : 0
      )
    } catch (err: any) {
      setError(err.message || "Failed to load dashboard data")
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    loadData()
  }, [loadData])

  const header = (
    <PageHeader
      title="Overview"
      description="Aggregate risk posture across every scan, server and pending approval in this organisation."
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
        <StatSkeleton count={4} />
        <div className="grid gap-4 lg:grid-cols-3">
          <div className="surface p-5 lg:col-span-1">
            <div className="skeleton h-28 w-full" />
          </div>
          <div className="surface p-5 lg:col-span-2">
            <div className="skeleton h-28 w-full" />
          </div>
        </div>
        <TableSkeleton rows={5} cols={5} />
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

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4 animate-fade-up">
        <StatCard label="Open findings" value={findings.length} hint={`across ${scanCount} scans`} icon={ShieldAlert} tone="critical" href="/scans" />
        <StatCard label="Servers" value={serverCount} hint="discovered MCP servers" icon={Server} tone="primary" href="/inventory" />
        <StatCard label="Pending approvals" value={pendingApprovals} hint="awaiting human review" icon={Clock} tone="warning" href="/approvals" />
        <StatCard label="Scans" value={scanCount} hint="total scans recorded" icon={ShieldCheck} tone="success" href="/scans" />
      </div>

      <div className="grid gap-4 lg:grid-cols-5">
        <div className="surface p-5 lg:col-span-2">
          <RiskGauge score={riskScore} />
        </div>
        <div className="lg:col-span-3">
          <SeverityBar findings={findings} />
        </div>
      </div>

      <section className="space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold uppercase tracking-[0.08em] text-muted-foreground">Latest findings</h2>
          {findings.length > 10 && (
            <Link href="/scans" className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline">
              View all <ArrowRight className="h-3 w-3" aria-hidden="true" />
            </Link>
          )}
        </div>
        <div className="surface overflow-hidden">
          <FindingsTable findings={findings} limit={10} />
        </div>
      </section>
    </div>
  )
}
