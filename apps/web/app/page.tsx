"use client"

import { StatsCard, FindingsTable } from "@/components/dashboard"
import { BarChart3, ShieldAlert } from "lucide-react"
import { getScan, getScans, getServers, getApprovals } from "@/lib/api"
import { Breadcrumb } from "@/components/breadcrumb"
import { useEffect, useState } from "react"

export default function Overview() {
  const [findings, setFindings] = useState<any[]>([])
  const [riskScore, setRiskScore] = useState(0)
  const [serverCount, setServerCount] = useState(0)
  const [pendingApprovals, setPendingApprovals] = useState(0)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  async function loadData() {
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
          const f = detail.findings || []
          allFindings.push(...f)
        } catch {
          // skip individual scan fetch errors
        }
      }
      setFindings(allFindings)

      const weights: Record<string, number> = { CRITICAL: 10, HIGH: 7, MEDIUM: 4, LOW: 2, INFO: 1 }
      const score = Math.min(
        100,
        allFindings.reduce((sum, f) => sum + (weights[f.severity] || 0), 0)
      )
      setRiskScore(score)

      setServerCount(Array.isArray(serversRes) ? serversRes.length : 0)
      const pending = Array.isArray(approvalsRes)
        ? approvalsRes.filter((a: any) => a.status === "pending").length
        : 0
      setPendingApprovals(pending)
    } catch (err: any) {
      setError(err.message || "Failed to load dashboard data")
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadData()
  }, [])

  if (loading) {
    return (
      <div className="space-y-6">
        <div>
          <h1 className="text-2xl font-bold">Overview</h1>
          <p className="text-muted-foreground">Org risk score and findings trend.</p>
        </div>
        <Breadcrumb items={[{ label: "Overview", href: "/" }]} />
        <div className="grid gap-4 md:grid-cols-4">
          {[1, 2, 3, 4].map((i) => (
            <StatsCard key={i} title="Loading..." value="—" icon={ShieldAlert} color="bg-muted text-muted-foreground" />
          ))}
        </div>
        <div className="rounded-xl border border-border bg-card p-6">
          <div className="border-b border-border px-4 py-3">
            <h2 className="text-lg font-semibold">Top findings</h2>
          </div>
          <div className="text-center py-10 text-muted-foreground">Loading findings…</div>
        </div>
      </div>
    )
  }

  if (error) {
    return (
      <div className="space-y-6">
        <div>
          <h1 className="text-2xl font-bold">Overview</h1>
          <p className="text-muted-foreground">Org risk score and findings trend.</p>
        </div>
        <Breadcrumb items={[{ label: "Overview", href: "/" }]} />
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
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold">Overview</h1>
        <p className="text-muted-foreground">Org risk score and findings trend.</p>
      </div>
      <Breadcrumb items={[{ label: "Overview", href: "/" }]} />
      <div className="grid gap-4 md:grid-cols-4">
        <StatsCard title="Risk score" value={riskScore} change="—" icon={ShieldAlert} color="bg-orange-100 text-orange-600" />
        <StatsCard title="Open findings" value={findings.length} icon={BarChart3} color="bg-blue-100 text-blue-600" />
        <StatsCard title="Servers" value={serverCount} icon={ShieldAlert} color="bg-purple-100 text-purple-600" />
        <StatsCard title="Pending approvals" value={pendingApprovals} icon={BarChart3} color="bg-amber-100 text-amber-600" />
      </div>
      <div className="rounded-xl border border-border bg-card">
        <div className="border-b border-border px-4 py-3">
          <h2 className="text-lg font-semibold">Top findings</h2>
        </div>
        <FindingsTable findings={findings.slice(0, 10)} />
      </div>
    </div>
  )
}
