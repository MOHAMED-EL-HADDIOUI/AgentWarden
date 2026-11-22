"use client"

import { toast } from "sonner"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import Button from "@/components/ui/button"
import { Breadcrumb } from "@/components/breadcrumb"
import { getApprovals, decideApproval } from "@/lib/api"
import { useEffect, useState } from "react"

export default function Approvals() {
  const [approvals, setApprovals] = useState<any[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [deciding, setDeciding] = useState<string | null>(null)

  async function loadData() {
    try {
      setLoading(true)
      setError(null)
      const data = await getApprovals()
      setApprovals(Array.isArray(data) ? data : [])
    } catch (err: any) {
      setError(err.message || "Failed to load approvals")
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadData()
  }, [])

  async function handleDecision(id: string, decision: "approve" | "deny") {
    if (!window.confirm(`Are you sure you want to ${decision} this approval?`)) return
    setDeciding(id)
    try {
      await decideApproval(id, decision)
      toast.success(`Approval ${decision}d`)
      setApprovals((prev) =>
        prev.map((a) => (a.id === id ? { ...a, status: decision } : a))
      )
    } catch (err: any) {
      setError(err.message || `Failed to ${decision} approval`)
      toast.error(`Failed to ${decision} approval`)
    } finally {
      setDeciding(null)
    }
  }

  return (
    <div className="space-y-4">
      <h1 className="text-2xl font-bold">Approvals</h1>
      <p className="text-muted-foreground">Pending HITL queue with full context.</p>
      <Breadcrumb items={[{ label: "Overview", href: "/" }, { label: "Approvals", href: "/approvals" }]} />
      {loading ? (
        <div className="rounded-xl border border-border bg-card p-6">
          <div className="text-center py-10 text-muted-foreground">Loading approvals…</div>
        </div>
      ) : error ? (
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
      ) : (
        approvals.length === 0 ? (
          <div className="rounded-xl border border-border bg-card p-6">
            <div className="text-center py-10 text-muted-foreground">No pending approvals.</div>
          </div>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>ID</TableHead>
                <TableHead>Session</TableHead>
                <TableHead>Server</TableHead>
                <TableHead>Tool</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Requested</TableHead>
                <TableHead>Action</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {approvals.map((a) => (
                <TableRow key={a.id}>
                  <TableCell className="font-mono text-xs">{a.id}</TableCell>
                  <TableCell className="text-xs text-muted-foreground">{a.session}</TableCell>
                  <TableCell>{a.server}</TableCell>
                  <TableCell className="text-xs font-mono">{a.tool}</TableCell>
                  <TableCell>
                    <span className={`px-2 py-1 rounded text-xs font-medium ${a.status === "pending" ? "bg-amber-100 text-amber-700" : "bg-green-100 text-green-700"}`}>
                      {a.status}
                    </span>
                  </TableCell>
                  <TableCell className="text-muted-foreground">{a.requested}</TableCell>
                  <TableCell>
                    {a.status === "pending" && (
                      <div className="flex gap-2">
                        <Button
                          size="sm"
                          variant="outline"
                          onClick={() => handleDecision(a.id, "approve")}
                          disabled={deciding === a.id}
                        >
                          Approve
                        </Button>
                        <Button
                          size="sm"
                          variant="destructive"
                          onClick={() => handleDecision(a.id, "deny")}
                          disabled={deciding === a.id}
                        >
                          Deny
                        </Button>
                      </div>
                    )}
                    {a.status !== "pending" && <span className="text-xs text-muted-foreground">{a.status}</span>}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )
      )}
    </div>
  )
}
