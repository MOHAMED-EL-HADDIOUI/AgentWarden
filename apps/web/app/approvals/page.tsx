"use client"

import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { PageHeader, TableSkeleton, EmptyState, ErrorState } from "@/components/ui/states"
import { getApprovals, decideApproval } from "@/lib/api"
import { toast } from "sonner"
import { Check, Clock, ShieldQuestion, X } from "lucide-react"
import { useCallback, useEffect, useState } from "react"

export default function Approvals() {
  const [approvals, setApprovals] = useState<any[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [deciding, setDeciding] = useState<string | null>(null)

  const loadData = useCallback(async () => {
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
  }, [])

  useEffect(() => {
    loadData()
  }, [loadData])

  async function handleDecision(id: string, decision: "approve" | "deny") {
    if (!window.confirm(`Are you sure you want to ${decision} this approval?`)) return
    setDeciding(id)
    try {
      await decideApproval(id, decision)
      toast.success(`Approval ${decision}d`)
      setApprovals((prev) => prev.map((a) => (a.id === id ? { ...a, status: decision } : a)))
    } catch (err: any) {
      setError(err.message || `Failed to ${decision} approval`)
      toast.error(`Failed to ${decision} approval`)
    } finally {
      setDeciding(null)
    }
  }

  const pending = approvals.filter((a) => a.status === "pending")

  const header = (
    <PageHeader
      title="Approvals"
      description="Human-in-the-loop queue. Tools marked require_approval are held until a person approves or denies."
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
        <TableSkeleton rows={5} cols={6} />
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

      {approvals.length > 0 && (
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <Badge variant="warning"><Clock className="h-3 w-3" aria-hidden="true" /> {pending.length} pending</Badge>
          <Badge variant="secondary">{approvals.length - pending.length} decided</Badge>
        </div>
      )}

      {approvals.length === 0 ? (
        <EmptyState
          icon={ShieldQuestion}
          title="Nothing waiting for you"
          description="When a gateway tool call needs human sign-off, it will appear here with its arguments digest."
        />
      ) : (
        <div className="surface overflow-hidden animate-fade-up">
          <Table>
            <caption className="sr-only">Pending and decided approval requests</caption>
            <TableHeader>
              <TableRow>
                <TableHead>Tool</TableHead>
                <TableHead className="hidden md:table-cell">Session</TableHead>
                <TableHead className="hidden sm:table-cell">Server</TableHead>
                <TableHead>Status</TableHead>
                <TableHead className="hidden lg:table-cell">Requested</TableHead>
                <TableHead className="text-right">Action</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {approvals.map((a, i) => {
                const isPending = a.status === "pending"
                return (
                  <TableRow key={a.id ?? i}>
                    <TableCell className="font-mono text-xs font-medium">{a.tool}</TableCell>
                    <TableCell className="hidden max-w-[10rem] truncate font-mono text-xs text-muted-foreground md:table-cell">{a.session ?? "—"}</TableCell>
                    <TableCell className="hidden text-sm text-muted-foreground sm:table-cell">{a.server ?? "—"}</TableCell>
                    <TableCell>
                      <Badge variant={a.status === "approve" ? "success" : a.status === "deny" ? "destructive" : "warning"}>
                        {a.status}
                      </Badge>
                    </TableCell>
                    <TableCell className="hidden whitespace-nowrap text-xs text-muted-foreground lg:table-cell">{a.requested ?? "—"}</TableCell>
                    <TableCell>
                      <div className="flex items-center justify-end gap-2">
                        <Button
                          size="sm"
                          variant="outline"
                          disabled={!isPending || deciding === a.id}
                          onClick={() => handleDecision(a.id, "approve")}
                          loading={deciding === a.id}
                        >
                          <Check className="h-3.5 w-3.5" aria-hidden="true" /> Approve
                        </Button>
                        <Button
                          size="sm"
                          variant="destructive"
                          disabled={!isPending || deciding === a.id}
                          onClick={() => handleDecision(a.id, "deny")}
                        >
                          <X className="h-3.5 w-3.5" aria-hidden="true" /> Deny
                        </Button>
                      </div>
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
