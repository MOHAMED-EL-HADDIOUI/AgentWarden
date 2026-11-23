import * as React from "react"
import { Badge } from "@/components/ui/badge"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"

const SEVERITY_COLORS: Record<string, string> = {
  CRITICAL: "bg-destructive text-destructive-foreground",
  HIGH: "bg-orange-500 text-white",
  MEDIUM: "bg-amber-500 text-white",
  LOW: "bg-blue-500 text-white",
  INFO: "bg-purple-500 text-white",
}

export interface Finding {
  rule_id: string
  severity: string
  owasp: string
  title: string
  evidence: { file?: string; path?: string; quote?: string; line?: number }
  remediation: string
  source: string
}

export function SeverityBadge({ severity }: { severity: string }) {
  return (
    <Badge variant={severity === "CRITICAL" || severity === "HIGH" ? "destructive" : "default"} className={SEVERITY_COLORS[severity]}>
      {severity}
    </Badge>
  )
}

export interface StatsCardProps {
  title: string
  value: number | string
  change?: string
  icon: React.ComponentType<any>
  color: string
}

export function StatsCard({ title, value, change, icon: Icon, color }: StatsCardProps) {
  return (
    <div className="rounded-xl border border-border bg-card p-6 shadow-sm">
      <div className="flex items-center justify-between">
        <div>
          <p className="text-sm text-muted-foreground">{title}</p>
          <p className="text-2xl font-semibold">{value}</p>
          {change && <p className="text-xs text-muted-foreground mt-1">{change}</p>}
        </div>
        <div className={`w-10 h-10 rounded-lg ${color} flex items-center justify-center`} aria-hidden="true">
          <Icon className="h-5 w-5 text-white" aria-hidden="true" />
        </div>
      </div>
    </div>
  )
}

export function FindingsTable({ findings }: { findings: Finding[] }) {
  if (findings.length === 0) {
    return <div className="text-center py-10 text-muted-foreground">No findings.</div>
  }
  return (
    <div className="rounded-xl border border-border bg-card overflow-hidden">
      <Table>
        <caption className="sr-only">Top findings</caption>
        <TableHeader>
          <TableRow className="border-b bg-muted">
            <TableHead scope="col" className="px-4 py-3 text-xs font-medium text-muted-foreground">Severity</TableHead>
            <TableHead scope="col" className="px-4 py-3 text-xs font-medium text-muted-foreground">Rule</TableHead>
            <TableHead scope="col" className="px-4 py-3 text-xs font-medium text-muted-foreground">Title</TableHead>
            <TableHead scope="col" className="px-4 py-3 text-xs font-medium text-muted-foreground">OWASP</TableHead>
            <TableHead scope="col" className="px-4 py-3 text-xs font-medium text-muted-foreground">Evidence</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {findings.map((f) => (
            <TableRow key={f.rule_id + f.title} className="border-b hover:bg-accent/50 transition-colors">
              <TableCell className="px-4 py-3"><SeverityBadge severity={f.severity} /></TableCell>
              <TableCell className="px-4 py-3 text-sm font-mono text-muted-foreground">{f.rule_id}</TableCell>
              <TableCell className="px-4 py-3 text-sm">{f.title}</TableCell>
              <TableCell className="px-4 py-3 text-sm text-muted-foreground">{f.owasp}</TableCell>
              <TableCell className="px-4 py-3 text-xs text-muted-foreground font-mono">{f.evidence.file ?? "-"} {f.evidence.line ? `:#${f.evidence.line}` : ""}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  )
}
