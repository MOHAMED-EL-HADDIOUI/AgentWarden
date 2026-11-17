import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"

const events = [
  { ts: "2026-11-17T10:00:00Z", actor: "alice", server: "billing-exporter", tool: "shell", decision: "deny", rule_ids: ["AW-PERM-003"], hash: "a1b2...c3d4" },
  { ts: "2026-11-17T09:45:00Z", actor: "bob", server: "weather", tool: "get_weather", decision: "allow", rule_ids: [], hash: "e5f6...a7b8" },
]

export default function Audit() {
  return (
    <div className="space-y-4">
      <h1 className="text-2xl font-bold">Audit</h1>
      <p className="text-muted-foreground">Searchable, cursor-paginated, exportable audit log.</p>
      <div className="flex gap-2">
        <button className="px-4 py-2 bg-primary text-primary-foreground rounded-md text-sm">Export NDJSON</button>
      </div>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Timestamp</TableHead>
            <TableHead>Actor</TableHead>
            <TableHead>Server</TableHead>
            <TableHead>Tool</TableHead>
            <TableHead>Decision</TableHead>
            <TableHead>Rule IDs</TableHead>
            <TableHead>Row Hash</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {events.map((e) => (
            <TableRow key={e.hash}>
              <TableCell className="text-xs font-mono text-muted-foreground">{e.ts}</TableCell>
              <TableCell>{e.actor}</TableCell>
              <TableCell>{e.server}</TableCell>
              <TableCell className="text-xs font-mono">{e.tool}</TableCell>
              <TableCell className={`font-medium ${e.decision === "deny" ? "text-destructive" : "text-green-600"}`}>{e.decision}</TableCell>
              <TableCell className="text-xs text-muted-foreground font-mono">{e.rule_ids.join(", ") || "-"}</TableCell>
              <TableCell className="text-xs font-mono text-muted-foreground">{e.hash}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  )
}
