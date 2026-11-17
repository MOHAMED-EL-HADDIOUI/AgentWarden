import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"

const approvals = [
  { id: "ap-1", session: "sess-1", server: "billing-exporter", tool: "shell", status: "pending", requested: "3m ago" },
  { id: "ap-2", session: "sess-2", server: "filesystem", tool: "delete_file", status: "approved", requested: "1h ago" },
]

export default function Approvals() {
  return (
    <div className="space-y-4">
      <h1 className="text-2xl font-bold">Approvals</h1>
      <p className="text-muted-foreground">Pending HITL queue with full context.</p>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>ID</TableHead>
            <TableHead>Session</TableHead>
            <TableHead>Server</TableHead>
            <TableHead>Tool</TableHead>
            <TableHead>Status</TableHead>
            <TableHead>Requested</TableHead>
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
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  )
}
