import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"

const scans = [
  { id: "scan-abc123", commit: "a1b2c3d", status: "done", findings: 6, duration: "2.4s", llm: false },
  { id: "scan-def456", commit: "e5f6a7b", status: "done", findings: 2, duration: "1.1s", llm: false },
  { id: "scan-ghi789", commit: "d9e0f1a", status: "running", findings: 0, duration: "-", llm: true },
]

export default function Scans() {
  return (
    <div className="space-y-4">
      <h1 className="text-2xl font-bold">Scans</h1>
      <p className="text-muted-foreground">Scan history with filterable findings and evidence viewer.</p>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Scan ID</TableHead>
            <TableHead>Commit</TableHead>
            <TableHead>Status</TableHead>
            <TableHead>Findings</TableHead>
            <TableHead>Duration</TableHead>
            <TableHead>LLM</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {scans.map((s) => (
            <TableRow key={s.id}>
              <TableCell className="font-mono text-xs">{s.id}</TableCell>
              <TableCell className="text-xs font-mono text-muted-foreground">{s.commit}</TableCell>
              <TableCell>{s.status === "done" ? "✅ Done" : "🔄 Running"}</TableCell>
              <TableCell>{s.findings}</TableCell>
              <TableCell className="text-muted-foreground">{s.duration}</TableCell>
              <TableCell className="text-muted-foreground">{String(s.llm)}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  )
}
