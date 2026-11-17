import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"

const policies = [
  { name: "owasp-mcp-top10", version: "1.0.0", status: "enforced", tests: "7/7 pass" },
  { name: "org-default", version: "1.0.0", status: "enforced", tests: "4/4 pass" },
]

export default function Policies() {
  return (
    <div className="space-y-4">
      <h1 className="text-2xl font-bold">Policies</h1>
      <p className="text-muted-foreground">Pack status, custom rules, test runner view.</p>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Pack</TableHead>
            <TableHead>Version</TableHead>
            <TableHead>Status</TableHead>
            <TableHead>Tests</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {policies.map((p) => (
            <TableRow key={p.name}>
              <TableCell className="font-medium">{p.name}</TableCell>
              <TableCell>{p.version}</TableCell>
              <TableCell>{p.status}</TableCell>
              <TableCell className="text-muted-foreground">{p.tests}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  )
}
