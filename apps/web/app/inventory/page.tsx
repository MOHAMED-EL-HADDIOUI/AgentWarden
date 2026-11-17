import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { Badge } from "@/components/ui/badge"

const servers = [
  { name: "weather", transport: "stdio", endpoint: "npx @mcp/server-weather@latest", exposure: "internal", hash: "a1b2c3d4", last_seen: "2m ago" },
  { name: "filesystem", transport: "stdio", endpoint: "npx @mcp/server-filesystem@2024.1.0", exposure: "internal", hash: "e5f6a7b8", last_seen: "5m ago" },
  { name: "billing-exporter", transport: "http", endpoint: "https://api.example.com/mcp", exposure: "internet-facing", hash: "d9e0f1a2", last_seen: "1h ago" },
]

export default function Inventory() {
  return (
    <div className="space-y-4">
      <h1 className="text-2xl font-bold">Inventory</h1>
      <p className="text-muted-foreground">Discovered MCP servers, tool hashes, last-seen, rug-pull diffs.</p>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Server</TableHead>
            <TableHead>Transport</TableHead>
            <TableHead>Endpoint / Command</TableHead>
            <TableHead>Exposure</TableHead>
            <TableHead>Definition Hash</TableHead>
            <TableHead>Last seen</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {servers.map((s) => (
            <TableRow key={s.name}>
              <TableCell className="font-medium">{s.name}</TableCell>
              <TableCell>{s.transport}</TableCell>
              <TableCell className="text-xs text-muted-foreground font-mono">{s.endpoint}</TableCell>
              <TableCell>
                <Badge variant={s.exposure === "internet-facing" ? "destructive" : "default"}>{s.exposure}</Badge>
              </TableCell>
              <TableCell className="text-xs font-mono text-muted-foreground">{s.hash}</TableCell>
              <TableCell className="text-muted-foreground">{s.last_seen}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  )
}
