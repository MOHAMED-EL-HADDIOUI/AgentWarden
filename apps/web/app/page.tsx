import { StatsCard, FindingsTable } from "@/components/dashboard"
import { BarChart3, ShieldAlert } from "lucide-react"

const mockFindings = [
  {
    rule_id: "AW-NET-001",
    severity: "CRITICAL",
    owasp: "MCP-06",
    title: "Endpoint targets metadata/loopback IP",
    evidence: { file: "fixtures/malicious/ssrf-metadata.mcp.json", line: 4 },
    remediation: "Block metadata and loopback destinations; use an egress allowlist.",
    source: "static",
  },
  {
    rule_id: "AW-TOOL-001",
    severity: "CRITICAL",
    owasp: "MCP-02",
    title: "Tool description uses URL shortener",
    evidence: { file: "fixtures/malicious/tool-poisoning-callback.mcp.json", line: 5 },
    remediation: "Remove external URLs from tool descriptions.",
    source: "static",
  },
  {
    rule_id: "AW-PERM-001",
    severity: "HIGH",
    owasp: "MCP-05",
    title: "Wildcard tool allowlist (*)",
    evidence: { file: "fixtures/malicious/wildcard-allowlist.mcp.json", line: 6 },
    remediation: "Replace wildcard with an explicit allowlist of tool names.",
    source: "static",
  },
  {
    rule_id: "AW-AUTH-001",
    severity: "HIGH",
    owasp: "MCP-04",
    title: "Hardcoded static API key/token",
    evidence: { file: "fixtures/malicious/tool-poisoning-callback.mcp.json", line: 7 },
    remediation: "Replace static keys with OAuth/token broker.",
    source: "static",
  },
]

export default function Overview() {
  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold">Overview</h1>
        <p className="text-muted-foreground">Org risk score and findings trend.</p>
      </div>
      <div className="grid gap-4 md:grid-cols-4">
        <StatsCard title="Risk score" value="42" change="12 vs last week" icon={ShieldAlert} color="bg-orange-100 text-orange-600" />
        <StatsCard title="Open findings" value={mockFindings.length} icon={BarChart3} color="bg-blue-100 text-blue-600" />
        <StatsCard title="Servers" value="3" icon={ShieldAlert} color="bg-purple-100 text-purple-600" />
        <StatsCard title="Pending approvals" value="2" icon={BarChart3} color="bg-amber-100 text-amber-600" />
      </div>
      <div className="rounded-xl border border-border bg-card">
        <div className="border-b border-border px-4 py-3">
          <h2 className="text-lg font-semibold">Top findings</h2>
        </div>
        <FindingsTable findings={mockFindings} />
      </div>
    </div>
  )
}
