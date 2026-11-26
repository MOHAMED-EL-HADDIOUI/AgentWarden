"use client"

import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Badge } from "@/components/ui/badge"
import { PageHeader } from "@/components/ui/states"
import { API_BASE_URL } from "@/lib/api"
import { Cpu, KeyRound, Server, ShieldOff } from "lucide-react"

export default function Settings() {
  return (
    <div className="space-y-6">
      <PageHeader
        title="Settings"
        description="Runtime configuration surfaced from the deployment. Values are read-only here because they come from the API environment."
      />

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Cpu className="h-4 w-4 text-primary" aria-hidden="true" /> LLM analysis
            </CardTitle>
            <CardDescription>
              Optional and <strong>off by default</strong>. The scanner performs zero LLM calls unless
              <code className="mx-1 rounded bg-muted px-1 py-0.5 text-xs">llm.enabled</code>
              is turned on in <code className="text-xs">warden.yaml</code>.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="flex items-center justify-between rounded-md border border-border px-3 py-2 text-sm">
              <span className="text-muted-foreground">Status</span>
              <Badge variant="secondary">Disabled</Badge>
            </div>
            <div className="flex items-center justify-between rounded-md border border-border px-3 py-2 text-sm">
              <span className="text-muted-foreground">Provider</span>
              <span className="font-mono text-xs">OpenAI-compatible (hosted / Ollama / vLLM)</span>
            </div>
            <p className="text-xs text-muted-foreground">
              When enabled, findings are redacted, budget-capped and evidence-verified before merging. Failures degrade
              to static-only analysis.
            </p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Server className="h-4 w-4 text-primary" aria-hidden="true" /> API connection
            </CardTitle>
            <CardDescription>Where this dashboard sends requests.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="flex items-center justify-between rounded-md border border-border px-3 py-2 text-sm">
              <span className="text-muted-foreground">Base URL</span>
              <span className="font-mono text-xs">{API_BASE_URL}</span>
            </div>
            <div className="flex items-center justify-between rounded-md border border-border px-3 py-2 text-sm">
              <span className="text-muted-foreground">Scoping</span>
              <span className="text-xs">Single-org (org_id on every query)</span>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <KeyRound className="h-4 w-4 text-primary" aria-hidden="true" /> Authentication
            </CardTitle>
            <CardDescription>API keys map to orgs; CORS is an explicit allow-list.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="flex items-center justify-between rounded-md border border-border px-3 py-2 text-sm">
              <span className="text-muted-foreground">Header</span>
              <span className="font-mono text-xs">X-Warden-Api-Key</span>
            </div>
            <div className="flex items-center justify-between rounded-md border border-border px-3 py-2 text-sm">
              <span className="text-muted-foreground">CORS</span>
              <Badge variant="success">allow-list</Badge>
            </div>
            <p className="text-xs text-muted-foreground">
              Managed server-side via <code className="text-xs">WARDEN_API_KEYS</code> and{" "}
              <code className="text-xs">WARDEN_CORS_ORIGINS</code>.
            </p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <ShieldOff className="h-4 w-4 text-primary" aria-hidden="true" /> Data & retention
            </CardTitle>
            <CardDescription>Append-only audit and suppression policy.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="flex items-center justify-between rounded-md border border-border px-3 py-2 text-sm">
              <span className="text-muted-foreground">Audit log</span>
              <Badge variant="success">hash-chained</Badge>
            </div>
            <div className="flex items-center justify-between rounded-md border border-border px-3 py-2 text-sm">
              <span className="text-muted-foreground">Suppression</span>
              <span className="text-xs">requires a reason</span>
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  )
}
