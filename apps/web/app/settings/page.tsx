import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Breadcrumb } from "@/components/breadcrumb"

export default function Settings() {
  return (
    <div className="space-y-4">
      <h1 className="text-2xl font-bold">Settings</h1>
      <p className="text-muted-foreground">Members (MVP: single org), API keys, LLM config.</p>
      <Breadcrumb items={[{ label: "Overview", href: "/" }, { label: "Settings", href: "/settings" }]} />
      <Card>
        <CardHeader>
          <CardTitle>LLM configuration</CardTitle>
          <CardDescription>LLM analysis is opt-in and default-off in CI.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <label className="flex items-center gap-2 cursor-pointer">
            <input type="checkbox" id="llm-enabled" defaultChecked={false} className="rounded" />
            <span className="text-sm">Enable LLM analysis (llm.enabled)</span>
          </label>
          <div className="flex gap-2">
            <label className="flex flex-col gap-1">
              <span className="text-xs font-medium">Base URL</span>
              <input id="llm-base-url" className="border rounded px-3 py-1 text-sm" placeholder="http://localhost:11434" />
            </label>
            <label className="flex flex-col gap-1">
              <span className="text-xs font-medium">Model</span>
              <input id="llm-model" className="border rounded px-3 py-1 text-sm" placeholder="qwen3" />
            </label>
          </div>
        </CardContent>
      </Card>
    </div>
  )
}
