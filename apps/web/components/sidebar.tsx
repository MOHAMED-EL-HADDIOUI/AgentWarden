import * as React from "react"
import Link from "next/link"
import { cn } from "@/lib/utils"
import { ArrowLeftRight, BarChart3, ShieldAlert, ShieldCheck, Users, LayoutDashboard, FileText, Settings, Clock, Search, MoreHorizontal } from "lucide-react"

const items = [
  { title: "Overview", href: "/", icon: LayoutDashboard },
  { title: "Inventory", href: "/inventory", icon: ShieldCheck },
  { title: "Scans", href: "/scans", icon: FileText },
  { title: "Policies", href: "/policies", icon: ShieldAlert },
  { title: "Approvals", href: "/approvals", icon: Clock },
  { title: "Audit", href: "/audit", icon: ArrowLeftRight },
  { title: "Settings", href: "/settings", icon: Settings },
]

export function Sidebar({ className }: { className?: string }) {
  return (
    <aside className={cn("fixed left-0 top-0 h-screen w-64 border-r border-border bg-background flex flex-col", className)}>
      <div className="p-4">
        <div className="flex items-center gap-2">
          <ShieldAlert className="h-6 w-6 text-primary" />
          <span className="font-bold text-lg tracking-tight">Agent<span className="text-primary">Warden</span></span>
        </div>
        <p className="text-xs text-muted-foreground mt-2">MCP Security Platform</p>
      </div>
      <nav className="flex-1 p-2 space-y-1">
        {items.map((item) => (
          <Link key={item.title} href={item.href} className="flex items-center gap-3 rounded-lg px-3 py-2 text-sm text-muted-foreground hover:bg-accent hover:text-accent-foreground transition-colors">
            <item.icon className="h-4 w-4" />
            {item.title}
          </Link>
        ))}
      </nav>
      <div className="p-4 border-t border-border">
        <div className="flex items-center gap-3 rounded-lg px-3 py-2 text-sm text-muted-foreground hover:bg-accent transition-colors">
          <MoreHorizontal className="h-4 w-4" />
          <span className="ml-auto text-xs">v0.1.0</span>
        </div>
      </div>
    </aside>
  )
}
