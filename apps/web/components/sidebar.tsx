"use client"

import * as React from "react"
import Link from "next/link"
import { usePathname } from "next/navigation"
import { cn } from "@/lib/utils"
import { ArrowLeftRight, ShieldAlert, ShieldCheck, LayoutDashboard, FileText, Settings, Clock, MoreHorizontal, Sun, Moon } from "lucide-react"

const items = [
  { title: "Overview", href: "/", icon: LayoutDashboard },
  { title: "Inventory", href: "/inventory", icon: ShieldCheck },
  { title: "Scans", href: "/scans", icon: FileText },
  { title: "Policies", href: "/policies", icon: ShieldAlert },
  { title: "Approvals", href: "/approvals", icon: Clock },
  { title: "Audit", href: "/audit", icon: ArrowLeftRight },
  { title: "Settings", href: "/settings", icon: Settings },
]

export function Sidebar({ className, currentPath }: { className?: string; currentPath?: string }) {
  const pathname = usePathname()
  const activePath = currentPath ?? pathname
  const [darkMode, setDarkMode] = React.useState(false)

  React.useEffect(() => {
    const stored = localStorage.getItem("warden-theme")
    if (stored === "dark" || (!stored && window.matchMedia("(prefers-color-scheme: dark)").matches)) {
      setDarkMode(true)
      document.documentElement.classList.add("dark")
    }
  }, [])

  const toggleDarkMode = () => {
    const newValue = !darkMode
    setDarkMode(newValue)
    document.documentElement.classList.toggle("dark", newValue)
    localStorage.setItem("warden-theme", newValue ? "dark" : "light")
  }

  return (
    <aside className={cn("fixed left-0 top-0 h-screen w-64 border-r border-border bg-background flex flex-col", className)} aria-label="Main navigation">
      <div className="p-4">
        <div className="flex items-center gap-2">
          <ShieldAlert className="h-6 w-6 text-primary" aria-hidden="true" />
          <span className="font-bold text-lg tracking-tight">Agent<span className="text-primary">Warden</span></span>
        </div>
        <p className="text-xs text-muted-foreground mt-2">MCP Security Platform</p>
      </div>
      <nav className="flex-1 p-2 space-y-1" aria-label="Sections">
        {items.map((item) => {
          const isActive = item.href === activePath
          return (
            <Link
              key={item.title}
              href={item.href}
              aria-current={isActive ? "page" : undefined}
              className={cn(
                "flex items-center gap-3 rounded-lg px-3 py-2 text-sm transition-colors",
                isActive
                  ? "bg-accent text-accent-foreground font-semibold"
                  : "text-muted-foreground hover:bg-accent hover:text-accent-foreground"
              )}
            >
              <item.icon className="h-4 w-4" aria-hidden="true" />
              {item.title}
            </Link>
          )
        })}
      </nav>
      <div className="p-4 border-t border-border">
        <div className="flex items-center gap-3 rounded-lg px-3 py-2 text-sm text-muted-foreground">
          <MoreHorizontal className="h-4 w-4" aria-hidden="true" />
          <span className="ml-auto text-xs">{process.env.NEXT_PUBLIC_APP_VERSION || "0.1.0"}</span>
        </div>
      </div>
      <div className="p-4">
        <button
          type="button"
          onClick={toggleDarkMode}
          aria-pressed={darkMode}
          className="flex w-full items-center gap-2 rounded-lg px-3 py-2 text-sm hover:bg-accent transition-colors"
        >
          {darkMode ? <Sun className="h-4 w-4" aria-hidden="true" /> : <Moon className="h-4 w-4" aria-hidden="true" />}
          <span className="flex-1 text-left">{darkMode ? "Light mode" : "Dark mode"}</span>
        </button>
      </div>
    </aside>
  )
}
