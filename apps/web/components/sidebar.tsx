"use client"

import * as React from "react"
import Link from "next/link"
import { usePathname } from "next/navigation"
import { cn } from "@/lib/utils"
import {
  ArrowLeftRight,
  ShieldAlert,
  ShieldCheck,
  LayoutDashboard,
  FileText,
  Settings,
  Clock,
  Sun,
  Moon,
  Rss,
  Activity,
  Menu,
  X,
} from "lucide-react"

const items = [
  { title: "Overview", href: "/", icon: LayoutDashboard },
  { title: "Inventory", href: "/inventory", icon: ShieldCheck },
  { title: "Scans", href: "/scans", icon: FileText },
  { title: "Policies", href: "/policies", icon: ShieldAlert },
  { title: "Approvals", href: "/approvals", icon: Clock },
  { title: "Audit", href: "/audit", icon: ArrowLeftRight },
  { title: "Threat intel", href: "/intel", icon: Rss },
  { title: "System status", href: "/status", icon: Activity },
  { title: "Settings", href: "/settings", icon: Settings },
]

function useTheme() {
  const [dark, setDark] = React.useState(false)
  React.useEffect(() => {
    const stored = localStorage.getItem("warden-theme")
    const prefersDark = window.matchMedia("(prefers-color-scheme: dark)").matches
    const isDark = stored === "dark" || (!stored && prefersDark)
    setDark(isDark)
    document.documentElement.classList.toggle("dark", isDark)
  }, [])
  const toggle = () => {
    const next = !dark
    setDark(next)
    document.documentElement.classList.toggle("dark", next)
    localStorage.setItem("warden-theme", next ? "dark" : "light")
  }
  return { dark, toggle }
}

function Brand() {
  return (
    <Link href="/" className="flex items-center gap-2.5 rounded-md focus-visible:ring-2 focus-visible:ring-ring">
      <span className="relative flex h-8 w-8 items-center justify-center rounded-lg bg-primary/12 text-primary ring-1 ring-inset ring-primary/25">
        <ShieldAlert className="h-[18px] w-[18px]" aria-hidden="true" />
      </span>
      <span className="flex flex-col leading-none">
        <span className="text-[15px] font-semibold tracking-tight">
          Agent<span className="text-primary">Warden</span>
        </span>
        <span className="mt-1 text-[10px] uppercase tracking-[0.14em] text-muted-foreground">
          MCP Security
        </span>
      </span>
    </Link>
  )
}

function NavLinks({ activePath, onNavigate }: { activePath: string; onNavigate?: () => void }) {
  return (
    <nav className="flex-1 space-y-0.5 overflow-y-auto px-2 py-2" aria-label="Sections">
      {items.map((item) => {
        const isActive = item.href === activePath
        return (
          <Link
            key={item.href}
            href={item.href}
            onClick={onNavigate}
            aria-current={isActive ? "page" : undefined}
            className={cn(
              "group relative flex items-center gap-3 rounded-md px-3 py-2 text-sm transition-colors duration-150",
              isActive
                ? "bg-accent font-medium text-accent-foreground"
                : "text-muted-foreground hover:bg-accent/60 hover:text-foreground"
            )}
          >
            {isActive && (
              <span
                className="absolute left-0 top-1/2 h-4 w-[3px] -translate-y-1/2 rounded-r-full bg-primary"
                aria-hidden="true"
              />
            )}
            <item.icon
              className={cn("h-4 w-4 shrink-0", isActive ? "text-primary" : "text-muted-foreground group-hover:text-foreground")}
              aria-hidden="true"
            />
            {item.title}
          </Link>
        )
      })}
    </nav>
  )
}

function ThemeToggle({ dark, toggle }: { dark: boolean; toggle: () => void }) {
  return (
    <button
      type="button"
      onClick={toggle}
      aria-pressed={dark}
      className="flex w-full items-center gap-2 rounded-md px-3 py-2 text-sm text-muted-foreground transition-colors duration-150 hover:bg-accent hover:text-foreground"
    >
      {dark ? <Sun className="h-4 w-4" aria-hidden="true" /> : <Moon className="h-4 w-4" aria-hidden="true" />}
      <span className="flex-1 text-left">{dark ? "Light mode" : "Dark mode"}</span>
    </button>
  )
}

/** Desktop rail. Hidden below lg. */
export function Sidebar({ className }: { className?: string }) {
  const pathname = usePathname()
  const { dark, toggle } = useTheme()
  return (
    <aside
      className={cn(
        "fixed left-0 top-0 z-30 hidden h-dvh w-64 flex-col border-r border-border bg-card/60 backdrop-blur supports-[backdrop-filter]:bg-card/40 lg:flex",
        className
      )}
      aria-label="Main navigation"
    >
      <div className="flex h-16 items-center px-4">
        <Brand />
      </div>
      <NavLinks activePath={pathname} />
      <div className="mt-auto space-y-1 border-t border-border p-2">
        <ThemeToggle dark={dark} toggle={toggle} />
        <div className="flex items-center justify-between rounded-md px-3 py-2 text-[11px] text-muted-foreground">
          <span className="inline-flex items-center gap-1.5">
            <span className="h-1.5 w-1.5 rounded-full bg-success" aria-hidden="true" />
            v{process.env.NEXT_PUBLIC_APP_VERSION || "dev"}
          </span>
          <span className="font-mono">self-hosted</span>
        </div>
      </div>
    </aside>
  )
}

/** Mobile top bar + slide-over drawer. Phones had no navigation at all before. */
export function MobileNav() {
  const pathname = usePathname()
  const { dark, toggle } = useTheme()
  const [open, setOpen] = React.useState(false)

  React.useEffect(() => setOpen(false), [pathname])
  React.useEffect(() => {
    if (!open) return
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && setOpen(false)
    document.addEventListener("keydown", onKey)
    document.body.style.overflow = "hidden"
    return () => {
      document.removeEventListener("keydown", onKey)
      document.body.style.overflow = ""
    }
  }, [open])

  return (
    <>
      <header className="sticky top-0 z-30 flex h-14 items-center justify-between border-b border-border bg-background/85 px-4 backdrop-blur lg:hidden">
        <Brand />
        <button
          type="button"
          onClick={() => setOpen(true)}
          aria-label="Open navigation"
          aria-expanded={open}
          className="inline-flex h-9 w-9 items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-accent hover:text-foreground"
        >
          <Menu className="h-5 w-5" aria-hidden="true" />
        </button>
      </header>

      {open && (
        <div className="fixed inset-0 z-40 lg:hidden">
          <button
            aria-label="Close navigation"
            className="absolute inset-0 bg-black/55 animate-fade-in"
            onClick={() => setOpen(false)}
          />
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Navigation"
            className="absolute left-0 top-0 flex h-full w-72 flex-col border-r border-border bg-card shadow-2xl animate-fade-in"
          >
            <div className="flex h-14 items-center justify-between px-4">
              <Brand />
              <button
                type="button"
                onClick={() => setOpen(false)}
                aria-label="Close navigation"
                className="inline-flex h-8 w-8 items-center justify-center rounded-md text-muted-foreground hover:bg-accent hover:text-foreground"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>
            <NavLinks activePath={pathname} onNavigate={() => setOpen(false)} />
            <div className="border-t border-border p-2">
              <ThemeToggle dark={dark} toggle={toggle} />
            </div>
          </div>
        </div>
      )}
    </>
  )
}
