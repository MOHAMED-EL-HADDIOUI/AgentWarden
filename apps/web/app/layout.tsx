import "./globals.css"
import type { Metadata, Viewport } from "next"
import { Toaster } from "@/components/ui/sonner"
import { Sidebar, MobileNav } from "@/components/sidebar"

export const metadata: Metadata = {
  title: "AgentWarden — MCP security console",
  description: "Scan, govern and audit MCP servers: 31 rules across the OWASP MCP Top 10, policy enforcement, HITL approvals and a hash-chained audit log.",
  applicationName: "AgentWarden",
  openGraph: {
    title: "AgentWarden — MCP security console",
    description: "MCP security scanner, policy gateway and audit trail.",
    type: "website",
  },
  twitter: {
    card: "summary",
    title: "AgentWarden",
    description: "MCP security scanner, policy gateway and audit trail.",
  },
}

export const viewport: Viewport = {
  width: "device-width",
  initialScale: 1,
  themeColor: [
    { media: "(prefers-color-scheme: light)", color: "#f5f7fa" },
    { media: "(prefers-color-scheme: dark)", color: "#070b14" },
  ],
}

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" suppressHydrationWarning>
      <body className="min-h-dvh">
        <a
          href="#main-content"
          className="sr-only focus:not-sr-only focus:absolute focus:left-4 focus:top-4 focus:z-50 focus:rounded-md focus:bg-primary focus:px-4 focus:py-2 focus:text-primary-foreground"
        >
          Skip to main content
        </a>
        <Sidebar />
        <MobileNav />
        <div className="lg:pl-64">
          <main id="main-content" className="mx-auto w-full max-w-[1400px] px-4 py-6 sm:px-6 lg:px-8 lg:py-8">
            {children}
          </main>
        </div>
        <Toaster />
      </body>
    </html>
  )
}
