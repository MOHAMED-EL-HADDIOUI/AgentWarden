import "./globals.css"
import type { Metadata, Viewport } from "next"
import { Toaster } from "@/components/ui/sonner"
import { Sidebar } from "@/components/sidebar"

export const metadata: Metadata = {
  title: "AgentWarden",
  description: "MCP security and policy platform",
  applicationName: "AgentWarden",
  openGraph: {
    title: "AgentWarden",
    description: "MCP security and policy platform",
    type: "website",
  },
  twitter: {
    card: "summary",
    title: "AgentWarden",
    description: "MCP security and policy platform",
  },
}

export const viewport: Viewport = {
  themeColor: [
    { media: "(prefers-color-scheme: light)", color: "#ffffff" },
    { media: "(prefers-color-scheme: dark)", color: "#0b1220" },
  ],
}

export default function RootLayout({
  children,
}: {
  children: React.ReactNode
}) {
  return (
    <html lang="en">
      <body className="antialiased">
        <a
          href="#main-content"
          className="sr-only focus:not-sr-only focus:absolute focus:left-4 focus:top-4 focus:z-50 focus:rounded-md focus:bg-primary focus:px-4 focus:py-2 focus:text-primary-foreground"
        >
          Skip to main content
        </a>
        <Sidebar className="hidden lg:flex" />
        <div className="flex-1 p-8 lg:pl-64">
          <main id="main-content">{children}</main>
          <Toaster />
        </div>
      </body>
    </html>
  )
}
