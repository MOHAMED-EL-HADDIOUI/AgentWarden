import "./globals.css"
import type { Metadata } from "next"
import { Toaster } from "@/components/ui/sonner"
import { Sidebar } from "@/components/sidebar"

export const metadata: Metadata = {
  title: "AgentWarden",
  description: "MCP security and policy platform",
}

export default function RootLayout({
  children,
}: {
  children: React.ReactNode
}) {
  return (
    <html lang="en">
      <body className="antialiased">
        <Sidebar />
        <div className="flex-1 p-8">
          <main>{children}</main>
          <Toaster />
        </div>
      </body>
    </html>
  )
}
