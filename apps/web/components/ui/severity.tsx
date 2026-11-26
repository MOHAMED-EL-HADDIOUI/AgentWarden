"use client"

import * as React from "react"
import { cn } from "@/lib/utils"

export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO"

/**
 * Severity is conveyed with color AND a text label (never color alone).
 * The dot is a redundant cue for scanability, not the sole signal.
 */
const SEVERITY_STYLE: Record<string, string> = {
  CRITICAL: "bg-sev-critical/12 text-sev-critical ring-sev-critical/30",
  HIGH: "bg-sev-high/12 text-sev-high ring-sev-high/30",
  MEDIUM: "bg-sev-medium/12 text-sev-medium ring-sev-medium/30",
  LOW: "bg-sev-low/12 text-sev-low ring-sev-low/30",
  INFO: "bg-sev-info/12 text-sev-info ring-sev-info/30",
}

const SEVERITY_DOT: Record<string, string> = {
  CRITICAL: "bg-sev-critical",
  HIGH: "bg-sev-high",
  MEDIUM: "bg-sev-medium",
  LOW: "bg-sev-low",
  INFO: "bg-sev-info",
}

export function SeverityBadge({ severity, className }: { severity: string; className?: string }) {
  const key = (severity || "INFO").toUpperCase()
  const style = SEVERITY_STYLE[key] ?? SEVERITY_STYLE.INFO
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide ring-1 ring-inset",
        style,
        className
      )}
    >
      <span className={cn("h-1.5 w-1.5 rounded-full", SEVERITY_DOT[key] ?? SEVERITY_DOT.INFO)} aria-hidden="true" />
      {key}
    </span>
  )
}

export function severityColor(severity: string): string {
  const key = (severity || "INFO").toUpperCase()
  return SEVERITY_DOT[key] ?? SEVERITY_DOT.INFO
}
