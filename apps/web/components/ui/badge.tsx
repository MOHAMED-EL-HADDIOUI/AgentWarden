"use client"

import * as React from "react"
import { cn } from "@/lib/utils"

export interface BadgeProps extends React.HTMLAttributes<HTMLSpanElement> {
  variant?: "default" | "secondary" | "destructive" | "outline" | "success" | "warning"
  className?: string
}

const variants = {
  default: "bg-primary/12 text-primary ring-primary/25",
  secondary: "bg-secondary text-secondary-foreground ring-border",
  destructive: "bg-destructive/12 text-destructive ring-destructive/25",
  outline: "text-foreground ring-border",
  success: "bg-success/12 text-success ring-success/25",
  warning: "bg-warning/12 text-warning ring-warning/25",
}

export const Badge = React.forwardRef<HTMLSpanElement, BadgeProps>(
  ({ className, variant = "default", ...props }, ref) => (
    <span
      ref={ref}
      className={cn(
        "inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] font-medium ring-1 ring-inset",
        "transition-colors duration-150",
        variants[variant],
        className
      )}
      {...props}
    />
  )
)
Badge.displayName = "Badge"

export default Badge
