"use client"

import * as React from "react"
import { cn } from "@/lib/utils"

/**
 * Table primitives with a single, consistent visual language.
 * Previously these rendered bare <th>/<td>, which pushed every page into
 * writing its own ad-hoc classes. Styling now lives here once.
 */
export function Table({ className, ...props }: React.TableHTMLAttributes<HTMLTableElement>) {
  return (
    <div className="w-full overflow-x-auto">
      <table className={cn("w-full caption-bottom border-collapse text-sm", className)} {...props} />
    </div>
  )
}
Table.displayName = "Table"

export function TableHeader({ className, ...props }: React.HTMLAttributes<HTMLTableSectionElement>) {
  return <thead className={cn("[&_tr]:border-b", className)} {...props} />
}
TableHeader.displayName = "TableHeader"

export function TableBody({ className, ...props }: React.HTMLAttributes<HTMLTableSectionElement>) {
  return <tbody className={cn("[&_tr:last-child]:border-0", className)} {...props} />
}
TableBody.displayName = "TableBody"

export function TableRow({ className, ...props }: React.HTMLAttributes<HTMLTableRowElement>) {
  return (
    <tr
      className={cn(
        "border-b border-border/70 transition-colors duration-150 hover:bg-accent/40",
        className
      )}
      {...props}
    />
  )
}
TableRow.displayName = "TableRow"

export function TableHead({ className, ...props }: React.ThHTMLAttributes<HTMLTableCellElement>) {
  return (
    <th
      scope={props.scope ?? "col"}
      className={cn(
        "h-10 whitespace-nowrap px-4 text-left align-middle text-[11px] font-semibold uppercase tracking-[0.08em] text-muted-foreground",
        className
      )}
      {...props}
    />
  )
}
TableHead.displayName = "TableHead"

export function TableCell({ className, ...props }: React.TdHTMLAttributes<HTMLTableCellElement>) {
  return <td className={cn("px-4 py-3 align-middle", className)} {...props} />
}
TableCell.displayName = "TableCell"

export function TableCaption({ className, ...props }: React.HTMLAttributes<HTMLTableCaptionElement>) {
  return <caption className={cn("mt-4 text-left text-xs text-muted-foreground", className)} {...props} />
}
TableCaption.displayName = "TableCaption"
