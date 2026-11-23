"use client"

import Link from "next/link"
import { ChevronRight } from "lucide-react"
import { cn } from "@/lib/utils"

interface BreadcrumbItem {
  label: string
  href: string
}

interface BreadcrumbProps {
  items: BreadcrumbItem[]
}

export function Breadcrumb({ items }: BreadcrumbProps) {
  return (
    <nav aria-label="Breadcrumb" className="flex flex-col space-y-1 text-xs text-muted-foreground">
      <ol className="flex items-center gap-1 text-sm">
        {items.map((item, i) => (
          <li key={item.href} className="flex items-center gap-1">
            {i < items.length - 1 ? (
              <Link href={item.href} className="hover:text-accent hover:underline">
                {item.label}
              </Link>
            ) : (
              <span aria-current="page">{item.label}</span>
            )}
            {i < items.length - 1 && <ChevronRight className="h-3 w-3" aria-hidden="true" />}
          </li>
        ))}
      </ol>
    </nav>
  )
}
