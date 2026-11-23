"use client"

import * as React from "react"

export function Table(props: React.HTMLAttributes<HTMLTableElement>) {
  return <table className="w-full caption-bottom text-sm" {...props} />
}

Table.displayName = "Table"

export function TableHeader(props: React.HTMLAttributes<HTMLTableSectionElement>) {
  return <thead {...props} />
}
TableHeader.displayName = "TableHeader"

export function TableBody(props: React.HTMLAttributes<HTMLTableSectionElement>) {
  return <tbody {...props} />
}
TableBody.displayName = "TableBody"

export function TableHead(props: React.ThHTMLAttributes<HTMLTableCellElement>) {
  return <th {...props} />
}
TableHead.displayName = "TableHead"

export function TableRow(props: React.HTMLAttributes<HTMLTableRowElement>) {
  return <tr {...props} />
}
TableRow.displayName = "TableRow"

export function TableCell(props: React.HTMLAttributes<HTMLTableCellElement>) {
  return <td {...props} />
}
TableCell.displayName = "TableCell"
