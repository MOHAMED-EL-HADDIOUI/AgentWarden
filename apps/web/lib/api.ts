"use strict"

const API_BASE_URL = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000"

async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE_URL}${path}`, {
    headers: { "Content-Type": "application/json" },
    ...init,
  })
  if (!res.ok) {
    throw new Error(`API ${path} returned ${res.status}`)
  }
  return res.json()
}

function listFrom<T>(payload: any, key: string): T[] {
  if (Array.isArray(payload)) return payload
  const items = payload?.[key]
  return Array.isArray(items) ? items : []
}

export async function getScans() {
  const data = await apiFetch<any>("/scans")
  return listFrom<any>(data, "scans")
}

export async function getScan(scanId: string) {
  return apiFetch<any>(`/scans/${scanId}`)
}

export async function getServers() {
  const data = await apiFetch<any>("/inventory/servers")
  return listFrom<any>(data, "servers")
}

export async function getServer(serverId: string) {
  return apiFetch<any>(`/inventory/servers/${serverId}`)
}

export async function getPolicies() {
  const data = await apiFetch<any>("/policies")
  return listFrom<any>(data, "policies")
}

export async function getApprovals() {
  const data = await apiFetch<any>("/approvals")
  return listFrom<any>(data, "approvals").map((a: any) => ({
    ...a,
    session: a.session ?? a.session_ref,
    server: a.server ?? a.server_id ?? "-",
    tool: a.tool ?? a.tool_name,
    requested: a.requested ?? a.requested_at,
  }))
}

export async function decideApproval(approvalId: string, decision: "approve" | "deny") {
  return apiFetch<any>(`/approvals/${approvalId}/decision`, {
    method: "POST",
    body: JSON.stringify({ decision }),
  })
}

export async function getAudit(limit = 100) {
  const data = await apiFetch<any>(`/audit?limit=${limit}`)
  return listFrom<any>(data, "events").map((e: any) => ({
    ...e,
    server: e.server ?? e.server_id ?? "-",
    tool: e.tool ?? e.tool_name,
  }))
}

export async function getAuditVerify() {
  return apiFetch<{ valid: boolean; org_id: string; row_count: number; first_broken_row: number | null }>(
    "/audit/verify"
  )
}

export async function getIntelFeed() {
  return apiFetch<any>("/intel/feed")
}

export { API_BASE_URL }
