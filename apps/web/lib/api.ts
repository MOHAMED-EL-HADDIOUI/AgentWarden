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

export async function getScans() {
  return apiFetch<any[]>("/scans")
}

export async function getScan(scanId: string) {
  return apiFetch<any>(`/scans/${scanId}`)
}

export async function getServers() {
  return apiFetch<any[]>("/inventory/servers")
}

export async function getServer(serverId: string) {
  return apiFetch<any>(`/inventory/servers/${serverId}`)
}

export async function getPolicies() {
  return apiFetch<any[]>("/policies")
}

export async function getApprovals() {
  return apiFetch<any[]>("/approvals")
}

export async function decideApproval(approvalId: string, decision: "approve" | "deny") {
  return apiFetch<any>(`/approvals/${approvalId}/decision`, {
    method: "POST",
    body: JSON.stringify({ decision }),
  })
}

export async function getAudit() {
  return apiFetch<any[]>("/audit")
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
