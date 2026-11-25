import { describe, it, expect, vi, afterEach } from "vitest"
import { getApprovals, getAudit, getScans, getServers } from "../lib/api"

function stubJson(body: unknown) {
  vi.stubGlobal(
    "fetch",
    vi.fn(async () =>
      new Response(JSON.stringify(body), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    )
  )
}

afterEach(() => {
  vi.unstubAllGlobals()
})

describe("api envelope unwrapping", () => {
  it("unwraps scans", async () => {
    stubJson({ org_id: "default", count: 1, scans: [{ id: "s1" }] })
    await expect(getScans()).resolves.toEqual([{ id: "s1" }])
  })

  it("unwraps servers", async () => {
    stubJson({ org_id: "default", servers: [{ name: "srv" }], count: 1 })
    await expect(getServers()).resolves.toEqual([{ name: "srv" }])
  })

  it("maps approval fields for the table", async () => {
    stubJson({
      org_id: "default",
      approvals: [
        {
          id: "a1",
          session_ref: "sess",
          server_id: "srv",
          tool_name: "read_file",
          requested_at: "2026-11-23T00:00:00Z",
          status: "pending",
        },
      ],
    })
    const rows = await getApprovals()
    expect(rows[0]).toMatchObject({
      session: "sess",
      server: "srv",
      tool: "read_file",
      requested: "2026-11-23T00:00:00Z",
    })
  })

  it("maps audit fields for the table", async () => {
    stubJson({
      org_id: "default",
      events: [{ id: 1, server_id: "srv", tool_name: "write_file" }],
    })
    const rows = await getAudit()
    expect(rows[0]).toMatchObject({ server: "srv", tool: "write_file" })
  })
})
