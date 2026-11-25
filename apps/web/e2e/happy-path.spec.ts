import { test, expect } from "@playwright/test"

const API_BASE = process.env.PW_API_URL || "http://127.0.0.1:8000"

test("approval appears in the queue and can be approved", async ({ page, request }) => {
  const tool = `e2e-tool-${Date.now()}`
  const created = await request.post(`${API_BASE}/approvals`, {
    data: {
      session_ref: "e2e-session",
      server_id: "e2e-server",
      tool_name: tool,
      arguments_digest: "sha256:e2e",
    },
  })
  expect(created.status(), await created.text()).toBe(201)

  await page.goto("/approvals")
  const row = page.getByRole("row", { name: new RegExp(tool) })
  await expect(row).toBeVisible()
  await expect(row).toContainText("pending")

  page.once("dialog", (dialog) => dialog.accept())
  await row.getByRole("button", { name: "Approve" }).click()
  await expect(row).toContainText("approve")
})

test("overview renders risk score from the API", async ({ page }) => {
  await page.goto("/")
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible()
  await expect(page.getByText("Risk score", { exact: true })).toBeVisible()
})
