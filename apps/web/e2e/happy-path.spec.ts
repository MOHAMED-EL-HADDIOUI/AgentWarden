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
  await expect(row).toBeVisible({ timeout: 30_000 })
  await expect(row).toContainText("pending")

  page.once("dialog", (dialog) => dialog.accept())
  await row.getByRole("button", { name: "Approve" }).click()
  await expect(row).toContainText("approve")
})

test("overview renders the risk gauge from the API", async ({ page }) => {
  await page.goto("/")
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible()
  await expect(page.getByRole("img", { name: /Risk score \d+ out of 100/ })).toBeVisible()
  await expect(page.getByText("Organisation risk")).toBeVisible()
})

test("mobile navigation drawer opens and routes", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await page.goto("/")
  // Sidebar is desktop-only; phones get a drawer.
  await expect(page.getByRole("complementary", { name: "Main navigation" })).toBeHidden()
  await page.getByRole("button", { name: "Open navigation" }).click()
  const drawer = page.getByRole("dialog", { name: "Navigation" })
  await expect(drawer).toBeVisible()
  await drawer.getByRole("link", { name: "Inventory" }).click()
  await expect(page.getByRole("heading", { name: "Inventory" })).toBeVisible()
  await expect(page.getByRole("dialog", { name: "Navigation" })).toBeHidden()
})
