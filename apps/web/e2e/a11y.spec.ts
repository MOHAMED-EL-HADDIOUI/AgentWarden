import { test, expect } from "@playwright/test"
import AxeBuilder from "@axe-core/playwright"

const routes = [
  "/",
  "/inventory",
  "/scans",
  "/approvals",
  "/audit",
  "/policies",
  "/intel",
  "/status",
  "/settings",
]

/**
 * Wait until no control is mid-load. Page headers render a Refresh button that
 * is `disabled` + `opacity-50` while data is in flight; axe would sample that
 * transient state and report disabled-button contrast (WCAG-exempt, but the
 * result must be deterministic).
 */
async function waitForSettled(page: import("@playwright/test").Page) {
  await expect(page.locator("[aria-busy='true']")).toHaveCount(0, { timeout: 15_000 })
}

for (const route of routes) {
  test(`axe: no serious/critical violations on ${route}`, async ({ page }) => {
    await page.goto(route)
    await expect(page.locator("h1")).toBeVisible()
    await waitForSettled(page)

    const results = await new AxeBuilder({ page })
      .withTags(["wcag2a", "wcag2aa"])
      .analyze()

    const blocking = results.violations.filter(
      (v) => v.impact === "serious" || v.impact === "critical"
    )
    expect(
      blocking,
      JSON.stringify(
        blocking.map((v) => ({ id: v.id, impact: v.impact, nodes: v.nodes.length })),
        null,
        2
      )
    ).toEqual([])
  })
}

// Dark mode uses different color tokens; a passing light-mode contrast check
// can still fail here (e.g. green text on the dark background). Guard it.
test("axe: no serious/critical violations on /audit in dark mode", async ({ page }) => {
  await page.goto("/audit")
  await page.getByRole("button", { name: /dark mode/i }).click()
  await expect(page.locator("html")).toHaveClass(/dark/)
  await waitForSettled(page)

  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa"])
    .analyze()

  const blocking = results.violations.filter(
    (v) => v.impact === "serious" || v.impact === "critical"
  )
  expect(
    blocking,
    JSON.stringify(
      blocking.map((v) => ({ id: v.id, impact: v.impact, nodes: v.nodes.length })),
      null,
      2
    )
  ).toEqual([])
})
