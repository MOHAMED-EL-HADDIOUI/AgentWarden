import { defineConfig } from "@playwright/test"

const PORT = Number(process.env.PW_PORT || 3100)
const BASE_URL = process.env.PW_BASE_URL || `http://127.0.0.1:${PORT}`

export default defineConfig({
  testDir: "./e2e",
  timeout: 60_000,
  expect: { timeout: 10_000 },
  fullyParallel: false,
  retries: 0,
  reporter: [["list"]],
  use: {
    baseURL: BASE_URL,
    trace: "retain-on-failure",
  },
  webServer: process.env.PW_BASE_URL
    ? undefined
    : {
        command: `pnpm start -- -p ${PORT}`,
        url: BASE_URL,
        reuseExistingServer: true,
        timeout: 120_000,
      },
})
