import { describe, it, expect } from "vitest"

describe("risk score formula", () => {
  const weights: Record<string, number> = { CRITICAL: 10, HIGH: 7, MEDIUM: 4, LOW: 2, INFO: 1 }
  const exposure: Record<string, number> = { "internet-facing": 1.5, internal: 1.0 }
  const score = (findings: { severity: string; exposure: string }[]) =>
    Math.min(100, findings.reduce((s, f) => s + weights[f.severity] * exposure[f.exposure], 0))

  it("computes severity × exposure weighted sum", () => {
    expect(score([{ severity: "CRITICAL", exposure: "internet-facing" }, { severity: "HIGH", exposure: "internal" }])).toBe(22)
  })

  it("caps at 100", () => {
    const many = Array(20).fill({ severity: "CRITICAL", exposure: "internet-facing" })
    expect(score(many)).toBe(100)
  })
})
