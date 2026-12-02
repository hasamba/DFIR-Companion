import { describe, it, expect } from "vitest";
import { clockSkewPanelView } from "../../src/analysis/clockSkewPanel.js";
import { skewKeyer, type ClockSkewResult } from "../../src/analysis/clockSkew.js";

function result(hostKey: string, offsetMs: number, extra: Partial<ClockSkewResult> = {}): ClockSkewResult {
  return {
    host: hostKey,
    hostKey,
    offsetMs,
    anchorCount: 5,
    dispersionMs: 0,
    confidence: "high",
    qualified: true,
    alignable: true,
    skewed: false,
    sources: [],
    ...extra,
  };
}

const ONE_FQDN = ["ws01", "ws01.corp.example", "dc01.corp.example"];

describe("clock-skew panel view (#3274)", () => {
  it("folds a bare-name row into the one machine of its name and shows the offset alignment applies", () => {
    const view = clockSkewPanelView(
      {
        results: [result("ws01", 30_000), result("ws01.corp.example", 0, { alignable: false })],
        overrides: {},
      },
      skewKeyer(ONE_FQDN),
    );
    expect(view.foldedInto).toEqual({ ws01: "ws01.corp.example" });
    // The FQDN has no alignable entry of its own, so alignment falls back to the bare measurement.
    expect(view.effective["ws01.corp.example"]).toBe(30_000);
    expect(view.appliedFrom).toEqual({ "ws01.corp.example": "ws01" });
  });

  it("the FQDN's own alignable measurement wins over a bare override, and says so", () => {
    const view = clockSkewPanelView(
      { results: [result("ws01.corp.example", 20_000)], overrides: { ws01: 45_000 } },
      skewKeyer(ONE_FQDN),
    );
    expect(view.effective["ws01.corp.example"]).toBe(20_000);
    expect(view.appliedFrom).toEqual({ "ws01.corp.example": "ws01.corp.example" });
  });

  it("an override saved under the bare name is the FQDN's effective offset", () => {
    const view = clockSkewPanelView({ results: [], overrides: { ws01: 45_000 } }, skewKeyer(ONE_FQDN));
    expect(view.foldedInto).toEqual({ ws01: "ws01.corp.example" });
    expect(view.effective["ws01.corp.example"]).toBe(45_000);
  });

  it("an explicit 0 on the FQDN pins it: the bare entry does not apply", () => {
    const view = clockSkewPanelView(
      { results: [result("ws01", 30_000)], overrides: { "ws01.corp.example": 0 } },
      skewKeyer(ONE_FQDN),
    );
    expect(view.effective["ws01.corp.example"]).toBe(0);
    expect(view.appliedFrom).toEqual({ "ws01.corp.example": "ws01.corp.example" });
  });

  it("keeps the bare row its own with two FQDNs of that name, or when the pair was dismissed", () => {
    const two = clockSkewPanelView(
      { results: [result("ws01", 30_000)], overrides: {} },
      skewKeyer(["ws01", "ws01.east.example", "ws01.west.example"]),
    );
    expect(two.foldedInto).toEqual({});
    expect(two.effective).toEqual({ ws01: 30_000 });

    const dismissed = clockSkewPanelView(
      { results: [result("ws01", 30_000)], overrides: {} },
      skewKeyer(ONE_FQDN, new Set(["ws01"])),
    );
    expect(dismissed.foldedInto).toEqual({});
    expect(dismissed.effective).toEqual({ ws01: 30_000 });
  });

  it("a measurement that is not alignable has an effective offset of 0", () => {
    const view = clockSkewPanelView(
      { results: [result("dc01.corp.example", 9e9, { alignable: false })], overrides: {} },
      skewKeyer(ONE_FQDN),
    );
    expect(view.effective).toEqual({ "dc01.corp.example": 0 });
    expect(view.appliedFrom).toEqual({});
  });
});
