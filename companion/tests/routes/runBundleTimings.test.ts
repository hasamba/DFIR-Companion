import { describe, expect, it } from "vitest";
import { runBundleTimings } from "../../src/routes/runBundleTimings.js";

// The run form's CPU limit starts at the bundle's own value and the analyst may change it per run.
describe("runBundleTimings — CPU limit", () => {
  it("uses the bundle's CPU limit when the run sends none", () => {
    expect(runBundleTimings({ cpuLimitPercent: 30 }, {}).cpuLimit).toBe(30);
    expect(runBundleTimings({}, {}).cpuLimit).toBeUndefined();
  });

  it("lets the run override it, including back to no limit (0)", () => {
    expect(runBundleTimings({ cpuLimitPercent: 30 }, { cpuLimitPercent: 70 }).cpuLimit).toBe(70);
    expect(runBundleTimings({ cpuLimitPercent: 30 }, { cpuLimitPercent: 0 }).cpuLimit).toBeUndefined();
    expect(runBundleTimings({}, { cpuLimitPercent: 250 }).cpuLimit).toBe(100);
    expect(runBundleTimings({ cpuLimitPercent: 30 }, { cpuLimitPercent: 70.9 }).cpuLimit).toBe(70);
  });

  it("treats any finite run value below 1 as no limit", () => {
    for (const low of [0, 0.5, -0.5, -1, -50]) {
      expect(runBundleTimings({ cpuLimitPercent: 30 }, { cpuLimitPercent: low }).cpuLimit).toBeUndefined();
    }
  });

  it("a run sending -1 clears the bundle's 80% instead of keeping it (#3422)", () => {
    expect(runBundleTimings({ cpuLimitPercent: 80 }, { cpuLimitPercent: -1 }).cpuLimit).toBeUndefined();
  });

  it("ignores a run value that is not a number and keeps the bundle's", () => {
    for (const bad of ["70", null, Number.NaN, Number.POSITIVE_INFINITY, undefined, true]) {
      expect(runBundleTimings({ cpuLimitPercent: 30 }, { cpuLimitPercent: bad }).cpuLimit).toBe(30);
    }
  });
});
