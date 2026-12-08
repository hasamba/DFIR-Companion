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
  });

  it("ignores a run value that is not a number and keeps the bundle's", () => {
    for (const bad of ["70", null, -5, Number.NaN]) {
      expect(runBundleTimings({ cpuLimitPercent: 30 }, { cpuLimitPercent: bad }).cpuLimit).toBe(30);
    }
  });
});
