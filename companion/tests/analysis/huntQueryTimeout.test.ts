import { describe, expect, it } from "vitest";
import {
  DEFAULT_HUNT_QUERY_TIMEOUT_MS,
  MAX_HUNT_QUERY_TIMEOUT_MS,
  resolveHuntQueryTimeoutMs,
} from "../../src/analysis/huntQueryTimeout.js";

describe("resolveHuntQueryTimeoutMs (#3457)", () => {
  it("keeps the 5000 ms default when the setting is unset or blank", () => {
    expect(DEFAULT_HUNT_QUERY_TIMEOUT_MS).toBe(5000);
    expect(resolveHuntQueryTimeoutMs(undefined)).toBe(5000);
    expect(resolveHuntQueryTimeoutMs("")).toBe(5000);
    expect(resolveHuntQueryTimeoutMs("   ")).toBe(5000);
  });

  it("uses a valid whole number of milliseconds", () => {
    expect(resolveHuntQueryTimeoutMs("15000")).toBe(15000);
    expect(resolveHuntQueryTimeoutMs(" 20000 ")).toBe(20000);
    expect(resolveHuntQueryTimeoutMs("1000")).toBe(1000);
    expect(resolveHuntQueryTimeoutMs("60000")).toBe(60000);
  });

  it("clamps a value above the cap to the cap", () => {
    expect(MAX_HUNT_QUERY_TIMEOUT_MS).toBe(60000);
    expect(resolveHuntQueryTimeoutMs("60001")).toBe(60000);
    expect(resolveHuntQueryTimeoutMs("999999")).toBe(60000);
  });

  it("falls back to the default for invalid or too-small values", () => {
    for (const raw of ["abc", "-5", "0", "999", "2500.7", "1e4", "0x1388", "Infinity", "NaN"]) {
      expect(resolveHuntQueryTimeoutMs(raw), raw).toBe(5000);
    }
  });
});
