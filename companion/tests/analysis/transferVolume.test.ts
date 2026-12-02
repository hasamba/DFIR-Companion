import { describe, it, expect } from "vitest";
import {
  boundIntervals,
  byteCounter,
  foldTransfer,
  MAX_TRANSFER_INTERVALS,
  transferVolumeSchema,
} from "../../src/analysis/transferVolume.js";

describe("foldTransfer (#3235)", () => {
  it("adds the counters of two collapsed rows", () => {
    expect(
      foldTransfer({ kind: "flow", sent: 100, received: 5 }, { kind: "flow", sent: 50, received: 1 }),
    ).toEqual({ kind: "flow", sent: 150, received: 6 });
  });

  it("keeps an absent counter absent rather than inventing 0", () => {
    expect(foldTransfer({ kind: "flow", sent: 10 }, { kind: "flow", sent: 20 })).toEqual({
      kind: "flow",
      sent: 30,
    });
  });

  it("carries the later observation time and the estimate mark", () => {
    const f = foldTransfer(
      { kind: "flow", sent: 1, last: "2026-01-01T10:00:00Z" },
      { kind: "flow", sent: 1, last: "2026-01-01T11:00:00Z", estimate: true },
    );
    expect(f?.last).toBe("2026-01-01T11:00:00Z");
    expect(f?.estimate).toBe(true);
  });

  it("returns the other side when one is missing", () => {
    expect(foldTransfer(undefined, { kind: "app", sent: 3 })).toEqual({ kind: "app", sent: 3 });
    expect(foldTransfer({ kind: "app", sent: 3 }, undefined)).toEqual({ kind: "app", sent: 3 });
  });
});

describe("boundIntervals", () => {
  it("collapses exact duplicates and caps the rest, marking truncation", () => {
    const many = Array.from({ length: MAX_TRANSFER_INTERVALS + 5 }, (_, i) => ({
      end: `2026-01-01T00:00:${String(i).padStart(4, "0")}`,
      sent: 1,
      scope: "s",
    }));
    const r = boundIntervals([...many, many[0]]);
    expect(r.intervals).toHaveLength(MAX_TRANSFER_INTERVALS);
    expect(r.truncated).toBe(true);
  });

  it("does not mark truncation under the cap", () => {
    const r = boundIntervals([{ end: "a", sent: 1, scope: "s" }]);
    expect(r).toEqual({ intervals: [{ end: "a", sent: 1, scope: "s" }] });
  });
});

describe("byteCounter", () => {
  it("reads numbers and leaves Zeek's '-' and blanks unknown", () => {
    expect(byteCounter("4096")).toBe(4096);
    expect(byteCounter(0)).toBe(0);
    expect(byteCounter("-")).toBeUndefined();
    expect(byteCounter("")).toBeUndefined();
    expect(byteCounter(undefined)).toBeUndefined();
    expect(byteCounter("abc")).toBeUndefined();
    expect(byteCounter("-5")).toBeUndefined();
  });
});

describe("transferVolumeSchema", () => {
  it("rejects a string where a counter belongs", () => {
    expect(transferVolumeSchema.safeParse({ kind: "flow", sent: "10.0.0.1" }).success).toBe(false);
  });
});
