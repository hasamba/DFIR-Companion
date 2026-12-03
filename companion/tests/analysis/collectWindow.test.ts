import { describe, it, expect } from "vitest";
import {
  cleanCollectWindow,
  formatUtcRange,
  missingWindowRanges,
  carriedWindow,
} from "../../src/analysis/collectWindow.js";

describe("cleanCollectWindow", () => {
  it("normalises a valid window to UTC ISO", () => {
    expect(cleanCollectWindow("2026-11-02T08:00:00Z", "2026-11-02T20:00:00+02:00")).toEqual({
      windowStart: "2026-11-02T08:00:00.000Z",
      windowEnd: "2026-11-02T18:00:00.000Z",
    });
  });
  it("reads a timestamp with no zone as UTC", () => {
    expect(cleanCollectWindow("2026-11-02 08:00", "2026-11-02T18:00")).toEqual({
      windowStart: "2026-11-02T08:00:00.000Z",
      windowEnd: "2026-11-02T18:00:00.000Z",
    });
  });
  it("drops a one-sided, reversed or unparseable window", () => {
    expect(cleanCollectWindow("2026-11-02T08:00:00Z", undefined)).toEqual({});
    expect(cleanCollectWindow("2026-11-02T18:00:00Z", "2026-11-02T08:00:00Z")).toEqual({});
    expect(cleanCollectWindow("yesterday", "2026-11-02T08:00:00Z")).toEqual({});
    expect(cleanCollectWindow("", "")).toEqual({});
  });
});

describe("formatUtcRange", () => {
  it("writes one date for a same-day range", () => {
    expect(formatUtcRange("2026-11-02T08:00:00.000Z", "2026-11-02T18:00:00.000Z")).toBe(
      "2026-11-02 08:00–18:00 UTC",
    );
  });
  it("writes both dates across midnight", () => {
    expect(formatUtcRange("2026-11-02T22:00:00.000Z", "2026-11-03T02:30:00.000Z")).toBe(
      "2026-11-02 22:00 – 2026-11-03 02:30 UTC",
    );
  });
});

describe("missingWindowRanges", () => {
  const W = { windowStart: "2026-11-02T08:00:00.000Z", windowEnd: "2026-11-02T18:00:00.000Z" };
  it("names the uncovered tail of an export that ends early", () => {
    const got = missingWindowRanges(W, [
      { seq: 5, timestamp: "2026-11-02T08:00:00Z" },
      { seq: 5, timestamp: "2026-11-02T12:00:00Z" },
      { seq: 5, timestamp: "2026-11-02T16:00:00Z" },
    ]);
    expect(got).toEqual([{ from: "2026-11-02T16:00:00.000Z", to: "2026-11-02T18:00:00.000Z" }]);
  });
  it("is empty when the evidence spans the whole window", () => {
    expect(
      missingWindowRanges(W, [
        { seq: 5, timestamp: "2026-11-02T07:59:00Z" },
        { seq: 5, timestamp: "2026-11-02T18:00:30Z" },
      ]),
    ).toEqual([]);
  });
  it("unions imports and names the gap between them", () => {
    const got = missingWindowRanges(W, [
      { seq: 5, timestamp: "2026-11-02T08:00:00Z" },
      { seq: 5, timestamp: "2026-11-02T12:00:00Z" },
      { seq: 6, timestamp: "2026-11-02T14:00:00Z" },
      { seq: 6, timestamp: "2026-11-02T18:00:00Z" },
    ]);
    expect(got).toEqual([{ from: "2026-11-02T12:00:00.000Z", to: "2026-11-02T14:00:00.000Z" }]);
  });
  it("treats the whole window as missing when no matching row has a usable time", () => {
    expect(missingWindowRanges(W, [{ seq: 5, timestamp: "" }])).toEqual([
      { from: W.windowStart, to: W.windowEnd },
    ]);
  });
  it("keeps a short gap (only sub-minute rounding is ignored)", () => {
    const got = missingWindowRanges(W, [
      { seq: 5, timestamp: "2026-11-02T08:00:00Z" },
      { seq: 5, timestamp: "2026-11-02T17:50:00Z" },
    ]);
    expect(got).toEqual([{ from: "2026-11-02T17:50:00.000Z", to: "2026-11-02T18:00:00.000Z" }]);
  });
});

describe("carriedWindow", () => {
  const prev = { windowStart: "2026-11-02T08:00:00.000Z", windowEnd: "2026-11-02T18:00:00.000Z" };
  it("keeps the original window when the re-emit has none", () => {
    expect(carriedWindow({}, prev)).toEqual(prev);
  });
  it("keeps the original window when the re-emit shrinks it", () => {
    expect(
      carriedWindow({ windowStart: "2026-11-02T08:00:00.000Z", windowEnd: "2026-11-02T16:00:00.000Z" }, prev),
    ).toEqual(prev);
  });
  it("takes a genuinely different period", () => {
    const next = { windowStart: "2026-11-03T08:00:00.000Z", windowEnd: "2026-11-03T18:00:00.000Z" };
    expect(carriedWindow(next, prev)).toEqual(next);
  });
  it("takes the new window when there was none", () => {
    const next = { windowStart: "2026-11-03T08:00:00.000Z", windowEnd: "2026-11-03T18:00:00.000Z" };
    expect(carriedWindow(next, undefined)).toEqual(next);
    expect(carriedWindow({}, undefined)).toEqual({});
  });
});
