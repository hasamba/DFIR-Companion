import { describe, expect, it } from "vitest";
import { normalizeTimeOrEmpty, undatedTimeClause } from "../../src/analysis/undatedTime.js";

// #3783: a record time that is not a time leaves the event undated instead of becoming its time.

describe("normalizeTimeOrEmpty (#3783)", () => {
  it("empties free text that is not a time", () => {
    expect(normalizeTimeOrEmpty("yesterday-ish")).toBe("");
    expect(normalizeTimeOrEmpty("n/a")).toBe("");
  });

  it("keeps every time shape an export writes", () => {
    expect(normalizeTimeOrEmpty("2026-12-01T10:00:00.0000000Z")).toBe("2026-12-01T10:00:00.0000000Z");
    expect(normalizeTimeOrEmpty("2026-12-01T10:00:00+02:00")).toBe("2026-12-01T08:00:00.000Z");
    expect(normalizeTimeOrEmpty("2026-12-01 10:00:00")).toBe("2026-12-01T10:00:00Z");
    // Display-formatted portal times are kept as written (#3750), day-first ones included.
    expect(normalizeTimeOrEmpty("Jan 5, 2026 10:05:00 AM")).toBe("Jan 5, 2026 10:05:00 AM");
    expect(normalizeTimeOrEmpty("12/1/2026, 10:00:00.000 AM")).toBe("12/1/2026, 10:00:00.000 AM");
    expect(normalizeTimeOrEmpty("18/12/2026 13:40:43")).toBe("18/12/2026 13:40:43");
    expect(normalizeTimeOrEmpty("18.12.2026 13:40:43")).toBe("18.12.2026 13:40:43");
  });

  it("empties an ISO-shaped date that is not a real date, including the SQL zero date (#3844)", () => {
    expect(normalizeTimeOrEmpty("2026-13-45T10:00:00Z")).toBe("");
    expect(normalizeTimeOrEmpty("0000-00-00T00:00:00Z")).toBe("");
    expect(normalizeTimeOrEmpty("0000-00-00 00:00:00")).toBe("");
  });

  it("leaves an empty time empty", () => {
    expect(normalizeTimeOrEmpty("")).toBe("");
    expect(normalizeTimeOrEmpty("   ")).toBe("");
  });
});

describe("undatedTimeClause (#3783)", () => {
  it("names the count, or says nothing", () => {
    expect(undatedTimeClause(0)).toBe("");
    expect(undatedTimeClause(2)).toBe("2 record(s) with an unreadable time, kept undated");
  });
});
