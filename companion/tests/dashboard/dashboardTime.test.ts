import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { TimeApi } from "./dashboardApi.js";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// public/js/dashboard-time.js — every relative-time and duration formatter the dashboard had (#415).
//
// None of this code had ever been reachable from a test until #415 pinned the six age formatters,
// side by side, disagreeing. #3393 made them agree; the table below is that one rule.

const {
  lgAgo,
  veloClientsAge,
  veloMonAge,
  relTime,
  activityTimeAgo,
  cockpitAge,
  isoToUtcInput,
  utcInputToIso,
  fmtTime,
  fmtDateTime,
  mcpJobDuration,
  skewOffsetLabel,
} = loadDashboardModule<TimeApi>("dashboard-time.js");

const NOW = Date.parse("2026-03-01T12:00:00.000Z");
const ago = (ms: number) => new Date(NOW - ms).toISOString();

beforeEach(() => {
  vi.useFakeTimers();
  vi.setSystemTime(NOW);
});
afterEach(() => vi.useRealTimers());

// ONE RULE FOR ALL SIX (#3393). They were moved verbatim in #415 and disagreed on rounding, units,
// a 48-hour fallback and bad input — three rendered "just now" for a timestamp they could not read,
// which made missing data look like fresh evidence. Now every one goes through ageAgo: round DOWN
// (a time never looks more recent than it is), "unknown" for an unreadable or future timestamp, and
// only a genuinely ABSENT value keeps the panel's own wording.
describe("the six relative-time formatters agree (#3393)", () => {
  const FNS = { lgAgo, veloClientsAge, veloMonAge, relTime, activityTimeAgo, cockpitAge };
  const ALL = Object.values(FNS);

  it.each([
    [30_000, "30s ago"],
    [59_999, "59s ago"],
    [60_000, "1m ago"],
    [90_000, "1m ago"],
    [59 * 60_000 + 59_000, "59m ago"],
    [3_600_000, "1h ago"],
    [3 * 3_600_000, "3h ago"],
    [24 * 3_600_000 - 1, "23h ago"],
    [24 * 3_600_000, "1d ago"],
    [49 * 3_600_000, "2d ago"],
  ])("renders %i ms ago as %j in every panel", (ms, text) => {
    for (const fn of ALL) expect(fn(ago(ms))).toBe(text);
  });

  it("reads an unparseable or non-string timestamp as unknown, never as just now", () => {
    for (const fn of ALL) {
      expect(fn("nonsense")).toBe("unknown");
      expect(fn(12345 as unknown as string)).toBe("unknown");
    }
  });

  it("reads a future timestamp as unknown, beyond a few seconds of clock skew", () => {
    for (const fn of ALL) {
      expect(fn(new Date(NOW + 10_000).toISOString())).toBe("unknown");
      expect(fn(new Date(NOW + 10 * 60_000).toISOString())).toBe("unknown");
      expect(fn(new Date(NOW + 4_000).toISOString())).toBe("0s ago");
      expect(fn(new Date(NOW).toISOString())).toBe("0s ago");
    }
  });

  // A genuinely ABSENT value keeps each panel's own wording. activityTimeAgo keeps "—" (#458): both
  // its call sites render into a muted table column with the raw timestamp in a tooltip, where
  // "never" would claim the activity did not happen. cockpitAge keeps "" because its callers hide
  // the age when it is empty.
  it.each([
    ["lgAgo", "unknown"],
    ["veloClientsAge", "never refreshed"],
    ["veloMonAge", "never"],
    ["relTime", "never"],
    ["activityTimeAgo", "—"],
    ["cockpitAge", ""],
  ])("%s renders an absent value as %j", (name, label) => {
    const fn = FNS[name as keyof typeof FNS];
    for (const missing of [null, undefined, ""]) expect(fn(missing)).toBe(label);
  });

  it("never renders a missing timestamp as decades ago (#458)", () => {
    for (const fn of ALL) expect(fn(null)).not.toMatch(/d ago$/);
  });
});

// The datetime-local round trip. The picked wall-clock IS UTC — that is the whole contract, and it
// is the sort of thing that reads as a bug to anyone who assumes local time.
describe("isoToUtcInput / utcInputToIso", () => {
  it("renders an ISO instant as the UTC wall clock a datetime-local input wants", () => {
    expect(isoToUtcInput("2026-03-01T12:34:56.000Z")).toBe("2026-03-01T12:34");
    expect(isoToUtcInput("2026-01-02T03:04:05Z")).toBe("2026-01-02T03:04");
  });

  it("reads the picked wall clock back as UTC, not local", () => {
    expect(utcInputToIso("2026-03-01T12:34")).toBe("2026-03-01T12:34:00.000Z");
    expect(utcInputToIso("2026-03-01T12:34:56")).toBe("2026-03-01T12:34:56.000Z");
  });

  it("round-trips to the minute", () => {
    expect(utcInputToIso(isoToUtcInput("2026-03-01T12:34:56.789Z"))).toBe("2026-03-01T12:34:00.000Z");
  });

  it("returns the empty string / null rather than throwing on junk", () => {
    expect(isoToUtcInput("")).toBe("");
    expect(isoToUtcInput("nope")).toBe("");
    expect(utcInputToIso("")).toBeNull();
    expect(utcInputToIso("nope")).toBeNull();
  });
});

describe("mcpJobDuration", () => {
  it.each([
    [0, "0s"],
    [999, "0s"],
    [59_000, "59s"],
    [60_000, "1m 0s"],
    [3_599_000, "59m 59s"],
    [3_600_000, "1h 0m"],
    [3_725_000, "1h 2m"],
  ])("%ims -> %s", (ms, expected) => expect(mcpJobDuration(ms)).toBe(expected));

  it("floors a negative duration to zero instead of rendering a minus sign", () => {
    expect(mcpJobDuration(-5_000)).toBe("0s");
  });
});

// Clock skew is signed on purpose: which direction the endpoint's clock is wrong matters as much
// as by how much, so unlike the durations above this one keeps the sign.
describe("skewOffsetLabel", () => {
  it.each([
    [0, "0s"],
    [250, "250ms"],
    [-250, "-250ms"],
    [1_000, "1s"],
    [1_500, "1.5s"],
    [-89_000, "-89s"],
    [90_000, "1.5m"],
    [-125_000, "-2.1m"],
    [5_400_000, "1.50h"],
  ])("%ims -> %s", (ms, expected) => expect(skewOffsetLabel(ms)).toBe(expected));
});

describe("fmtTime", () => {
  it("renders the locale time for a valid instant", () => {
    expect(fmtTime("2026-03-01T12:00:00Z")).toBe(new Date("2026-03-01T12:00:00Z").toLocaleTimeString());
  });

  // `new Date("nope").toLocaleTimeString()` returns "Invalid Date" rather than throwing, so the
  // catch never fires and the input is not echoed back. Recorded because the code reads as though
  // it would be.
  it("returns Invalid Date, not the input, for junk", () => {
    expect(fmtTime("nope")).toBe("Invalid Date");
  });
});

describe("fmtDateTime (#1168)", () => {
  it("renders the locale date AND time for a valid instant, unlike fmtTime", () => {
    expect(fmtDateTime("2026-03-01T12:00:00Z")).toBe(new Date("2026-03-01T12:00:00Z").toLocaleString());
  });

  it("differs from fmtTime by including the date portion", () => {
    const iso = "2026-03-01T12:00:00Z";
    expect(fmtDateTime(iso)).not.toBe(fmtTime(iso));
  });

  it("returns Invalid Date, not the input, for junk", () => {
    expect(fmtDateTime("nope")).toBe("Invalid Date");
  });
});
