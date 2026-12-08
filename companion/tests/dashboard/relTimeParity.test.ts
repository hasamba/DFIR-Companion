import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// The relative-time rule lives in two copies (#3412): the mobile page's inline relTime() in
// public/mobile.html and the dashboard's ageAgo() in public/js/dashboard-time.js. They cannot share
// a file without putting the offline banner at risk, so this test holds them together instead. It
// fails when one copy changes its future tolerance, its rounding or its unreadable-value contract and
// the other does not. The wording differences listed below are mobile presentation choices; changing
// them has to be a deliberate edit to that table.

const mobileSrc = readFileSync(new URL("../../../public/mobile.html", import.meta.url), "utf8");
const dashSrc = readFileSync(new URL("../../../public/js/dashboard-time.js", import.meta.url), "utf8");
const NOW = Date.UTC(2026, 2, 1, 12, 0, 0);
const SEC = 1_000;
const MIN = 60 * SEC;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;

function loadMobile(): (v: unknown) => string {
  const start = mobileSrc.indexOf("    const MOBILE_FUTURE_TOLERANCE_MS");
  const end = mobileSrc.indexOf("    function lsGet(");
  expect(start).toBeGreaterThan(-1);
  expect(end).toBeGreaterThan(start);
  class FixedDate extends Date {
    constructor(...args: unknown[]) {
      if (args.length === 0) super(NOW);
      else super(...(args as [string]));
    }
    static now() {
      return NOW;
    }
  }
  const sandbox: Record<string, unknown> = { Date: FixedDate, Number, Math, isNaN };
  runInNewContext(mobileSrc.slice(start, end) + "\nthis.relTime = relTime;", sandbox);
  return sandbox.relTime as (v: unknown) => string;
}

type DashTime = { ageAgo: (v: unknown, absent?: string, now?: number) => string };
const { ageAgo } = loadDashboardModule<DashTime>("dashboard-time.js");
const mobile = loadMobile();
const dash = (v: unknown) => ageAgo(v, "unknown", NOW);
const at = (offsetMs: number) => new Date(NOW - offsetMs).toISOString();

// "No relative time" is "" on mobile (the caller falls back to the absolute time) and "unknown" on
// the dashboard. Same meaning, each page's own wording.
const mobileHasRel = (v: unknown) => mobile(v) !== "";
const dashHasRel = (v: unknown) => dash(v) !== "unknown";

function toleranceOf(src: string, name: string): number {
  const m = src.match(new RegExp(`const ${name} = ([\\d_]+);`));
  expect(m, `${name} not found`).not.toBeNull();
  return Number((m as RegExpMatchArray)[1].replace(/_/g, ""));
}

// Intentional wording differences: mobile says "just now" under a minute and keeps hours up to 47h.
// Every instant outside these windows must read identically on both pages.
const inDifferenceWindow = (ms: number) => ms < MIN || (ms >= DAY && ms < 2 * DAY);

describe("mobile relTime and dashboard ageAgo agree (#3412)", () => {
  it("use the same future tolerance", () => {
    const mobileTol = toleranceOf(mobileSrc, "MOBILE_FUTURE_TOLERANCE_MS");
    expect(toleranceOf(dashSrc, "AGE_FUTURE_TOLERANCE_MS")).toBe(mobileTol);
    for (const ahead of [0, 1, 4_999, 5_000, 5_001, 5_999, 6_000, 6_001, 10 * SEC, MIN, HOUR]) {
      const v = new Date(NOW + ahead).toISOString();
      expect(mobileHasRel(v), `+${ahead}ms`).toBe(dashHasRel(v));
    }
    expect(mobileHasRel(new Date(NOW + mobileTol).toISOString())).toBe(true);
    expect(mobile(new Date(NOW + mobileTol + 1).toISOString())).toBe("");
    expect(dash(new Date(NOW + mobileTol + 1).toISOString())).toBe("unknown");
  });

  it("give no relative time for the same unreadable values", () => {
    for (const v of ["garbage", "2026-13-45", "not a date", 12345, 0, {}, [], true, false]) {
      expect(mobile(v), JSON.stringify(v)).toBe("");
      expect(dash(v), JSON.stringify(v)).toBe("unknown");
    }
  });

  it.each([
    [MIN, "1m ago"],
    [90 * SEC, "1m ago"],
    [2 * MIN - 1, "1m ago"],
    [59 * MIN + 59 * SEC, "59m ago"],
    [HOUR, "1h ago"],
    [HOUR + 59 * MIN, "1h ago"],
    [2 * HOUR, "2h ago"],
    [23 * HOUR + 59 * MIN + 59 * SEC, "23h ago"],
    [2 * DAY, "2d ago"],
    [71 * HOUR + 59 * MIN, "2d ago"],
    [3 * DAY, "3d ago"],
    [10 * DAY, "10d ago"],
  ])("both round %i ms ago down to %j", (ms, text) => {
    expect(mobile(at(ms))).toBe(text);
    expect(dash(at(ms))).toBe(text);
  });

  it("read identically at every swept instant outside the intentional wording differences", () => {
    const instants = new Set<number>();
    for (let s = 0; s <= 130; s++) instants.add(s * SEC).add(s * SEC + 999);
    for (let m = 0; m <= 130; m++) instants.add(m * MIN + 30 * SEC).add(m * MIN + 59 * SEC + 999);
    for (let h = 0; h <= 80; h++) instants.add(h * HOUR + 30 * MIN).add(h * HOUR + 59 * MIN + 59 * SEC);
    for (let d = 2; d <= 40; d++) instants.add(d * DAY + 12 * HOUR).add(d * DAY + 23 * HOUR + 59 * MIN);
    for (const ms of instants) {
      if (inDifferenceWindow(ms)) continue;
      expect(mobile(at(ms)), `${ms}ms ago`).toBe(dash(at(ms)));
    }
  });

  // Intentional differences: mobile presentation choices, kept on purpose (#3401, #3403). An edit to
  // either page's units has to update this table.
  it.each([
    [0, "just now", "0s ago"],
    [30 * SEC, "just now", "30s ago"],
    [MIN - 1, "just now", "59s ago"],
    [DAY, "24h ago", "1d ago"],
    [30 * HOUR, "30h ago", "1d ago"],
    [47 * HOUR + 59 * MIN, "47h ago", "1d ago"],
  ])("intentionally differ at %i ms ago: mobile %j, dashboard %j", (ms, mobileText, dashText) => {
    expect(inDifferenceWindow(ms)).toBe(true);
    expect(mobile(at(ms))).toBe(mobileText);
    expect(dash(at(ms))).toBe(dashText);
  });
});
