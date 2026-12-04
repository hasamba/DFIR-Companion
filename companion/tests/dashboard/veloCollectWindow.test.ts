import { describe, expect, it } from "vitest";
import type { VeloCollectApi } from "./dashboardApi.js";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// #3312: "Collect on HOST" for a collect request with a UTC window. The button carries the window, the
// analyst sees it prefilled and can keep, widen or clear it, and a launch the server cannot bound is
// never made without the analyst agreeing first.

const document = { getElementById: () => null, querySelectorAll: () => [] as unknown[] };
const api = loadDashboardModule<VeloCollectApi>(
  "dashboard-velo-collect.js",
  ["dashboard-escape.js", "dashboard-velo-case.js", "dashboard-velo-os.js"],
  { document, activeCaseId: null, veloEnabled: true },
);

const START = "2026-11-02T08:00:15.250Z";
const END = "2026-11-02T18:00:45.000Z";

describe("Collect on HOST carries the request's window (#3312)", () => {
  it("adds the window to the button only when the request has both bounds", () => {
    const attrs = api.veloCollectWindowAttrs({ windowStart: START, windowEnd: END });
    expect(attrs).toContain(`data-window-start="${START}"`);
    expect(attrs).toContain(`data-window-end="${END}"`);
    expect(api.veloCollectWindowAttrs({ windowStart: START })).toBe("");
    expect(api.veloCollectWindowAttrs(null)).toBe("");
  });

  it("escapes the window values in the attribute", () => {
    expect(api.veloCollectWindowAttrs({ windowStart: '"><x', windowEnd: END })).not.toContain('"><x');
  });

  it("round-trips the exact instants when the analyst accepts the prefilled window", () => {
    const parsed = api.veloParseCollectWindow(api.veloCollectWindowPrefill(START, END));
    expect(parsed.timeScope).toEqual({ start: START, end: END });
  });

  it("reads an edited, wider window (cross-midnight, zone-less = UTC)", () => {
    const parsed = api.veloParseCollectWindow("2026-11-01 22:00 / 2026-11-03T02:00Z");
    expect(parsed.timeScope).toEqual({ start: "2026-11-01T22:00:00.000Z", end: "2026-11-03T02:00:00.000Z" });
  });

  it("treats a cleared field as 'collect without a time filter'", () => {
    expect(api.veloParseCollectWindow("   ").timeScope).toBeNull();
  });

  it("rejects an end before the start, a missing bound and an unreadable date", () => {
    expect(api.veloParseCollectWindow(`${END} / ${START}`).error).toMatch(/before/i);
    expect(api.veloParseCollectWindow(START).error).toBeTruthy();
    expect(api.veloParseCollectWindow("yesterday / today").error).toBeTruthy();
  });

  it("rejects shorthand and nonexistent dates instead of letting the engine guess (no silent widening)", () => {
    expect(api.veloParseCollectWindow(`8 / ${END}`).error).toBeTruthy();
    expect(api.veloParseCollectWindow("2026-11-31T08:00Z / 2026-12-02T08:00Z").error).toBeTruthy();
  });

  it("asks before a one-bound launch and resends with the partial scope accepted", () => {
    const ts = { start: START, end: END };
    const f = api.veloCollectFallback(
      {
        error: "Windows.X takes only one time bound",
        fallback: "partial",
        label: "until 2026-11-02 18:00:45 UTC",
        effective: { end: END },
      },
      ts,
    );
    expect(f?.question).toMatch(/until 2026-11-02 18:00:45 UTC/);
    expect(f?.body).toEqual({ timeScope: ts, acceptScope: { end: END } });
  });

  it("asks before an unbounded launch and resends without the window", () => {
    const f = api.veloCollectFallback(
      { error: "Windows.X takes no time range", fallback: "full" },
      { start: START, end: END },
    );
    expect(f?.question).toMatch(/without a time filter/i);
    expect(f?.body).toEqual({});
  });

  it("has no fallback for an ordinary error", () => {
    expect(api.veloCollectFallback({ error: "boom" }, null)).toBeNull();
  });

  it("names the window the launch was bounded by, and says so when it was not", () => {
    expect(
      api.veloCollectDoneText({ artifact: "A", window: { label: "2026-11-02 08:00–18:00 UTC" } }, true),
    ).toBe("✓ A launched for 2026-11-02 08:00–18:00 UTC");
    expect(api.veloCollectDoneText({ artifact: "A" }, true)).toBe("✓ A launched without a time filter");
    expect(api.veloCollectDoneText({ artifact: "A" }, false)).toBe("✓ A launched");
  });
});
