import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";

// The mobile page's own "how long ago" and the offline banner built from it (#3401). It follows the
// dashboard's rule (#3393): round down, and treat an unreadable or future timestamp as having no
// relative time, so missing data never reads as fresh.

const mobile = readFileSync(new URL("../../../public/mobile.html", import.meta.url), "utf8");
const NOW = Date.UTC(2026, 2, 1, 12, 0, 0);

type Api = { relTime: (v: unknown) => string; offlineBannerText: (at: unknown) => string };

function load(): Api {
  const start = mobile.indexOf("    const MOBILE_FUTURE_TOLERANCE_MS");
  const end = mobile.indexOf("    function lsGet(");
  expect(start).toBeGreaterThan(-1);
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
  runInNewContext(
    mobile.slice(start, end) + "\nthis.relTime = relTime; this.offlineBannerText = offlineBannerText;",
    sandbox,
  );
  return sandbox as unknown as Api;
}

const { relTime, offlineBannerText } = load();
const ago = (ms: number) => new Date(NOW - ms).toISOString();

describe("mobile relTime (#3401)", () => {
  it.each([
    [30_000, "just now"],
    [59_999, "just now"],
    [90_000, "1m ago"],
    [89 * 60_000, "1h ago"],
    [47 * 3_600_000 + 59 * 60_000, "47h ago"],
    [48 * 3_600_000, "2d ago"],
    [71 * 3_600_000, "2d ago"],
  ])("rounds %i ms ago down to %j", (ms, text) => {
    expect(relTime(ago(ms))).toBe(text);
  });

  it("has no relative time for a future timestamp beyond 5 seconds of clock skew", () => {
    expect(relTime(new Date(NOW + 5_001).toISOString())).toBe("");
    expect(relTime(new Date(NOW + 10 * 60_000).toISOString())).toBe("");
    expect(relTime(new Date(NOW + 5_000).toISOString())).toBe("just now");
  });

  it("has no relative time for an unreadable or non-text value", () => {
    for (const v of ["nonsense", "", null, undefined, 0, false, 12345]) expect(relTime(v)).toBe("");
  });
});

describe("mobile offline banner (#3401)", () => {
  it("names how old the cached copy is when its time is readable", () => {
    expect(offlineBannerText(NOW - 5 * 60_000)).toBe("Offline — showing cached data from 5m ago.");
  });

  it("falls back to a plain banner, without throwing, for a missing, corrupt or future time", () => {
    for (const at of [undefined, null, Number.NaN, "x", 8.64e15 + 1, NOW + 10 * 60_000]) {
      expect(() => offlineBannerText(at)).not.toThrow();
      expect(offlineBannerText(at)).toBe("Offline — showing cached data.");
    }
  });

  it("is what the offline path of loadCase renders", () => {
    const caseFn = mobile.slice(
      mobile.indexOf("    async function loadCase(id)"),
      mobile.indexOf("    function footer()"),
    );
    expect(caseFn).toContain('banner("offline", offlineBannerText(cached.at))');
    expect(caseFn).not.toContain("relTime(new Date(cached.at)");
  });
});
