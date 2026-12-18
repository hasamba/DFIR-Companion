// The disk-space warning banner must not move the page when it appears (#3812).
//
// The banner is filled by its own fetch of /disk-stats after load. As an in-flow block between the
// header and <main>, a warning-level answer pushed all of <main> down by the banner height — a
// load-time layout shift on every reload of a host whose cases volume is filling. So it is a fixed
// strip at the bottom edge, the same as the pre-flight banner (#1827), and stacks on top of that
// one when both show. The page gets bottom padding of its height so the end stays reachable;
// padding at the end of the document moves nothing above it. The browser-level check is
// tests/e2e/workflows/layoutStability.spec.ts.
import { describe, expect, it } from "vitest";
import { dashboardStylesheet, loadDashboardModule } from "../helpers/dashboardModule.js";

interface Api {
  loadDiskStats: () => void;
  initDiskWarning: () => void;
}

interface FakeEl {
  hidden: boolean;
  className: string;
  textContent: string;
  offsetHeight: number;
  onclick?: () => void;
}

function el(): FakeEl {
  return { hidden: true, className: "", textContent: "", offsetHeight: 0 };
}

const warning = { level: "warning", totalBytes: 100e9, freeBytes: 12e9, usedPct: 88, perCase: [] };
const healthy = { level: "none", totalBytes: 100e9, freeBytes: 80e9, usedPct: 20, perCase: [] };

function harness(stats: unknown) {
  const banner = el();
  banner.offsetHeight = 33;
  const text = el();
  const dismiss = el();
  const rootVars = new Map<string, string>();
  const observed: FakeEl[] = [];
  let disconnected = 0;
  class FakeResizeObserver {
    constructor(private cb: () => void) {}
    observe(t: FakeEl) {
      observed.push(t);
      this.cb();
    }
    disconnect() {
      disconnected++;
    }
  }
  const byId: Record<string, FakeEl> = {
    diskWarnBanner: banner,
    diskWarnText: text,
    diskWarnDismiss: dismiss,
  };
  const api = loadDashboardModule<Api>("dashboard-disk-warning.js", [], {
    document: {
      getElementById: (id: string) => byId[id] ?? null,
      documentElement: {
        style: {
          setProperty: (k: string, v: string) => rootVars.set(k, v),
          removeProperty: (k: string) => rootVars.delete(k),
        },
      },
    },
    ResizeObserver: FakeResizeObserver,
    fetch: async () => ({ ok: true, json: async () => stats }),
  });
  return { api, banner, dismiss, rootVars, observed, disconnectedCount: () => disconnected };
}

const settle = () => new Promise((r) => setTimeout(r, 0));

function diskBannerRule(): string {
  const rule = dashboardStylesheet().match(/#diskWarnBanner\s*\{([^}]*)\}/);
  expect(rule, "no #diskWarnBanner rule").not.toBeNull();
  return rule![1].replace(/\s+/g, "");
}

describe("disk-space banner does not shift the page (#3812)", () => {
  it("the stylesheet takes the banner out of flow, above the pre-flight banner", () => {
    const decl = diskBannerRule();
    expect(decl).toContain("position:fixed");
    expect(decl).toContain("bottom:var(--preflight-banner-h,0px)");
  });

  it("the stylesheet sits the banner above the sticky filter bar and below modal overlays", () => {
    const z = Number(diskBannerRule().match(/z-index:(\d+)/)?.[1]);
    expect(z).toBeGreaterThan(20);
    expect(z).toBeLessThan(50);
  });

  it("the banner stops at the Watson rail and panel instead of running under them", () => {
    const css = dashboardStylesheet().replace(/\s+/g, "");
    expect(css).toContain("body.watson-rail-open#diskWarnBanner{right:36px;}");
    expect(css).toContain("body.watson-panel-open#diskWarnBanner{right:var(--watson-width,360px);}");
  });

  it("a warning-level report shows the banner and reserves its height at the page end", async () => {
    const h = harness(warning);
    h.api.initDiskWarning();
    h.api.loadDiskStats();
    await settle();
    await settle();
    expect(h.banner.hidden).toBe(false);
    expect(h.banner.className).toBe("dw-warning");
    expect(h.observed).toEqual([h.banner]);
    expect(h.rootVars.get("--disk-warn-banner-h")).toBe("33px");
  });

  it("dismissing the banner clears the reserved height", async () => {
    const h = harness(warning);
    h.api.initDiskWarning();
    h.api.loadDiskStats();
    await settle();
    await settle();
    h.dismiss.onclick!();
    expect(h.banner.hidden).toBe(true);
    expect(h.rootVars.has("--disk-warn-banner-h")).toBe(false);
    expect(h.disconnectedCount()).toBe(1);
  });

  it("a healthy disk shows nothing and reserves nothing", async () => {
    const h = harness(healthy);
    h.api.initDiskWarning();
    h.api.loadDiskStats();
    await settle();
    await settle();
    expect(h.banner.hidden).toBe(true);
    expect(h.rootVars.size).toBe(0);
    expect(h.observed).toHaveLength(0);
  });
});
