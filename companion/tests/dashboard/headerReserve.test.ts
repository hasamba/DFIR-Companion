// The header height reserve (#3855).
//
// Connecting a case reveals more toolbar controls (lifecycle, second opinion, undo/redo), which
// can wrap the toolbar to a second row 1.5 to 2 s after the page appears and push the case content
// down. dashboard-toolbar-responsive.js remembers the header's settled height per window-width
// bucket and applies it as --header-reserve at init, so a reload at a width already used opens at
// its final height. The browser-level check is tests/e2e/workflows/layoutStability.spec.ts.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { dashboardStylesheet, loadDashboardModule } from "../helpers/dashboardModule.js";

interface Api {
  initResponsiveToolbar: () => void;
  innerWidth: number;
}

const BUCKET_1905 = "dfir.headerReserve.38";

function harness(opts: { width?: number; stored?: Record<string, string> } = {}) {
  const store = new Map<string, string>(Object.entries(opts.stored ?? {}));
  const rootVars = new Map<string, string>();
  // The header's natural height is the lowest child edge plus 10px bottom padding.
  let contentBottom = 25;
  const child = {
    getBoundingClientRect: () => ({ top: 10, bottom: contentBottom, width: 100, height: contentBottom - 10 }),
  };
  const hdr = {
    children: [child],
    getBoundingClientRect: () => ({ top: 0, bottom: 0, width: 1905, height: 0 }),
  };
  const tb = {
    classList: { add: () => {}, remove: () => {}, contains: () => false },
    querySelectorAll: () => [],
    scrollHeight: 30,
  };
  let resize: ((es: unknown[]) => void) | null = null;
  const sandbox = {
    innerWidth: opts.width ?? 1905,
    document: {
      getElementById: (id: string) => (id === "toolbarMain" ? tb : null),
      querySelector: (sel: string) => (sel === "header" ? hdr : null),
      documentElement: {
        style: {
          setProperty: (k: string, v: string) => rootVars.set(k, v),
          removeProperty: (k: string) => rootVars.delete(k),
        },
      },
    },
    localStorage: {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => store.set(k, v),
    },
    getComputedStyle: (el: unknown) =>
      el === hdr ? { paddingBottom: "10px", borderBottomWidth: "0px" } : { marginBottom: "0px" },
    requestAnimationFrame: (cb: () => void) => {
      cb();
      return 0;
    },
    setTimeout: (cb: () => void, ms: number) => globalThis.setTimeout(cb, ms),
    clearTimeout: (id: ReturnType<typeof setTimeout>) => globalThis.clearTimeout(id),
    ResizeObserver: class {
      constructor(cb: (es: unknown[]) => void) {
        resize = cb;
      }
      observe() {}
    },
  };
  const api = loadDashboardModule<Api>("dashboard-toolbar-responsive.js", [], sandbox);
  api.initResponsiveToolbar();
  return {
    store,
    reserve: () => rootVars.get("--header-reserve"),
    setContentBottom: (px: number) => (contentBottom = px),
    /** The header reports a resize; same width, so only the reserve reacts. */
    resized: (width = 1905) => {
      api.innerWidth = width; // the vm context is a copy of `sandbox`, so set it there
      resize?.([{ contentRect: { width } }]);
    },
  };
}

describe("header height reserve (#3855)", () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  it("applies the stored height for this width before the case connects", () => {
    const h = harness({ stored: { [BUCKET_1905]: "63" } });
    expect(h.reserve()).toBe("63px");
  });

  it("raises the reserve and the stored height when the header grows", () => {
    const h = harness();
    expect(h.reserve()).toBe("35px");
    h.setContentBottom(53); // the toolbar wraps to a second row
    h.resized();
    expect(h.reserve()).toBe("63px");
    expect(h.store.get(BUCKET_1905)).toBe("63");
  });

  it("never lowers the live reserve, and stores a lower settled height for the next load", () => {
    const h = harness({ stored: { [BUCKET_1905]: "90" } });
    h.resized();
    expect(h.reserve()).toBe("90px");
    vi.advanceTimersByTime(4_999);
    expect(h.store.get(BUCKET_1905)).toBe("90");
    vi.advanceTimersByTime(1);
    expect(h.store.get(BUCKET_1905)).toBe("35");
    expect(h.reserve(), "nothing moves upward mid-session").toBe("90px");
  });

  it("keys the reserve per width bucket", () => {
    const h = harness({ stored: { [BUCKET_1905]: "63", "dfir.headerReserve.29": "77" } });
    h.resized(1440);
    expect(h.reserve()).toBe("77px");
    expect(h.store.get(BUCKET_1905)).toBe("63");
  });

  it("ignores a stored value that is not a sane height", () => {
    const h = harness({ stored: { [BUCKET_1905]: "99999" } });
    expect(h.reserve()).toBe("35px");
  });

  it("sits on the header, never on the toolbar row whose scrollHeight decides icons-only", () => {
    const css = dashboardStylesheet();
    expect(css).toMatch(/header\s*\{[^}]*min-height:\s*var\(--header-reserve/);
    expect(css).not.toMatch(/\.toolbar-main\s*\{[^}]*--header-reserve/);
  });
});
