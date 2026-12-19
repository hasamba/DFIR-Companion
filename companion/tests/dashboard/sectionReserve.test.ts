// The section height reserve (#3917).
//
// In the Analyst view a reload painted the sections, then grew them one by one as the case's reads
// answered (and shrank the cockpit's viewport-tall loading placeholder, #1791), so everything under
// them moved several seconds after the page appeared: CLS 0.24-0.40. dashboard-section-reserve.js
// remembers each section's settled height per case and window-width bucket and holds it as the
// section's min-height on the next reload, until the section's own content reaches it, the
// sections go quiet, or the analyst clicks. Measured in headless Chrome at 1905x2400 on a 7-event
// case: 0.345 before, 0.026 after, with every section the same height once loaded.
import { readFileSync } from "node:fs";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { dashboardStylesheet, loadDashboardModule } from "../helpers/dashboardModule.js";

interface Api {
  initSectionReserve: (caseId: string) => void;
}

const STORE = "dfir.sectionReserve";
const KEY_1905 = "c1|38";
const QUIET_MS = 4000;

interface FakeSection {
  id: string;
  natural: number;
  collapsed: boolean;
  vars: Map<string, string>;
  attrs: Set<string>;
}

function harness(opts: { stored?: unknown; sections?: Array<[string, number]> } = {}) {
  const store = new Map<string, string>();
  // The case-open panel strip: active and short of 100% while panel reads are still answering.
  const strip = { active: false, width: "0%" };
  const bar = {
    classList: { contains: (c: string) => c === "ppb-active" && strip.active },
    style: { getPropertyValue: (k: string) => (k === "--ppb-w" ? strip.width : "") },
  };
  if (opts.stored !== undefined) store.set(STORE, JSON.stringify(opts.stored));
  const listeners = new Map<string, () => void>();
  let resize: (() => void) | null = null;
  const secs: FakeSection[] = (
    opts.sections ?? [
      ["sec-a", 100],
      ["sec-b", 200],
    ]
  ).map(([id, natural]) => ({
    id,
    natural,
    collapsed: false,
    vars: new Map(),
    attrs: new Set(),
  }));
  const reserved = (s: FakeSection) =>
    s.attrs.has("data-height-reserved") ? parseFloat(s.vars.get("--section-reserve") ?? "0") : 0;
  // A section's border box: its content, or the reserve while that is taller (and it is open).
  const els = secs.map((s) => {
    const child = {
      getBoundingClientRect: () => ({ top: 0, bottom: s.natural, width: 100, height: s.natural }),
    };
    return {
      id: s.id,
      children: [child],
      classList: { contains: (c: string) => c === "collapsed" && s.collapsed },
      style: {
        setProperty: (k: string, v: string) => s.vars.set(k, v),
        removeProperty: (k: string) => s.vars.delete(k),
      },
      setAttribute: (k: string) => s.attrs.add(k),
      removeAttribute: (k: string) => s.attrs.delete(k),
      getBoundingClientRect: () => {
        const h = s.collapsed ? 30 : Math.max(s.natural, reserved(s));
        return { top: 0, bottom: h, width: s.natural ? 100 : 0, height: h };
      },
    };
  });
  const sandbox = {
    innerWidth: 1905,
    document: {
      querySelectorAll: (sel: string) => (sel === "main > section[id]" ? els : []),
      getElementById: (id: string) => (id === "panelProgressBar" ? bar : null),
    },
    localStorage: {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => store.set(k, v),
    },
    getComputedStyle: () => ({ marginBottom: "0px", paddingBottom: "0px", borderBottomWidth: "0px" }),
    requestAnimationFrame: (cb: () => void) => {
      cb();
      return 0;
    },
    setTimeout: (cb: () => void, ms: number) => globalThis.setTimeout(cb, ms),
    clearTimeout: (id: ReturnType<typeof setTimeout>) => globalThis.clearTimeout(id),
    addEventListener: (type: string, cb: () => void) => listeners.set(type, cb),
    removeEventListener: (type: string) => listeners.delete(type),
    ResizeObserver: class {
      constructor(cb: () => void) {
        resize = cb;
      }
      observe() {}
    },
  };
  const api = loadDashboardModule<Api>("dashboard-section-reserve.js", [], sandbox);
  const sec = (id: string) => secs.find((s) => s.id === id)!;
  return {
    api,
    sec,
    reserve: (id: string) =>
      sec(id).attrs.has("data-height-reserved") ? sec(id).vars.get("--section-reserve") : undefined,
    stored: () => JSON.parse(store.get(STORE) ?? "{}") as Record<string, Record<string, number>>,
    /** A section's content settles at a new height, and the observer reports it. */
    grow: (id: string, px: number) => {
      sec(id).natural = px;
      resize?.();
    },
    input: (type = "pointerdown") => listeners.get(type)?.(),
    strip,
  };
}

describe("section height reserve (#3917)", () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  it("holds each section at the height stored for this case and width before its data arrives", () => {
    const h = harness({
      stored: { [KEY_1905]: { "sec-a": 600, "sec-b": 450 } },
      sections: [
        ["sec-a", 40],
        ["sec-b", 40],
      ],
    });
    h.api.initSectionReserve("c1");
    expect(h.reserve("sec-a")).toBe("600px");
    expect(h.reserve("sec-b")).toBe("450px");
  });

  it("holds nothing for another case or another window width", () => {
    const h = harness({ stored: { "c2|38": { "sec-a": 600 }, "c1|29": { "sec-a": 600 } } });
    h.api.initSectionReserve("c1");
    expect(h.reserve("sec-a")).toBeUndefined();
  });

  it("lets a section go as soon as its content is as tall as the reserve", () => {
    const h = harness({
      stored: { [KEY_1905]: { "sec-a": 600, "sec-b": 450 } },
      sections: [
        ["sec-a", 40],
        ["sec-b", 40],
      ],
    });
    h.api.initSectionReserve("c1");
    h.grow("sec-a", 600);
    expect(h.reserve("sec-a"), "content reached the reserve").toBeUndefined();
    expect(h.reserve("sec-b"), "still loading").toBe("450px");
  });

  it("lets every section go once they are quiet, and stores the settled heights for the next load", () => {
    const h = harness({
      stored: { [KEY_1905]: { "sec-a": 600, "sec-b": 450 } },
      sections: [
        ["sec-a", 40],
        ["sec-b", 40],
      ],
    });
    h.api.initSectionReserve("c1");
    h.grow("sec-b", 300); // the case got smaller since the last load
    vi.advanceTimersByTime(QUIET_MS - 1);
    expect(h.reserve("sec-b")).toBe("450px");
    vi.advanceTimersByTime(1);
    expect(h.reserve("sec-a")).toBeUndefined();
    expect(h.reserve("sec-b")).toBeUndefined();
    expect(h.stored()[KEY_1905]).toEqual({ "sec-a": 40, "sec-b": 300 });
  });

  it("keeps holding through a quiet pause while the case-open panel reads are still answering", () => {
    const h = harness({ stored: { [KEY_1905]: { "sec-a": 600 } }, sections: [["sec-a", 40]] });
    h.strip.active = true;
    h.strip.width = "62.5%";
    h.api.initSectionReserve("c1");
    vi.advanceTimersByTime(QUIET_MS * 3);
    expect(h.reserve("sec-a"), "a slow read, not the end of the load").toBe("600px");
    expect(h.stored()[KEY_1905], "nothing half-loaded is stored").toEqual({ "sec-a": 600 });
    h.strip.width = "100.0%";
    vi.advanceTimersByTime(QUIET_MS);
    expect(h.reserve("sec-a")).toBeUndefined();
  });

  it("lets go at HOLD_MAX_MS even if the panel reads never finish", () => {
    const h = harness({ stored: { [KEY_1905]: { "sec-a": 600 } }, sections: [["sec-a", 40]] });
    h.strip.active = true;
    h.api.initSectionReserve("c1");
    vi.advanceTimersByTime(29_999);
    expect(h.reserve("sec-a")).toBe("600px");
    vi.advanceTimersByTime(1);
    expect(h.reserve("sec-a")).toBeUndefined();
  });

  it("keeps the reserves through the analyst's first click, and stores nothing after it", () => {
    const h = harness({
      stored: { [KEY_1905]: { "sec-a": 600 } },
      sections: [
        ["sec-a", 40],
        ["sec-b", 40],
      ],
    });
    h.api.initSectionReserve("c1");
    h.input("pointerdown");
    expect(h.reserve("sec-a"), "letting go would move the page under the pointer").toBe("600px");
    h.grow("sec-b", 900); // a row the analyst expanded
    vi.advanceTimersByTime(QUIET_MS);
    expect(h.stored()[KEY_1905]).toEqual({ "sec-a": 600 });
  });

  it("lets go of a section the analyst collapses", () => {
    const h = harness({ stored: { [KEY_1905]: { "sec-a": 600 } }, sections: [["sec-a", 40]] });
    h.api.initSectionReserve("c1");
    h.sec("sec-a").collapsed = true;
    h.grow("sec-a", 40);
    expect(h.reserve("sec-a")).toBeUndefined();
  });

  it("keeps the stored height of a section hidden in this view, and skips a collapsed one", () => {
    const h = harness({
      stored: { [KEY_1905]: { "sec-a": 500, "sec-b": 250 } },
      sections: [
        ["sec-a", 0],
        ["sec-b", 40],
      ],
    });
    h.sec("sec-b").collapsed = true;
    h.api.initSectionReserve("c1");
    vi.advanceTimersByTime(QUIET_MS);
    expect(h.stored()[KEY_1905]).toEqual({ "sec-a": 500, "sec-b": 250 });
  });

  it("ignores stored values that are not sane heights, and a damaged store", () => {
    const h = harness({ stored: { [KEY_1905]: { "sec-a": 99999, "sec-b": "x" } } });
    h.api.initSectionReserve("c1");
    expect(h.reserve("sec-a")).toBeUndefined();
    expect(h.reserve("sec-b")).toBeUndefined();
    const broken = harness({ stored: [1, 2] });
    expect(() => broken.api.initSectionReserve("c1")).not.toThrow();
  });

  it("keeps at most 20 case entries, dropping the oldest", () => {
    const old: Record<string, Record<string, number>> = {};
    for (let i = 0; i < 20; i++) old[`old${i}|38`] = { "sec-a": 100 };
    const h = harness({ stored: old });
    h.api.initSectionReserve("c1");
    vi.advanceTimersByTime(QUIET_MS);
    const keys = Object.keys(h.stored());
    expect(keys).toHaveLength(20);
    expect(keys).not.toContain("old0|38");
    expect(keys[keys.length - 1]).toBe(KEY_1905);
  });

  it("runs once per page load, for the case the URL opens", () => {
    const h = harness({ stored: { [KEY_1905]: { "sec-a": 600 }, "c2|38": { "sec-b": 700 } } });
    h.api.initSectionReserve("c1");
    h.api.initSectionReserve("c2");
    expect(h.reserve("sec-b")).toBeUndefined();
  });

  it("applies the reserve only to open sections, as a border-box height, in place of the cockpit placeholder", () => {
    const css = dashboardStylesheet();
    expect(css).toMatch(
      /main > section\[data-height-reserved\]:not\(\.collapsed\)\s*\{[^}]*box-sizing:\s*border-box;[^}]*min-height:\s*var\(--section-reserve/,
    );
    expect(css).toMatch(/section\[data-height-reserved\] \.now-state\.now-loading\s*\{\s*min-height:\s*0/);
  });

  it("is started by the URL case restore, in the same task as the connect", () => {
    const src = readFileSync(
      new URL("../../../public/js/dashboard-case-connect.js", import.meta.url),
      "utf8",
    );
    const restore = src.slice(
      src.indexOf("function restoreCaseFromUrl"),
      src.indexOf("function initCaseConnect"),
    );
    expect(restore).toMatch(/initSectionReserve\(fromUrl\)/);
  });
});
