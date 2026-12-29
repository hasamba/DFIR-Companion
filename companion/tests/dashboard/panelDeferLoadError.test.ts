import { describe, expect, it } from "vitest";
import { drainAll, fakePage, type FakeEl, type Pending } from "../helpers/caseSwitchPage.js";
import { dashboardStylesheet, loadDashboardModule } from "../helpers/dashboardModule.js";

// #3642 review: the REAL section mask (js/dashboard-panel-defer.js) and the REAL load-error line
// (js/dashboard-load-error.js) together. After a deferred panel has painted case A, a case switch
// masks its section ("Loading this case's data…"). When case B's read then fails, the loader blanks
// A's rows and shows its own "Could not load … Retry" line — but the mask used to stay up as "could
// not be loaded … retries on the next update", and the mask's CSS hides every child of the section
// but the header, the panel's own line and Retry included. The analyst could not reach Retry.
//
// Now a panel that has retired the previous case's data and shows its own line lifts the mask, so
// there is one message per panel and its Retry works. A panel that shows no line (no helper), or a
// section whose other panel still holds the previous case's drawing, keeps the mask as before.

type Fn = (...a: unknown[]) => unknown;
type Api = Record<string, Fn> & {
  DfirPanelDefer: {
    eagerOnly(entries: [string, () => void][]): [string, () => void][];
    reset(caseId: string | null): void;
    flushRevealed(): void;
  };
};
type Page = ReturnType<typeof fakePage>;

const HOSTILE = { error: "<img src=x onerror=alert(1)>" };
const ESC = ["dashboard-escape.js", "dashboard-text.js", "dashboard-values.js", "dashboard-time.js"];
const HELPER = "dashboard-load-error.js";

interface Panel {
  part: string;
  key: string;
  sec: string;
  file: string;
  load: string;
  url: string;
  err: string;
  rows: string;
  good: (tag: string) => unknown;
  extra?: (p: Page) => Record<string, unknown>;
}

const PANELS: Panel[] = [
  {
    part: "A",
    key: "beacons",
    sec: "sec-beacons",
    file: "dashboard-derived-panels.js",
    load: "loadBeacons",
    url: "/beacon-candidates",
    err: "beaconsLoadErr",
    rows: "beacons",
    good: (tag) => [
      {
        id: "beacon-1",
        source: `WKS-SYNTH-${tag}`,
        destIp: "198.51.100.7",
        destPort: 443,
        eventCount: 6,
        intervalSeconds: 60,
        jitterSeconds: 0,
        jitterPct: 0,
        firstSeen: "2026-05-20T00:00:00Z",
        lastSeen: "2026-05-20T00:05:00Z",
        severity: "High",
        severityReason: "public-rare",
        external: true,
        hostCount: 1,
      },
    ],
    extra: () => ({ KC_SEV_COLOR: { High: "red" }, veloEnabled: false, attackUrl: () => null }),
  },
  {
    part: "B",
    key: "hostRanking",
    sec: "sec-hostranking",
    file: "dashboard-host-ranking.js",
    load: "loadHostRanking",
    url: "/host-ranking",
    err: "hostRankingLoadErr",
    rows: "hostRanking",
    good: (tag) => ({
      ranks: [{ type: "host", name: `WKS-SYNTH-${tag}`, score: 9, critical: 1, eventIds: [], iocIds: [] }],
      suggestedWindow: { start: null, end: null },
      topHosts: [],
    }),
    extra: () => ({ DfirState: { lastFt: () => [] }, _hasActiveFilter: () => false, KC_SEV_COLOR: {} }),
  },
  {
    part: "C",
    key: "geoMap",
    sec: "sec-geomap",
    file: "dashboard-geo.js",
    load: "loadGeoMap",
    url: "/geo-map",
    err: "geoMapLoadErr",
    rows: "geoStats",
    good: (tag) => ({
      markers: [
        {
          ip: "203.0.113.5",
          lat: 1,
          lon: 2,
          city: `City-SYNTH-${tag}`,
          country: "Synthland",
          severity: "High",
          color: "red",
          eventCount: 3,
          sources: [],
        },
      ],
      stats: { resolved: 1, totalIps: 1, external: 1, internal: 0, distinctCountries: 1, distinctAsns: 1 },
      countries: [],
      flows: [],
    }),
    extra: (p) => {
      (p.el("geoSrcFilter") as unknown as { options: unknown[] }).options = [];
      return {};
    },
  },
  {
    part: "D",
    key: "activityLog",
    sec: "sec-activity",
    file: "dashboard-activity-log.js",
    load: "loadActivityLog",
    url: "/activity-log",
    err: "activityLogLoadErr",
    rows: "activityLogPanel",
    good: (tag) => [
      { timestamp: "2026-01-01T00:00:00Z", category: "import", actor: "analyst", detail: `SYNTH-${tag}` },
    ],
  },
];

// The mask's message element, created by the defer module after the section's <h2>.
function msgEl(tag: string) {
  const el = {
    tagName: tag.toUpperCase(),
    className: "",
    textContent: "",
    parent: null as FakeEl | null,
    setAttribute: () => {},
    classList: { contains: (c: string) => el.className.split(/\s+/).includes(c) },
    remove: () => {
      const kids = el.parent?.children;
      if (kids && kids.includes(el)) kids.splice(kids.indexOf(el), 1);
    },
  };
  return el;
}
// A section the way the page draws it: <h2> first, then the panel body.
function withHeader(sec: FakeEl) {
  const h2 = {
    tagName: "H2",
    insertAdjacentElement: (_where: string, m: ReturnType<typeof msgEl>) => {
      m.parent = sec;
      sec.children.splice(1, 0, m);
    },
  };
  sec.children = [h2, { tagName: "DIV" }];
}

function setup(panel: Panel, opts: { helper?: boolean; extraGlobals?: Record<string, unknown> } = {}) {
  const p = fakePage("CASE-A");
  for (const id of [panel.sec, "sec-d3fend"]) withHeader(p.el(id));
  const doc = p.globals.document as Record<string, unknown>;
  const globals: Record<string, unknown> = {
    ...p.globals,
    document: { ...doc, createElement: (tag: string) => msgEl(tag) },
    ...(panel.extra ? panel.extra(p) : {}),
    ...(opts.extraGlobals ?? {}),
  };
  delete globals.DfirPanelDefer; // the real one, preloaded below
  const preload = [...ESC, ...(opts.helper === false ? [] : [HELPER]), "dashboard-panel-defer.js"];
  const api = loadDashboardModule<Api>(panel.file, preload, globals);
  const d = api.DfirPanelDefer;
  // proceedConnect: #caseId changes, the deferrals reset, then the case-open fan-out runs.
  const open = (caseId: string, entries: [string, () => void][]) => {
    p.switchCase(caseId, api);
    d.reset(caseId);
    for (const [, run] of d.eagerOnly(entries)) run();
  };
  const fanOut = (caseId: string): [string, () => void][] => [[panel.key, () => api[panel.load](caseId)]];
  const last = (part = panel.url): Pending => {
    const all = p.requests.filter((r) => r.url.includes(part));
    return all[all.length - 1];
  };
  const stale = (sec = panel.sec) => p.el(sec).dataset.panelStale;
  const retry = () => p.el(`${panel.err}Retry`) as unknown as { onclick: () => void; disabled: boolean };
  return { p, api, d, open, fanOut, last, stale, retry };
}

// A good read for A, a case switch to B, then B's read fails with a 500.
async function failAfterSwitch(panel: Panel, opts: Parameters<typeof setup>[1] = {}) {
  const s = setup(panel, opts);
  s.open("CASE-A", s.fanOut("CASE-A"));
  s.last().answer(panel.good("A"));
  await drainAll();
  expect(s.stale(), "case A's own load left the mask up").toBeUndefined();
  expect(s.p.el(panel.rows).innerHTML).toContain("SYNTH-A");
  s.open("CASE-B", s.fanOut("CASE-B"));
  expect(s.stale(), "case B's load did not mask case A's rows").toMatch(/Loading/);
  s.last().answer(HOSTILE, false, 500);
  await drainAll();
  return s;
}

describe("the mask's CSS hides everything in a masked section but the header (#3463)", () => {
  it("so a panel's own line can only be seen once data-panel-stale is gone", () => {
    expect(dashboardStylesheet()).toMatch(
      /section\[data-panel-stale\] > :not\(h2\):not\(\.panel-stale-msg\) \{ visibility: hidden; \}/,
    );
  });
});

describe.each(PANELS)("part $part: $key — a failed read after a case switch (#3642 review)", (panel) => {
  it("lifts the mask so the panel's own line and Retry show; case A's rows are gone", async () => {
    const s = await failAfterSwitch(panel);
    expect(s.stale(), "the mask still hides the load-error line and its Retry").toBeUndefined();
    expect(s.p.el(panel.rows).innerHTML).not.toContain("SYNTH-A");
    const line = s.p.el(panel.err).innerHTML;
    expect(line).toMatch(/Could not load/);
    expect(line).toMatch(/HTTP 500/);
    expect(line).toContain("Retry");
    expect(line).not.toContain("<img");
  });

  it("Retry reloads case B, and a good answer paints B and clears the line", async () => {
    const s = await failAfterSwitch(panel);
    const before = s.p.requests.length;
    s.retry().onclick();
    await drainAll();
    const again = s.p.requests.slice(before).filter((r) => r.url.includes(panel.url));
    expect(again.map((r) => r.url)).toEqual([expect.stringContaining("CASE-B")]);
    again[0].answer(panel.good("B"));
    await drainAll();
    expect(s.p.el(panel.rows).innerHTML).toContain("SYNTH-B");
    expect(s.p.el(panel.err).style.display).toBe("none");
    expect(s.stale()).toBeUndefined();
  });
});

describe("the mask stays where lifting it would expose nothing useful or the previous case", () => {
  const beacons = PANELS[0];
  it("without the shared line (no helper) a failure keeps the mask with its failure text", async () => {
    const s = await failAfterSwitch(beacons, { helper: false });
    expect(s.stale()).toMatch(/could not be loaded/);
  });

  it("a shared section keeps the mask while its other panel still holds the previous case", async () => {
    const mitigations = (tag: string) => ({
      attackVersion: "15",
      mappedTechniqueCount: 5,
      caseTechniqueCount: 1,
      coveredTechniqueCount: 1,
      byMitigation: [{ id: "M1038", name: `SYNTH-${tag}`, techniques: ["T1059"] }],
    });
    // A D3FEND stand-in that shares sec-d3fend and asks the real guard, as js/dashboard-d3fend.js does.
    let sb: Record<string, unknown> = {};
    const d3fendPaints: string[] = [];
    const loadD3fend = (caseId: string) => {
      const defer = sb.DfirPanelDefer as { skip(k: string, c: string): boolean };
      if (defer.skip("d3fend", caseId)) return;
      const f = sb.fetch as (u: string) => Promise<{ json(): Promise<unknown> }>;
      f(`/cases/${caseId}/d3fend-countermeasures`)
        .then((r) => r.json())
        .then(() => d3fendPaints.push(caseId))
        .catch(() => {});
    };
    const s = setup(beacons, { extraGlobals: { loadD3fend } });
    sb = s.api;
    const both = (caseId: string): [string, () => void][] => [
      ["attackMitigations", () => s.api.loadAttackMitigations(caseId)],
      ["d3fend", () => loadD3fend(caseId)],
    ];
    s.open("CASE-A", both("CASE-A"));
    s.last("/attack-mitigations").answer(mitigations("A"));
    s.last("/d3fend-countermeasures").answer({});
    await drainAll();
    expect(s.stale("sec-d3fend")).toBeUndefined();
    s.open("CASE-B", both("CASE-B"));
    s.last("/attack-mitigations").answer(HOSTILE, false, 500);
    await drainAll();
    expect(s.stale("sec-d3fend"), "D3FEND still shows case A under a lifted mask").toMatch(
      /could not be loaded/,
    );
    s.last("/d3fend-countermeasures").answer({});
    await drainAll();
    expect(d3fendPaints).toEqual(["CASE-A", "CASE-B"]);
    expect(s.stale("sec-d3fend"), "both panels now hold nothing of case A").toBeUndefined();
    expect(s.p.el("mitigationsLoadErr").innerHTML).toContain("Retry");
  });
});
