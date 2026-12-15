import { describe, expect, it } from "vitest";
import { drainAll, fakePage, type Pending } from "../helpers/caseSwitchPage.js";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// #3642 part C — the Evidence Chain graph, its Lateral movement paths and the Geographic Map turned a
// failed read into an empty result: "No causal chains yet…" (and a layer toggle redrew that from the
// cached error), "No lateral movement with a known source host yet", "No geo-located IPs yet. Enable
// GeoIP enrichment…" with the map controls hidden. None of the three had a case guard, so a failure
// after a case switch could leave the previous case's results on screen. Same rule as #3502 / #3638:
// a failure says so and keeps this case's last good load; another case's data is never kept; the
// empty text follows only a real empty answer.

type Fn = (...a: unknown[]) => unknown;
type Api = Record<string, Fn>;
const HOSTILE = "<img src=x onerror=alert(1)>";
const HELPER = "dashboard-load-error.js";

const req = (p: ReturnType<typeof fakePage>, part: string): Pending => {
  const all = p.requests.filter((r) => r.url.includes(part));
  return all[all.length - 1];
};
const boom = (r: Pending, status = 500) => r.answer({ error: HOSTILE }, false, status);
const retry = (p: ReturnType<typeof fakePage>, id: string) =>
  p.el(`${id}Retry`) as unknown as { onclick: () => void; disabled: boolean };

interface Panel {
  name: string;
  file: string;
  deps: string[];
  load: string;
  url: string;
  err: string;
  /** The element whose empty text a failure must never show. */
  panel: string;
  /** Where a good load's rows (tagged "-A") appear. */
  rows: string;
  what: string;
  good: (tag: string) => unknown;
  empty: unknown;
  emptyText: RegExp;
  malformed: unknown;
  wrong: RegExp;
}

const graph = (tag: string) => ({
  nodes: [
    { id: "host:a", label: "WKS-SYNTH-1", kind: "host", maxSeverity: "High" },
    { id: "host:b", label: "WKS-SYNTH-2", kind: "host", maxSeverity: "High" },
  ],
  edges: [{ source: "host:a", target: "host:b", type: "spawned" }],
  sharedHostLinks: [
    {
      actor: `tool-${tag}.exe`,
      actorKind: "binary",
      hosts: ["WKS-SYNTH-1", "WKS-SYNTH-2"],
      firstSeen: "2024-01-01T00:00:00Z",
    },
  ],
});
const geo = (tag: string) => ({
  markers: [
    {
      ip: "203.0.113.5",
      lat: 1,
      lon: 2,
      city: `City-${tag}`,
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
});
const GEO_STATS = {
  resolved: 0,
  totalIps: 0,
  external: 0,
  internal: 0,
  distinctCountries: 0,
  distinctAsns: 0,
};
const EV_DEPS = ["dashboard-escape.js", "dashboard-evidence-graph-load.js"];

const PANELS: Panel[] = [
  {
    name: "Evidence Graph",
    file: "dashboard-evidence-graph.js",
    deps: EV_DEPS,
    load: "loadEvidenceGraph",
    url: "/evidence-graph",
    err: "evGraphLoadErr",
    panel: "evGraph",
    rows: "evSharedList",
    what: "the evidence graph",
    good: graph,
    empty: { nodes: [], edges: [] },
    emptyText: /No causal chains yet/,
    malformed: { nodes: [] },
    wrong: /No causal chains yet/,
  },
  {
    name: "Lateral Paths",
    file: "dashboard-evidence-graph.js",
    deps: EV_DEPS,
    load: "loadEvidenceGraph",
    url: "/lateral-paths",
    err: "evPathsLoadErr",
    panel: "evPathsList",
    rows: "evPathsList",
    what: "the lateral movement paths",
    good: (tag) => [
      {
        hostIds: [`WKS-SYNTH-${tag}`, "WKS-SYNTH-9"],
        hops: [{ actor: "SYNTH\\svc", actorKind: "account" }],
        confidence: "high",
      },
    ],
    empty: [],
    emptyText: /No lateral movement/,
    malformed: { paths: [] },
    wrong: /No lateral movement/,
  },
  {
    name: "Geo Map",
    file: "dashboard-geo.js",
    deps: ["dashboard-escape.js"],
    load: "loadGeoMap",
    url: "/geo-map",
    err: "geoMapLoadErr",
    panel: "geoStats",
    rows: "geoStats",
    what: "the geo map",
    good: geo,
    empty: { markers: [], stats: GEO_STATS, countries: [], flows: [] },
    emptyText: /No geo-located IPs yet/,
    malformed: { markers: [] },
    wrong: /No geo-located IPs|Enable GeoIP/,
  },
];

function setup(panel: Panel, withHelper = true, extra: Record<string, unknown> = {}) {
  const p = fakePage("CASE-A");
  const defer = { ...(p.globals.DfirPanelDefer as object), skip: () => false };
  (p.el("geoSrcFilter") as unknown as { options: unknown[] }).options = [];
  const api = loadDashboardModule<Api>(panel.file, [...panel.deps, ...(withHelper ? [HELPER] : [])], {
    ...p.globals,
    DfirPanelDefer: defer,
    ...extra,
  });
  const load = (caseId: string) => api[panel.load](caseId);
  const last = () => req(p, panel.url);
  return { p, api, load, last };
}

async function loaded(panel: Panel) {
  const s = setup(panel);
  s.load("CASE-A");
  s.last().answer(panel.good("A"));
  await drainAll();
  expect(s.p.el(panel.rows).innerHTML).toContain("-A");
  return s;
}

for (const panel of PANELS) {
  describe(`${panel.name} load failure (#3642)`, () => {
    it("a failed first load shows the load error with Retry, never the empty text; the server's text is escaped", async () => {
      const { p, load, last } = setup(panel);
      load("CASE-A");
      boom(last());
      await drainAll();
      expect(p.el(panel.panel).innerHTML).not.toMatch(panel.wrong);
      expect(p.el(panel.panel).innerHTML).toMatch(/Not loaded/);
      const line = p.el(panel.err).innerHTML;
      expect(line).toContain(`Could not load ${panel.what} (HTTP 500)`);
      expect(line).toContain("Retry");
      expect(line).not.toContain("<img");
    });

    it("the server not answering is a load error", async () => {
      const { p, load, last } = setup(panel);
      load("CASE-A");
      last().fail();
      await drainAll();
      expect(p.el(panel.panel).innerHTML).not.toMatch(panel.wrong);
      expect(p.el(panel.err).innerHTML).toMatch(/the server did not answer/);
    });

    it("a malformed 200 is a load error, not an empty result", async () => {
      const { p, load, last } = setup(panel);
      load("CASE-A");
      last().answer(panel.malformed);
      await drainAll();
      expect(p.el(panel.panel).innerHTML).not.toMatch(panel.wrong);
      expect(p.el(panel.err).innerHTML).toMatch(/unexpected answer/);
    });

    it("a real empty answer shows the empty text and no error line", async () => {
      const { p, load, last } = setup(panel);
      load("CASE-A");
      last().answer(panel.empty);
      await drainAll();
      expect(p.el(panel.panel).innerHTML).toMatch(panel.emptyText);
      expect(p.el(panel.err).innerHTML).toBe("");
    });

    it("a failed refresh of the same case keeps its rows and says it could not refresh", async () => {
      const { p, load, last } = await loaded(panel);
      load("CASE-A");
      boom(last(), 503);
      await drainAll();
      expect(p.el(panel.rows).innerHTML).toContain("-A");
      expect(p.el(panel.err).innerHTML).toContain(`Could not refresh ${panel.what} (HTTP 503)`);
    });

    it("a failure after a case switch never shows the previous case's rows", async () => {
      const { p, api, load, last } = await loaded(panel);
      p.switchCase("CASE-B", api);
      load("CASE-B");
      boom(last());
      await drainAll();
      expect(p.el(panel.rows).innerHTML).not.toContain("-A");
      expect(p.el(panel.panel).innerHTML).not.toContain("-A");
      expect(p.el(panel.panel).innerHTML).not.toMatch(panel.wrong);
      expect(p.el(panel.err).innerHTML).toContain(`Could not load ${panel.what}`);
    });

    it("the server not answering after a case switch never shows the previous case's rows", async () => {
      const { p, api, load, last } = await loaded(panel);
      p.switchCase("CASE-B", api);
      load("CASE-B");
      last().fail();
      await drainAll();
      expect(p.el(panel.rows).innerHTML).not.toContain("-A");
      expect(p.el(panel.panel).innerHTML).not.toContain("-A");
    });

    it("case A's error line goes when case B's load starts; a late failure for a case off screen paints nothing", async () => {
      const { p, api, load, last } = setup(panel);
      load("CASE-A");
      boom(last());
      await drainAll();
      expect(p.el(panel.err).innerHTML).toMatch(/Could not load/);
      p.switchCase("CASE-B", api);
      load("CASE-B");
      expect(p.el(panel.err).innerHTML).toBe("");
      const bReq = last();
      p.switchCase("CASE-C", api);
      boom(bReq);
      await drainAll();
      expect(p.el(panel.err).innerHTML).toBe("");
    });

    it("Retry is disabled while its load is out and a good answer clears the error", async () => {
      const { p, load, last } = setup(panel);
      load("CASE-A");
      boom(last());
      await drainAll();
      const btn = retry(p, panel.err);
      btn.onclick();
      expect(btn.disabled).toBe(true);
      last().answer(panel.good("A"));
      await drainAll();
      expect(p.el(panel.err).innerHTML).toBe("");
      expect(p.el(panel.rows).innerHTML).toContain("-A");
      expect(p.el(panel.panel).innerHTML).not.toMatch(/Not loaded/);
    });

    it("a cancelled case load clears the error line", async () => {
      const { p, api, load, last } = setup(panel);
      load("CASE-A");
      boom(last());
      await drainAll();
      p.cancel(api);
      expect(p.el(panel.err).innerHTML).toBe("");
    });

    it("without the shared helper a failure is still not the empty text", async () => {
      const { p, load, last } = setup(panel, false);
      load("CASE-A");
      boom(last());
      await drainAll();
      expect(p.el(panel.panel).innerHTML).not.toMatch(panel.wrong);
    });
  });
}

// A page whose layer toggles exist, so a redraw can be driven the way the analyst drives it.
function withToggles(extra: Record<string, unknown> = {}) {
  const p = fakePage("CASE-A");
  const toggle = p.el("evToggleSpawned");
  toggle.checked = true;
  toggle.value = "spawned";
  const document = {
    ...(p.globals.document as object),
    querySelectorAll: (sel: string) => (sel === ".ev-type-toggle" ? [toggle] : []),
    querySelector: () => p.el("evH2"),
  };
  const api = loadDashboardModule<Api>("dashboard-evidence-graph.js", [...EV_DEPS, HELPER], {
    ...p.globals,
    document,
    DfirPanelDefer: { ...(p.globals.DfirPanelDefer as object), skip: () => false },
    ...extra,
  });
  api.initEvidenceGraph();
  return { p, api, toggle };
}

describe("Evidence Graph redraw after a failure (#3642)", () => {
  it("a layer toggle after a failed read does not bring back 'No causal chains yet'", async () => {
    const { p, api, toggle } = withToggles();
    api.loadEvidenceGraph("CASE-A");
    boom(req(p, "/evidence-graph"));
    await drainAll();
    toggle.fire("change");
    expect(p.el("evGraph").innerHTML).not.toMatch(/No causal chains yet/);
    expect(p.el("evGraph").innerHTML).toMatch(/Not loaded/);
    expect(p.el("evSharedList").innerHTML).not.toMatch(/No file or account/);
    expect(api.hasEvidenceGraph()).toBe(false);
  });

  it("a good Retry clears the 'Not loaded' text before the graph draws", async () => {
    let renders = 0;
    const { p, api } = withToggles({
      DfirGraphView: {
        createGraphView: () => ({ cy: null, view: {}, loadView() {}, render: () => renders++, destroy() {} }),
      },
      truncate: (s: string) => s,
      glyphDataUri: () => "",
      evNodeGlyph: () => "",
      evSevColor: () => "#000000",
      lgEl: () => p.el(`__lg${Math.random()}`),
    });
    api.loadEvidenceGraph("CASE-A");
    boom(req(p, "/evidence-graph"));
    await drainAll();
    expect(p.el("evGraph").innerHTML).toMatch(/Not loaded/);
    retry(p, "evGraphLoadErr").onclick();
    req(p, "/evidence-graph").answer(graph("A"));
    await drainAll();
    expect(renders).toBe(1);
    expect(p.el("evGraph").innerHTML).toBe("");
  });
});

describe("Geo Map after a failure (#3642)", () => {
  it("a filter redraw after a failed read never says 'Enable GeoIP' or hides the controls", async () => {
    const { p, api, load, last } = setup(PANELS[2]);
    load("CASE-A");
    boom(last());
    await drainAll();
    p.el("geoControls").style.display = "flex";
    api.renderGeoView();
    expect(p.el("geoStats").innerHTML).not.toMatch(/Enable GeoIP|No geo-located IPs/);
    expect(p.el("geoControls").style.display).toBe("flex");
  });
});

describe("Geo Map source filter follows the loaded case (#3652)", () => {
  const withSources = (tag: string, sources: string[]) => {
    const d = geo(tag) as { markers: Array<{ sources: string[] }> };
    d.markers[0].sources = sources;
    return d;
  };
  type Sel = { options: unknown[]; innerHTML: string; value: string };

  it("rebuilds the options on every load, so case B never lists case A's sources", async () => {
    const { p, api, load, last } = setup(PANELS[2]);
    const sel = p.el("geoSrcFilter") as unknown as Sel;
    load("CASE-A");
    last().answer(withSources("A", ["synth-src-a"]));
    await drainAll();
    expect(sel.innerHTML).toContain("synth-src-a");
    sel.options = [{}, {}]; // a real <select> now holds "all" + case A's source
    p.switchCase("CASE-B", api);
    load("CASE-B");
    last().answer(withSources("B", ["synth-src-b"]));
    await drainAll();
    expect(sel.innerHTML).toContain("synth-src-b");
    expect(sel.innerHTML).not.toContain("synth-src-a");
  });

  it("keeps the analyst's pick when the new load still has that source, else falls back to all", async () => {
    const { p, api, load, last } = setup(PANELS[2]);
    const sel = p.el("geoSrcFilter") as unknown as Sel;
    load("CASE-A");
    last().answer(withSources("A", ["synth-src-a", "synth-src-c"]));
    await drainAll();
    sel.options = [{}, {}, {}];
    sel.value = "synth-src-c";
    load("CASE-A");
    last().answer(withSources("A", ["synth-src-a", "synth-src-c", "synth-src-d"]));
    await drainAll();
    expect(sel.innerHTML).toContain("synth-src-d");
    expect(sel.value).toBe("synth-src-c");
    p.switchCase("CASE-B", api);
    load("CASE-B");
    last().answer(withSources("B", ["synth-src-b"]));
    await drainAll();
    expect(sel.value).toBe("");
  });
});
