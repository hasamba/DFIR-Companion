import { describe, expect, it } from "vitest";
import { drainAll, fakePage, type Pending } from "../helpers/caseSwitchPage.js";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// #3642 part B — Attack Phases, Host & Account Ranking, Timeline Anomalies and Adversary Hints (with
// its attribution gap leads) turned a failed read into an empty result: "No dated events…", "No host
// or account carries attack signal…", "(bucket undefined min, …)", "dataset not available — run npm
// run data:update-attack". Same rule as #3502: a failure says so and keeps this case's last good
// load; another case's rows are never kept as this case's; the empty text follows only a real empty
// answer.

type Fn = (...a: unknown[]) => unknown;
type Api = Record<string, Fn>;
const ESC = ["dashboard-escape.js", "dashboard-values.js"];
const HELPER = "dashboard-load-error.js";
const HOSTILE = "<img src=x onerror=alert(1)>";

const req = (p: ReturnType<typeof fakePage>, part: string, nth = -1): Pending => {
  const all = p.requests.filter((r) => r.url.includes(part));
  return all[nth < 0 ? all.length + nth : nth];
};
const boom = (r: Pending, status = 500) => r.answer({ error: HOSTILE }, false, status);
const retry = (p: ReturnType<typeof fakePage>, id: string) =>
  p.el(`${id}Retry`) as unknown as { onclick: () => void; disabled: boolean };

interface Panel {
  name: string;
  file: string;
  load: string;
  url: string;
  err: string;
  panel: string;
  what: RegExp;
  good: (tag: string) => unknown;
  empty: unknown;
  emptyText: RegExp;
  malformed: unknown;
  /** Text a failure must never show (the empty state or a wrong diagnosis). */
  wrong: RegExp;
}

const PANELS: Panel[] = [
  {
    name: "Attack Phases",
    file: "dashboard-attack-phases.js",
    load: "loadPhases",
    url: "/phases",
    err: "phasesLoadErr",
    panel: "phases",
    what: /the attack phases/,
    good: (tag) => [
      {
        id: "p1",
        label: `phase-${tag}`,
        startTimestamp: "2024-01-01T00:00:00Z",
        eventCount: 1,
        eventIds: [],
      },
    ],
    empty: [],
    emptyText: /No dated events/,
    malformed: { phases: [] },
    wrong: /No dated events/,
  },
  {
    name: "Host & Account Ranking",
    file: "dashboard-host-ranking.js",
    load: "loadHostRanking",
    url: "/host-ranking",
    err: "hostRankingLoadErr",
    panel: "hostRanking",
    what: /the host and account ranking/,
    good: (tag) => ({
      ranks: [{ type: "host", name: `WKS-SYNTH-${tag}`, score: 9, critical: 1, eventIds: [], iocIds: [] }],
      suggestedWindow: { start: null, end: null },
      topHosts: [],
    }),
    empty: { ranks: [], suggestedWindow: { start: null, end: null }, topHosts: [] },
    emptyText: /No host or account carries attack signal/,
    malformed: { ranks: null },
    wrong: /No host or account carries attack signal/,
  },
  {
    name: "Timeline Anomalies",
    file: "dashboard-anomalies.js",
    load: "loadAnomalies",
    url: "/anomalies",
    err: "anomaliesLoadErr",
    panel: "anomalies",
    what: /the timeline anomalies/,
    good: (tag) => ({
      anomalies: [
        {
          severity: "High",
          asset: `SRV-SYNTH-${tag}`,
          kind: "peer",
          bucketStart: "2024-01-01T00:00:00Z",
          bucketEnd: "2024-01-01T00:10:00Z",
          eventCount: 40,
          medianCount: 2,
          ratio: 20,
          eventIds: ["e1"],
        },
      ],
      bucketMinutes: 10,
      spikeFactor: 3,
      selfFactor: 4,
      assetCount: 3,
    }),
    empty: { anomalies: [], bucketMinutes: 10, spikeFactor: 3, selfFactor: 4, assetCount: 3 },
    emptyText: /No event-rate spikes detected/,
    malformed: { bucketMinutes: 10 },
    wrong: /No event-rate spikes|undefined/,
  },
  {
    name: "Adversary Hints",
    file: "dashboard-adversary-hints.js",
    load: "loadAdversaryHints",
    url: "/adversary-hints",
    err: "adversaryHintsLoadErr",
    panel: "adversaryHints",
    what: /the adversary hints/,
    good: (tag) => ({
      groupCount: 10,
      caseTechniqueCount: 4,
      minOverlap: 3,
      attackVersion: "16",
      caveat: "Statistical similarity based on technique overlap — not attribution.",
      hints: [
        {
          id: "G9001",
          name: `SYNTH-GROUP-${tag}`,
          url: "https://attack.example.invalid/G9001",
          aliases: [],
          overlapCount: 3,
          groupTechniqueCount: 9,
          exactCount: 1,
          overlapTechniques: ["T1059"],
          exactTechniques: ["T1059"],
        },
      ],
      nextTechniques: [],
    }),
    empty: {
      groupCount: 10,
      caseTechniqueCount: 0,
      minOverlap: 3,
      attackVersion: "16",
      caveat: "c",
      hints: [],
      nextTechniques: [],
    },
    emptyText: /No techniques identified yet/,
    malformed: { groupCount: 10 },
    wrong: /dataset not available|data:update-attack/,
  },
];

function setup(panel: Panel, withHelper = true) {
  const p = fakePage("CASE-A");
  const defer = { ...(p.globals.DfirPanelDefer as object), skip: () => false };
  const api = loadDashboardModule<Api>(panel.file, [...ESC, ...(withHelper ? [HELPER] : [])], {
    ...p.globals,
    DfirPanelDefer: defer,
    DfirState: { lastFt: () => [] },
    _hasActiveFilter: () => false,
    KC_SEV_COLOR: {},
    mitreLinks: () => "",
    attackUrl: () => "",
    lastIocs: [],
  });
  const load = (caseId: string) => api[panel.load](caseId);
  const last = () => req(p, panel.url);
  return { p, api, load, last };
}

async function loaded(panel: Panel, tag = "A") {
  const s = setup(panel);
  s.load("CASE-A");
  s.last().answer(panel.good(tag));
  await drainAll();
  expect(s.p.el(panel.panel).innerHTML).toContain(tag === "A" ? "-A" : tag);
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
      const line = p.el(panel.err).innerHTML;
      expect(line).toMatch(new RegExp(`Could not load ${panel.what.source} \\(HTTP 500\\)`));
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
      boom(last());
      await drainAll();
      expect(p.el(panel.panel).innerHTML).toContain("-A");
      expect(p.el(panel.err).innerHTML).toMatch(
        new RegExp(`Could not refresh ${panel.what.source} \\(HTTP 500\\)`),
      );
    });

    it("a failure after a case switch never shows the previous case's rows", async () => {
      const { p, api, load, last } = await loaded(panel);
      p.switchCase("CASE-B", api);
      load("CASE-B");
      boom(last());
      await drainAll();
      expect(p.el(panel.panel).innerHTML).not.toContain("-A");
      expect(p.el(panel.panel).innerHTML).not.toMatch(panel.wrong);
      expect(p.el(panel.err).innerHTML).toMatch(new RegExp(`Could not load ${panel.what.source}`));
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
      expect(p.el(panel.panel).innerHTML).toContain("-A");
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

describe("Attack Phases redraw after a failure (#3642)", () => {
  it("a redraw for the failed case never brings back the empty text", async () => {
    const panel = PANELS[0];
    const { p, api, load, last } = setup(panel);
    load("CASE-A");
    boom(last());
    await drainAll();
    api.renderPhases();
    expect(p.el("phases").innerHTML).not.toMatch(/No dated events/);
    expect(api.hasPhases()).toBe(false);
  });
});

describe("Adversary Hints attribution gap leads (#3642)", () => {
  const panel = PANELS[3];
  const LEADS = {
    leads: [
      {
        tier: "Moderate",
        label: "SYNTH-ACTOR",
        group: { id: "G9002", name: "SYNTH-GAP-GROUP", url: "https://attack.example.invalid/G9002" },
        observedCount: 2,
        total: 1,
        techniques: [{ id: "T1003", name: "OS Credential Dumping", tactic: "credential-access" }],
        basis: "b",
        caveat: "not observed is not did-not-happen",
      },
    ],
    unmatchedAssertions: 0,
  };
  const gap = (p: ReturnType<typeof fakePage>) => req(p, "/attribution-gap-leads");

  it("a failed gap-leads refresh keeps the leads on screen and says so", async () => {
    const { p, load, last } = setup(panel);
    load("CASE-A");
    last().answer(panel.good("A"));
    gap(p).answer(LEADS);
    await drainAll();
    expect(p.el("adversaryHints").innerHTML).toContain("SYNTH-GAP-GROUP");
    load("CASE-A");
    last().answer(panel.good("A"));
    boom(gap(p));
    await drainAll();
    expect(p.el("adversaryHints").innerHTML).toContain("SYNTH-GAP-GROUP");
    const line = p.el("gapLeadsLoadErr").innerHTML;
    expect(line).toMatch(/Could not refresh the attribution gap leads \(HTTP 500\)/);
    expect(line).not.toContain("<img");
    expect(p.el("adversaryHintsLoadErr").innerHTML).toBe("");
  });

  it("a failed first gap-leads read says so, with Retry that reloads the leads", async () => {
    const { p, load, last } = setup(panel);
    load("CASE-A");
    last().answer(panel.good("A"));
    gap(p).fail();
    await drainAll();
    expect(p.el("gapLeadsLoadErr").innerHTML).toMatch(/Could not load the attribution gap leads/);
    retry(p, "gapLeadsLoadErr").onclick();
    gap(p).answer(LEADS);
    await drainAll();
    expect(p.el("gapLeadsLoadErr").innerHTML).toBe("");
    expect(p.el("adversaryHints").innerHTML).toContain("SYNTH-GAP-GROUP");
  });

  it("a failed gap-leads read for case B never keeps case A's leads", async () => {
    const { p, api, load, last } = setup(panel);
    load("CASE-A");
    last().answer(panel.good("A"));
    gap(p).answer(LEADS);
    await drainAll();
    p.switchCase("CASE-B", api);
    load("CASE-B");
    last().answer(panel.good("B"));
    boom(gap(p));
    await drainAll();
    expect(p.el("adversaryHints").innerHTML).not.toContain("SYNTH-GAP-GROUP");
    expect(p.el("gapLeadsLoadErr").innerHTML).toMatch(/Could not load the attribution gap leads/);
  });

  it("gap leads answering before a failed hints read never show 'dataset not available'", async () => {
    const { p, load, last } = setup(panel);
    load("CASE-A");
    gap(p).answer(LEADS);
    await drainAll();
    expect(p.el("adversaryHints").innerHTML).not.toMatch(panel.wrong);
    boom(last());
    await drainAll();
    expect(p.el("adversaryHints").innerHTML).not.toMatch(panel.wrong);
    expect(p.el("adversaryHints").innerHTML).toContain("SYNTH-GAP-GROUP");
  });

  it("a real dataset-missing answer still says the dataset is not available", async () => {
    const { p, load, last } = setup(panel);
    load("CASE-A");
    last().answer({ ...(panel.empty as object), groupCount: 0 });
    await drainAll();
    expect(p.el("adversaryHints").innerHTML).toMatch(/dataset not available/);
  });
});
