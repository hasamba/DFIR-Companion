import { describe, expect, it } from "vitest";
import { drainAll, fakePage, type Pending } from "../helpers/caseSwitchPage.js";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// #3642 part A — Beacon Candidates, Evidence Gaps, Cloud Coverage (and its AWS account weaknesses
// block) and Playbook Match (and the ATT&CK mitigations block) turned a failed read into an empty
// result: "No periodic outbound channels", "No evidence gaps flagged yet", "No cloud audit-log
// uploads", "Playbook catalog not available". Same rule as #3502: a failure says so in the panel's own
// line with Retry and keeps this case's rows; the empty text follows only a real empty answer; and a
// failure after a case switch never leaves the previous case's rows on screen.

type Fn = (...a: unknown[]) => unknown;
type Api = Record<string, Fn>;
type Page = ReturnType<typeof fakePage>;

const HOSTILE = { error: "<img src=x onerror=alert(1)>" };

interface Spec {
  name: string;
  load: string;
  url: string;
  err: string;
  panel: string;
  what: RegExp;
  good: (marker: string) => unknown;
  empty: unknown;
  emptyText: RegExp | null; // null: the real empty answer leaves the block blank
  wrong: RegExp[]; // what a failure must never say
  malformed: unknown;
  sibling?: { url: string; body: unknown }; // the other read the same load starts
}

const beacon = (source: string) => ({
  id: "beacon-1",
  source,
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
});
const coverage = (scope: string) => ({
  items: [{ provider: "gcp", scope: { kind: "project", value: scope }, recordCount: 3, categories: [] }],
  caveats: [],
});
const weaknesses = (title: string) => ({
  read: true,
  items: [{ kind: "root-use", title, account: "111122223333", detail: "synthetic", cites: [] }],
  limits: [],
});

const SPECS: Spec[] = [
  {
    name: "Beacon Candidates",
    load: "loadBeacons",
    url: "/beacon-candidates",
    err: "beaconsLoadErr",
    panel: "beacons",
    what: /the beacon candidates/,
    good: (m) => [beacon(m)],
    empty: [],
    emptyText: /No periodic outbound channels/,
    wrong: [/No periodic outbound channels/],
    malformed: { beacons: [] },
  },
  {
    name: "Evidence Gaps",
    load: "loadEvidenceGaps",
    url: "/known-unknowns",
    err: "evidenceGapsLoadErr",
    panel: "evidenceGaps",
    what: /the evidence gaps/,
    good: (m) => ({ items: [{ kind: "likely_next_technique", label: m }] }),
    empty: { items: [] },
    emptyText: /No evidence gaps flagged yet/,
    wrong: [/No evidence gaps flagged yet/],
    malformed: { items: null },
  },
  {
    name: "Cloud Coverage",
    load: "loadCloudCoverage",
    url: "/cloud-coverage",
    err: "cloudCoverageLoadErr",
    panel: "cloudCoverage",
    what: /the cloud coverage/,
    good: coverage,
    empty: { items: [], caveats: [] },
    emptyText: /No cloud audit-log uploads/,
    wrong: [/No cloud audit-log uploads/],
    malformed: { items: "none" },
    sibling: { url: "/cloud-weaknesses", body: { read: false, items: [], limits: [] } },
  },
  {
    name: "Cloud Coverage account weaknesses",
    load: "loadCloudCoverage",
    url: "/cloud-weaknesses",
    err: "cloudWeaknessLoadErr",
    panel: "cloudCoverage",
    what: /the AWS account weaknesses/,
    good: weaknesses,
    empty: { read: true, items: [], limits: [] },
    emptyText: /None of the checks matched/,
    wrong: [/None of the checks matched/],
    malformed: { read: true },
    sibling: { url: "/cloud-coverage", body: coverage("proj-synthetic") },
  },
  {
    name: "Playbook Match",
    load: "loadPlaybookMatch",
    url: "/playbook-match",
    err: "playbookMatchLoadErr",
    panel: "playbookMatch",
    what: /the playbook match/,
    good: (m) => ({
      observed: ["T1059"],
      matches: [{ name: m, steps: [], score: 50, matchedCount: 0, description: "synthetic" }],
      minScore: 30,
      caveat: "Not attribution.",
      source: "synthetic",
      generated: "",
    }),
    empty: { observed: [], matches: [], minScore: 30, caveat: "Not attribution." },
    emptyText: /No ATT&amp;CK-tagged events/,
    wrong: [/catalog not available/, /No ATT&amp;CK-tagged events/],
    malformed: { matches: "none" },
  },
  {
    name: "ATT&CK mitigations",
    load: "loadAttackMitigations",
    url: "/attack-mitigations",
    err: "mitigationsLoadErr",
    panel: "mitigationsPanel",
    what: /the ATT&amp;CK mitigations/,
    good: (m) => ({
      attackVersion: "15",
      mappedTechniqueCount: 5,
      caseTechniqueCount: 1,
      coveredTechniqueCount: 1,
      byMitigation: [{ id: "M1038", name: m, techniques: ["T1059"] }],
    }),
    empty: { mappedTechniqueCount: 5, caseTechniqueCount: 0, coveredTechniqueCount: 0, byMitigation: [] },
    emptyText: null,
    wrong: [],
    malformed: { byMitigation: null },
  },
];

function setup(withHelper = true) {
  const p = fakePage("CASE-A");
  const defer = p.globals.DfirPanelDefer as Record<string, unknown>;
  p.globals.DfirPanelDefer = { ...defer, skip: () => false };
  const api = loadDashboardModule<Api>(
    "dashboard-derived-panels.js",
    ["dashboard-escape.js", ...(withHelper ? ["dashboard-load-error.js"] : [])],
    {
      ...p.globals,
      KC_SEV_COLOR: { High: "red" },
      veloEnabled: false,
      attackUrl: () => null,
      egShortHost: (h: string) => h,
    },
  );
  return { p, api };
}

const last = (p: Page, part: string): Pending => {
  const all = p.requests.filter((r) => r.url.includes(part));
  return all[all.length - 1];
};
function start(p: Page, api: Api, s: Spec, caseId: string) {
  api[s.load](caseId);
  if (s.sibling) last(p, s.sibling.url).answer(s.sibling.body);
}
async function loadGood(p: Page, api: Api, s: Spec, caseId: string, marker: string) {
  start(p, api, s, caseId);
  last(p, s.url).answer(s.good(marker));
  await drainAll();
}
const retryOf = (p: Page, s: Spec) =>
  p.el(`${s.err}Retry`) as unknown as { onclick: () => void; disabled: boolean };

describe.each(SPECS)("$name load failure (#3642)", (s) => {
  it("a failed first load shows the load error with Retry, never the empty or wrong text", async () => {
    const { p, api } = setup();
    start(p, api, s, "CASE-A");
    last(p, s.url).answer(HOSTILE, false, 500);
    await drainAll();
    const line = p.el(s.err).innerHTML;
    expect(line).toMatch(/Could not load/);
    expect(line).toMatch(s.what);
    expect(line).toMatch(/HTTP 500/);
    expect(line).toContain("Retry");
    expect(line).not.toContain("<img");
    for (const w of s.wrong) expect(p.el(s.panel).innerHTML).not.toMatch(w);
  });

  it("the server not answering is a load error", async () => {
    const { p, api } = setup();
    start(p, api, s, "CASE-A");
    last(p, s.url).fail();
    await drainAll();
    expect(p.el(s.err).innerHTML).toMatch(/the server did not answer/);
    for (const w of s.wrong) expect(p.el(s.panel).innerHTML).not.toMatch(w);
  });

  it("a malformed 200 is a load error, not an empty result", async () => {
    const { p, api } = setup();
    start(p, api, s, "CASE-A");
    last(p, s.url).answer(s.malformed);
    await drainAll();
    expect(p.el(s.err).innerHTML).toMatch(/unexpected answer/);
    for (const w of s.wrong) expect(p.el(s.panel).innerHTML).not.toMatch(w);
  });

  it("a real empty answer shows the empty state and no error", async () => {
    const { p, api } = setup();
    start(p, api, s, "CASE-A");
    last(p, s.url).answer(s.empty);
    await drainAll();
    if (s.emptyText) expect(p.el(s.panel).innerHTML).toMatch(s.emptyText);
    else expect(p.el(s.panel).innerHTML).toBe("");
    expect(p.el(s.err).innerHTML).toBe("");
  });

  it("a failed refresh of the same case keeps the rows and says it could not refresh", async () => {
    const { p, api } = setup();
    await loadGood(p, api, s, "CASE-A", "marker-case-a");
    start(p, api, s, "CASE-A");
    last(p, s.url).answer(HOSTILE, false, 503);
    await drainAll();
    expect(p.el(s.panel).innerHTML).toContain("marker-case-a");
    expect(p.el(s.err).innerHTML).toMatch(/Could not refresh/);
    expect(p.el(s.err).innerHTML).toMatch(/HTTP 503/);
  });

  it("a failure after a case switch never shows the previous case's rows", async () => {
    const { p, api } = setup();
    await loadGood(p, api, s, "CASE-A", "marker-case-a");
    p.switchCase("CASE-B", api);
    start(p, api, s, "CASE-B");
    last(p, s.url).answer(HOSTILE, false, 500);
    await drainAll();
    expect(p.el(s.panel).innerHTML).not.toContain("marker-case-a");
    expect(p.el(s.err).innerHTML).toMatch(/Could not load/);
  });

  it("the server not answering after a switch never shows the previous case's rows", async () => {
    const { p, api } = setup();
    await loadGood(p, api, s, "CASE-A", "marker-case-a");
    p.switchCase("CASE-B", api);
    start(p, api, s, "CASE-B");
    last(p, s.url).fail();
    await drainAll();
    expect(p.el(s.panel).innerHTML).not.toContain("marker-case-a");
  });

  it("case A's error line goes as soon as case B's load starts", async () => {
    const { p, api } = setup();
    start(p, api, s, "CASE-A");
    last(p, s.url).answer(HOSTILE, false, 500);
    await drainAll();
    p.switchCase("CASE-B", api);
    api[s.load]("CASE-B");
    expect(p.el(s.err).innerHTML).toBe("");
  });

  it("a late failure for a case no longer on screen paints nothing", async () => {
    const { p, api } = setup();
    start(p, api, s, "CASE-A");
    p.switchCase("", api);
    last(p, s.url).answer(HOSTILE, false, 500);
    await drainAll();
    expect(p.el(s.err).innerHTML).toBe("");
  });

  it("an older read never paints over a newer one", async () => {
    const { p, api } = setup();
    start(p, api, s, "CASE-A");
    const older = last(p, s.url);
    await loadGood(p, api, s, "CASE-A", "marker-newer");
    older.answer(HOSTILE, false, 500);
    await drainAll();
    expect(p.el(s.err).innerHTML).toBe("");
    expect(p.el(s.panel).innerHTML).toContain("marker-newer");
  });

  it("Retry reloads and a good answer clears the error; Retry is disabled while a load is out", async () => {
    const { p, api } = setup();
    start(p, api, s, "CASE-A");
    last(p, s.url).answer(HOSTILE, false, 500);
    await drainAll();
    const before = p.requests.filter((r) => r.url.includes(s.url)).length;
    retryOf(p, s).onclick();
    expect(p.requests.filter((r) => r.url.includes(s.url)).length).toBe(before + 1);
    expect(retryOf(p, s).disabled).toBe(true);
    if (s.sibling) last(p, s.sibling.url).answer(s.sibling.body);
    last(p, s.url).answer(s.good("marker-retried"));
    await drainAll();
    expect(p.el(s.err).style.display).toBe("none");
    expect(p.el(s.panel).innerHTML).toContain("marker-retried");
  });

  it("a debounced reload while the error is shown disables its Retry", async () => {
    const { p, api } = setup();
    start(p, api, s, "CASE-A");
    last(p, s.url).answer(HOSTILE, false, 500);
    await drainAll();
    api[s.load]("CASE-A");
    expect(retryOf(p, s).disabled).toBe(true);
  });

  it("a cancelled case load clears the error line", async () => {
    const { p, api } = setup();
    start(p, api, s, "CASE-A");
    last(p, s.url).answer(HOSTILE, false, 500);
    await drainAll();
    p.cancel(api);
    expect(p.el(s.err).innerHTML).toBe("");
  });

  it("without the shared helper a failure is still not the empty state", async () => {
    const { p, api } = setup(false);
    await loadGood(p, api, s, "CASE-A", "marker-case-a");
    p.switchCase("CASE-B", api);
    start(p, api, s, "CASE-B");
    last(p, s.url).answer(HOSTILE, false, 500);
    await drainAll();
    for (const w of s.wrong) expect(p.el(s.panel).innerHTML).not.toMatch(w);
    expect(p.el(s.panel).innerHTML).not.toContain("marker-case-a");
  });
});

describe("Cloud Coverage — the two reads together (#3642)", () => {
  it("a failed coverage read with a good weaknesses read never says 'No cloud audit-log uploads'", async () => {
    const { p, api } = setup();
    api.loadCloudCoverage("CASE-A");
    last(p, "/cloud-weaknesses").answer(weaknesses("weakness-a"));
    last(p, "/cloud-coverage").answer(HOSTILE, false, 500);
    await drainAll();
    expect(p.el("cloudCoverage").innerHTML).not.toMatch(/No cloud audit-log uploads/);
    expect(p.el("cloudCoverage").innerHTML).toContain("weakness-a");
    expect(p.el("cloudCoverageLoadErr").innerHTML).toMatch(/Could not load the cloud coverage/);
  });

  it("case A's weaknesses never sit under case B's coverage while B's weaknesses are out", async () => {
    const { p, api } = setup();
    api.loadCloudCoverage("CASE-A");
    last(p, "/cloud-coverage").answer(coverage("proj-a"));
    last(p, "/cloud-weaknesses").answer(weaknesses("weakness-a"));
    await drainAll();
    p.switchCase("CASE-B", api);
    api.loadCloudCoverage("CASE-B");
    last(p, "/cloud-coverage").answer(coverage("proj-b"));
    await drainAll();
    expect(p.el("cloudCoverage").innerHTML).toContain("proj-b");
    expect(p.el("cloudCoverage").innerHTML).not.toContain("weakness-a");
  });
});
