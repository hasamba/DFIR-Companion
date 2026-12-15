// #3620 "background by default": every read the dashboard sends by itself — a start-up check, a
// case-open extra, a timer's poll — takes one of the page's four background lanes, so two of the
// browser's six connections stay free for whatever the analyst clicks. What the analyst clicks still
// goes out at once: only the automatic call sites are wrapped, never the functions they call.
// All data synthetic.
import { readFileSync } from "node:fs";
import { afterEach, describe, expect, it } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";
import { createLanePool, createPanelReloader } from "../../../public/js/case-load-progress.js";

const src = (f: string) => readFileSync(new URL(`../../../public/js/${f}`, import.meta.url), "utf8");
const page = () => readFileSync(new URL("../../../public/dashboard.html", import.meta.url), "utf8");

type Fetch = (url: string, init?: unknown) => Promise<unknown>;
const realFetch = globalThis.fetch;
afterEach(() => {
  globalThis.fetch = realFetch;
});

/** A fetch whose answers the test releases by hand; each answer has a json() body reader. */
function heldFetch() {
  const calls: string[] = [];
  const answers: Array<() => void> = [];
  const fetch: Fetch = (url) => {
    calls.push(url);
    return new Promise((resolve) => answers.push(() => resolve({ ok: true, json: async () => ({}) })));
  };
  return { fetch, calls, answers };
}

const flush = () => new Promise((r) => setTimeout(r, 0));

describe("runBackground — a page-wide background read (case-load-progress.js)", () => {
  it("takes one of the shared lanes, so a fifth background read waits for a free one", async () => {
    const lanes = createLanePool(4);
    const reloader = createPanelReloader(lanes);
    const net = heldFetch();
    globalThis.fetch = net.fetch as typeof globalThis.fetch;
    for (let i = 0; i < 5; i++) reloader.runFree(`check${i}`, () => void fetch(`/check/${i}`));
    expect(net.calls).toHaveLength(4);
    expect(lanes.snapshot()).toEqual({ cap: 4, running: 4, waiting: 1 });
    net.answers[0](); // its body is never read: the lane frees on the macrotask backstop
    await flush();
    await flush();
    expect(net.calls).toEqual(["/check/0", "/check/1", "/check/2", "/check/3", "/check/4"]);
  });

  it("is never dropped or abandoned: a case switch leaves it running and its promise settles", async () => {
    const lanes = createLanePool(4);
    const reloader = createPanelReloader(lanes);
    const net = heldFetch();
    globalThis.fetch = net.fetch as typeof globalThis.fetch;
    reloader.retire("caseB"); // another case on screen: a case read for A would be dropped
    let read: Promise<unknown> | null = null;
    reloader.runFree("health", () => {
      read = fetch("/health");
    });
    reloader.retire("caseC");
    expect(net.calls).toEqual(["/health"]);
    net.answers[0]();
    await expect(read).resolves.toMatchObject({ ok: true });
  });

  it("joins the lanes of a loader body it is called from instead of booking a second one", () => {
    const lanes = createLanePool(4);
    const reloader = createPanelReloader(lanes);
    const net = heldFetch();
    globalThis.fetch = net.fetch as typeof globalThis.fetch;
    reloader.runFree("outer", () => {
      void fetch("/outer");
      reloader.runFree("inner", () => void fetch("/inner"));
    });
    expect(net.calls).toEqual(["/outer", "/inner"]);
    expect(lanes.snapshot().running).toBe(2); // one lane per request, through one wrapper
  });
});

interface HelperGlobals {
  dfirBackgroundRead(key: string, fn: () => unknown, caseId?: string): Promise<unknown>;
  dfirBackgroundFetch(url: string): Promise<unknown>;
  DfirCaseLoadProgress?: unknown;
}

function loadHelper(readyState: string) {
  const dcl: Array<() => void> = [];
  const runs: string[] = [];
  const g = loadDashboardModule<HelperGlobals>("dashboard-background-reads.js", [], {
    document: {
      readyState,
      addEventListener: (type: string, fn: () => void) => type === "DOMContentLoaded" && dcl.push(fn),
    },
    fetch: (url: string) => {
      runs.push(`fetch ${url}`);
      return Promise.resolve({ ok: true });
    },
  });
  const facade = {
    runBackground: (key: string, loader: () => void) => {
      runs.push(`page ${key}`);
      loader();
    },
    runPanelReload: (key: string, caseId: string, loader: () => void) => {
      runs.push(`case ${key} ${caseId}`);
      loader();
    },
  };
  return { g, dcl, runs, facade };
}

describe("dfirBackgroundRead — the helper every automatic call site uses", () => {
  it("runs a read under the page-wide runner, or as the case's read when given the case", async () => {
    const { g, runs, facade } = loadHelper("complete");
    g.DfirCaseLoadProgress = facade;
    await expect(g.dfirBackgroundRead("health", () => "answer")).resolves.toBe("answer");
    await g.dfirBackgroundRead("mainSource", () => null, "c1");
    expect(runs).toEqual(["page health", "case mainSource c1"]);
  });

  it("waits for DOMContentLoaded while the lane module has not run yet, then uses it", async () => {
    // The inline boot script runs before the ES modules: the lanes do not exist yet.
    const { g, dcl, runs, facade } = loadHelper("loading");
    const read = g.dfirBackgroundRead("caseList", () => "list");
    expect(runs).toEqual([]); // not sent outside the cap
    g.DfirCaseLoadProgress = facade; // the module ran
    dcl.forEach((fn) => fn());
    await expect(read).resolves.toBe("list");
    expect(runs).toEqual(["page caseList"]);
  });

  it("sends the read directly once the page is ready and no lanes exist (an old cached module)", async () => {
    const { g, dcl, runs } = loadHelper("loading");
    dcl.forEach((fn) => fn());
    await g.dfirBackgroundFetch("/disk-stats");
    expect(runs).toEqual(["fetch /disk-stats"]);
  });

  it("does not run before DOMContentLoaded even at readyState interactive (a module ran first)", () => {
    const { g, runs } = loadHelper("interactive");
    void g.dfirBackgroundRead("huntCatalog", () => runs.push("ran"));
    expect(runs).toEqual([]);
  });
});

const BG = /\(typeof dfirBackgroundRead === "function" \? dfirBackgroundRead : \(k, fn\) => fn\(\)\)/.source;

describe("automatic call sites take a background lane; the analyst's own paths stay direct", () => {
  it("page start-up checks", () => {
    const html = page();
    expect(html).toMatch(
      /\(window\.dfirBackgroundRead \|\| \(\(k, fn\) => fn\(\)\)\)\("caseList", \(\) => loadCaseList\(\)\)/,
    );
    expect(html).toMatch(
      /\(window\.dfirBackgroundRead \|\| \(\(k, fn\) => fn\(\)\)\)\("diskStats", \(\) => loadDiskStats\(\)\)/,
    );
    // Loaded before the inline boot script that calls it.
    expect(html.indexOf("/js/dashboard-background-reads.js")).toBeLessThan(
      html.indexOf("initTicketIntegrations();"),
    );
    const tickets = src("dashboard-tickets.js");
    for (const svc of ["iris", "timesketch", "misp", "notion", "clickup", "jira", "servicenow"])
      expect(tickets).toContain(`bgFetch("/${svc}/status")`);
    // Re-reading IRIS after a server set is saved is the analyst's action: direct.
    expect(tickets).toMatch(
      /async function refreshIrisImportOption\(\) \{\s*const res = await fetch\("\/iris\/status"\)/,
    );
    expect(src("dashboard-server-sets.js")).toMatch(new RegExp(`${BG}\\("serverSets", loadServerSets\\)`));
    expect(src("dashboard-server-sets.js")).toMatch(/tab\.addEventListener\("click", loadServerSets\)/);
    expect(src("dashboard-cloud-accounts.js")).toMatch(
      new RegExp(`${BG}\\("cloudAccounts", loadCloudAccounts\\)`),
    );
    expect(src("dashboard-env-settings.js")).toMatch(
      new RegExp(`${BG}\\("jevKeySource", refreshJevKeySource\\)`),
    );
    expect(src("dashboard-preflight-banner.js")).toMatch(
      new RegExp(`${BG}\\("preflight", loadPreflightBanner\\)`),
    );
    expect(src("dashboard-velo-bundles.js")).toMatch(new RegExp(`${BG}\\("veloBundles", loadVeloBundles\\)`));
    expect(src("dashboard-tagger-updates.js")).toMatch(
      new RegExp(`${BG}\\("taggerUpdates", loadTaggerUpdates\\)`),
    );
    expect(src("dashboard-rule-pack.js")).toMatch(new RegExp(`${BG}\\("rulePack", loadRulePack\\)`));
    expect(src("dashboard-detection-rules.js")).toMatch(new RegExp(`${BG}\\("sigmaStatus", drLoadSigma\\)`));
    expect(src("dashboard-case-picker.js")).toMatch(/dfirBackgroundRead\("caseList", loadCaseList\)/);
    expect(src("dashboard-setup-wizard.js")).toMatch(/dfirBackgroundFetch\("\/health"\)/);
  });

  it("case-open extras: case reads go through the case's reloader, global ones page-wide", () => {
    const c = src("dashboard-case-connect.js");
    expect(c).toMatch(/bgRead\("caseServers", \(\) => refreshCaseServers\(caseId\), caseId\)/);
    expect(c).toMatch(/bgRead\("mainSource", loadMainSource, caseId\)/);
    expect(c).toMatch(/bgRead\("health", \(\) => fetch\("\/health"\)/);
    expect(c).toMatch(/bgRead\("updateCheck", loadUpdateCheck\)/);
    // They queue ahead of the panel fan-out, not behind its ~60 reads.
    expect(c.indexOf('bgRead("health"')).toBeLessThan(c.indexOf("const panelGen = ++_panelLoadGen;"));
    expect(c.indexOf('bgRead("mainSource"')).toBeLessThan(c.indexOf("const panelGen = ++_panelLoadGen;"));
    expect(c.indexOf('bgRead("capturesRecent"')).toBeLessThan(c.indexOf("const panelGen = ++_panelLoadGen;"));
    expect(c).toMatch(
      /bgRead\("capturesRecent", \(\) => fetch\("\/captures\/recent"\)[\s\S]{0,300}\.catch\(\(\) => \{\}\), caseId\);/,
    );
    // The overlay waits for these two: they stay direct so a case does not open slower.
    expect(c).toMatch(/const res = await fetch\(`\/cases\/\$\{caseId\}\/state`/);
    expect(c).toMatch(/const lifecycleLoadPromise = loadCaseLifecycle\(caseId, loadSignal\);/);
    // The analyst's pick.
    expect(c).toMatch(/fetch\(`\/cases\/\$\{caseId\}\/lock-status`\)/);
  });

  it("Hunt Workbench's and the second-look leads' case-switch reads take a page-wide lane", () => {
    const h = src("hunt-workbench.js");
    // The old case's result leaves the screen at once; only the reads wait for a lane.
    expect(h).toMatch(
      /addEventListener\("change", \(\) => \{\s*if \(caseId\(\) !== resultCase\) clearResult\(\);\s*bg\("huntSaved", loadSavedForCase\);\s*bg\("huntCatalog", loadCatalog\);/,
    );
    expect(h).toMatch(/if \(caseId\(\) !== requestedCase\) bg\("huntSaved", loadSavedForCase\);/);
    expect(h).toMatch(
      /bg\("huntCatalog", loadCatalog\);\s*bg\("huntSaved", loadSaved\);\s*addPivotButtons\(\);/,
    );
    expect(src("dashboard-second-look.js")).toMatch(/\("slLeads", \(\) => loadSecondLookLeads\(id\)\)/);
  });

  it("the case's panel layout is read directly: the case-open fan-out is chosen from it", () => {
    expect(src("dashboard-view-presets.js")).not.toMatch(/dfirBackgroundRead/);
  });

  it("the held-files 30-second re-poll takes a page-wide lane; the trailing re-read and a decision's refresh do not", () => {
    const d = src("dashboard-drop-held.js");
    // The trailing re-read may carry an analyst's Import or Dismiss refresh folded into the guard.
    expect(d).toMatch(/if \(heldStale\) return loadDropHeld\(caseId\);/);
    expect(d).toMatch(/if \(open === caseId\) heldBackground\(caseId\);/);
    expect(d).toMatch(/dfirBackgroundRead\("dropHeld", \(\) => loadDropHeld\(caseId\)\)/);
  });
});

describe("the interval polls never overlap", () => {
  it("Watson's chat re-read skips a tick while its last read is out, on a background lane", () => {
    const w = src("dashboard-watson-run.js");
    expect(w).toMatch(/if \(poll\.busy \|\| caseId !== selectedCase\(\)/);
    expect(w).toMatch(/dfirBackgroundRead\("watsonPoll", \(\) => loadWatson\(caseId\)\)/);
    expect(w).toMatch(/read\.then\(\(\) => \(poll\.busy = false\), \(\) => \(poll\.busy = false\)\);/);
  });

  it("the SO-CRATES job poll: one read at a time, and a 20-minute window skipped ticks cannot stretch", () => {
    const s = src("dashboard-import-changes.js");
    expect(s).toMatch(
      /if \(Date\.now\(\) - startedAt > SOCRATES_POLL_MAX_MS\) return clearInterval\(timer\);/,
    );
    expect(s).toMatch(/if \(busy\) return;\s*busy = true;/);
    expect(s).toMatch(/dfirBackgroundFetch\(url\)/);
    expect(s).toMatch(/finally \{\s*busy = false;\s*\}/);
    expect(s).toMatch(/const SOCRATES_POLL_MAX_MS = 20 \* 60 \* 1000;/);
  });
});
