// #3620 (case-open half): reads the page sends while the case-load overlay closes go through the
// page's four-lane cap, so the analyst's first click after the overlay finds a free connection. Each
// read holds a "loading" lock; a pooled read abandoned by a case switch or reconnect never settles,
// so the lock is dropped when the page announces the abandonment and the next trigger reads again.
// All data synthetic.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

const ABANDONED = "dfir:panel-requests-abandoned";
const src = (f: string) => readFileSync(new URL(`../../../public/js/${f}`, import.meta.url), "utf8");

interface OosApi {
  paintAttackPathOos(): void;
}

function loadOos() {
  const listeners = new Map<string, Array<() => void>>();
  const pooled: Array<{ key: string; caseId: string }> = [];
  const calls: string[] = [];
  const box = {
    dataset: {} as Record<string, string>,
    querySelectorAll: () => [],
    querySelector: () => null,
  };
  const root = { querySelectorAll: (s: string) => (s === ".ap" ? [box] : []), querySelector: () => box };
  const api = loadDashboardModule<OosApi>("dashboard-oos-filter.js", [], {
    activeCaseId: "c1",
    document: { getElementById: (id: string) => (id === "attackerPath" ? root : null) },
    localStorage: { getItem: () => null, setItem: () => {} },
    DfirState: { lastFt: () => [] },
    renderTimelineEvents: () => {},
    addEventListener: (type: string, fn: () => void) => {
      listeners.set(type, [...(listeners.get(type) ?? []), fn]);
    },
    // A slow case: the read never answers in this test.
    fetch: (url: string) => {
      calls.push(url);
      return new Promise(() => {});
    },
    DfirCaseLoadProgress: {
      runPanelReload: (key: string, caseId: string, loader: () => unknown) => {
        pooled.push({ key, caseId });
        loader();
      },
    },
  });
  const abandon = () => (listeners.get(ABANDONED) ?? []).forEach((fn) => fn());
  return { api, pooled, calls, abandon };
}

describe("case-open reads under the four-lane cap (#3620)", () => {
  it("the Attack Path's out-of-scope host read goes through the cap, once while it is in flight", () => {
    const { api, pooled, calls } = loadOos();
    api.paintAttackPathOos();
    api.paintAttackPathOos(); // a second redraw while the read is in flight asks nothing new
    expect(pooled).toEqual([{ key: "oosHosts", caseId: "c1" }]);
    expect(calls).toEqual(["/cases/c1/host-scope"]);
  });

  it("an abandoned read drops the lock, so the next redraw reads again instead of waiting forever", () => {
    const { api, pooled, calls, abandon } = loadOos();
    api.paintAttackPathOos();
    abandon(); // a reconnect to the same case abandons the pooled read; it never settles
    api.paintAttackPathOos();
    expect(pooled).toHaveLength(2);
    expect(calls).toEqual(["/cases/c1/host-scope", "/cases/c1/host-scope"]);
  });

  it("Watson's case-open chat load and its mirror follow-up go through the cap", () => {
    const w = src("dashboard-watson.js");
    expect(w).toMatch(
      /\(window\.watsonPooled \|\| \(\(k, id, f\) => f\(\)\)\)\("watson", currentCase\(\), \(\) => loadWatson\(null, true\)\)/,
    );
    expect(w).toMatch(
      /\(window\.watsonPooled \|\| \(\(k, i, f\) => f\(\)\)\)\("watsonMirrors", id, \(\) => watsonMirrorRefresh\(id\)\)/,
    );
    // The case-open load sets wLoaded before its read: an abandonment must drop it.
    expect(w).toMatch(/addEventListener\("dfir:panel-requests-abandoned", \(\) => \(wLoaded = null\)\)/);
  });

  it("the ATT&CK catalogue read takes a page-wide lane (no case abandons it) and an abandonment frees its lock", () => {
    const m = src("dashboard-mitre-matrix.js");
    expect(m).toMatch(/dfirBackgroundRead\("attackCatalogue", readCatalogue\)/);
    expect(m).not.toMatch(/runPanelReload\("attackCatalogue"/);
    expect(m).toMatch(/addEventListener\("dfir:panel-requests-abandoned"[\s\S]{0,200}mmLoading = false/);
  });

  it("the background-jobs refresh reads the cockpit through the cap, and a dropped run never holds it", () => {
    const j = src("dashboard-jobs.js");
    expect(j).toMatch(/await Promise\.all\(\[jobsRead, refreshCockpit\(cid, since\)\]\)/);
    // Both ways to read it, for a change and for the list sent on connect, use the pooled read.
    expect(j).toMatch(
      /return pooledCockpit\(cid\);\s*cockpitReadSince\(cid, since, \(\) => pooledCockpit\(cid\)\);/,
    );
    expect(j).toMatch(/runPanelReload\("jobCockpit", cid, \(\) => \{\s*out = loadCockpit\(cid\);/);
    // A run the reloader drops never starts its loader: nothing to wait for.
    expect(j).toMatch(/return out \|\| Promise\.resolve\(\);/);
  });

  it("the AI agent panel's case-open render reads through the cap; the analyst's own renders stay direct", () => {
    const a = src("dashboard-ai-agent.js");
    const c = src("dashboard-case-connect.js");
    expect(c).toMatch(/loadAiAgentPanel\(caseId, true\)/); // the case-open loader asks for the automatic render
    expect(a).toMatch(/const get = auto && caseId \? \(u\) => pooledGet\(caseId, u\) : call;/);
    expect(a).toMatch(/runPanelReload\("aiAgent", caseId, \(\) => \{\s*out = call\(url\);/);
    // The endpoint list, the run list and the first automatic status checks use the render's reader.
    expect(a).toMatch(/show\(await get\(listUrl\)\)/);
    expect(a).toMatch(/await get\(runsUrl\(caseId\)\)/);
    expect(a).toMatch(/if \(autoStatus\) void checkStatus\(get\);/);
    // The button and the re-render after an action pass no flag.
    expect(a).toMatch(/const again = \(\) => renderPanel\(box, caseId\);/);
    expect(a).toMatch(/loadAiAgentPanel\(caseNow\(\)\);/);
  });

  it("the AI status read goes through the cap with one in flight and one queued, however many ask", () => {
    // A large case showed three copies in flight for minutes, outside the cap, starving a click.
    const st = src("dashboard-ai-status.js");
    expect(st).toMatch(/runLatestPanelReload\("aiState", caseId, \(\) => readAiState\(caseId, read\)\)/);
    // A newer refresh does not void the read in flight; only an older answer than the one painted drops.
    expect(st).toMatch(
      /if \(seq !== aiStateSeq \|\| read < aiPaintedRead \|\| caseId !== activeCaseId\) return;/,
    );
    // The counter a push moves is read when the read starts; a painted correction moves it again,
    // so an older held-skip answer still in flight is dropped (syncHeldSkip).
    expect(st).toMatch(/async function readAiState\(caseId, read\) \{\s*const seq = aiStateSeq;/);
    expect(st).toMatch(/aiPaintedRead = read;\s*aiStateSeq\+\+;/);
    expect(st).toMatch(/async function readAiState\(caseId/);
    // A read that follows the analyst's own action goes out at once.
    expect(st).toMatch(
      /if \(!\(opts && opts\.now\) && lanes && typeof lanes\.runLatestPanelReload === "function"\)/,
    );
    expect(st.match(/refreshAiState\(caseId, \{ now: true \}\)/g)).toHaveLength(2); // held-screenshot Skip, its 409
    const pr = src("dashboard-presidio.js");
    expect(pr.match(/refreshAiState\(caseId, \{ now: true \}\)/g)).toHaveLength(3); // Approve, Suppress, Skip all
    expect(src("dashboard-search-scope.js")).toMatch(/refreshAiState\(caseId, \{ now: true \}\)/);
  });

  it("an AI agent run card's minute re-check takes a page-wide lane; Check again stays direct", () => {
    const a = src("dashboard-ai-agent.js");
    expect(a).toMatch(/dfirBackgroundRead\("aiAgentStatus", \(\) => call\(u\)\)/);
    expect(a).toMatch(
      /setTimeout\(\(\) => card\.isConnected && void checkStatus\(bgRead\), STATUS_RECHECK_MS\)/,
    );
    expect(a).toMatch(/again\.addEventListener\("click", \(\) => void checkStatus\(\)\)/);
  });
});
