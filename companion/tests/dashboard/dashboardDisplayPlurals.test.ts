import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { drainAll, fakePage } from "../helpers/caseSwitchPage.js";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// The server writes "7 finding(s) reference this host" into the stored criterion. The panel shows a
// real plural; the stored text (which the AI prompt also reads) stays as it is.
const panel = loadDashboardModule<{ renderHostScope(ledger: unknown): string }>("dashboard-host-scope.js", [
  "dashboard-escape.js",
]);

const ledger = (detail: string) => ({
  hosts: [
    {
      name: "ACME-DC01",
      computedStatus: "suspected",
      effectiveStatus: "suspected",
      presence: "collected",
      events: 1,
      sources: [],
      eligibility: { eligible: false, criteria: [{ met: false, detail }] },
    },
  ],
  counts: {},
  gaps: [],
});

describe("host scope criteria use real plurals", () => {
  it.each([
    ["1 finding(s) reference this host", "1 finding references this host"],
    ["7 finding(s) reference this host", "7 findings reference this host"],
  ])("%s", (stored, shown) => {
    const html = panel.renderHostScope(ledger(stored));
    expect(html).toContain(shown);
    expect(html).not.toContain("(s)");
  });
});

// Found by /qa on 2026-12-29: counts the first plurals pass missed.
async function shown(file: string, load: string, panelId: string, answer: unknown): Promise<string> {
  const p = fakePage("CASE-A");
  const api = loadDashboardModule<Record<string, (caseId: string) => unknown>>(
    file,
    ["dashboard-escape.js", "dashboard-values.js", "dashboard-load-error.js"],
    {
      ...p.globals,
      DfirPanelDefer: { ...(p.globals.DfirPanelDefer as object), skip: () => false },
      DfirState: { lastFt: () => [] },
      _hasActiveFilter: () => false,
      KC_SEV_COLOR: {},
      lastIocs: [],
    },
  );
  api[load]("CASE-A");
  p.requests[p.requests.length - 1].answer(answer);
  await drainAll();
  return String(p.el(panelId).innerHTML);
}

describe("panel counts use real plurals", () => {
  it.each([
    [0, "only 0 assets;"],
    [1, "only 1 asset;"],
  ])("Timeline Anomalies with %i assets", async (assetCount, text) => {
    const empty = { anomalies: [], bucketMinutes: 15, spikeFactor: 5, selfFactor: 5, assetCount };
    expect(await shown("dashboard-anomalies.js", "loadAnomalies", "anomalies", empty)).toContain(text);
  });

  it.each([
    [1, "⊕1 IOC<"],
    [2, "⊕2 IOCs<"],
  ])("Host & Account Ranking with %i connective IOCs", async (connectiveIocs, text) => {
    const ranks = [
      { type: "host", name: "ACME-DC01", score: 9, critical: 1, connectiveIocs, eventIds: [], iocIds: [] },
    ];
    const answer = { ranks, suggestedWindow: { start: null, end: null }, topHosts: [] };
    expect(await shown("dashboard-host-ranking.js", "loadHostRanking", "hostRanking", answer)).toContain(
      text,
    );
  });

  // render() has no behavioural harness, so this checks the one call that writes the log line.
  it("the Investigation Log converts the stored import text, like the Activity Log", () => {
    const render = readFileSync(new URL("../../../public/js/dashboard-render.js", import.meta.url), "utf8");
    expect(render).toContain("html: esc(countText(t.description))");
  });
});
