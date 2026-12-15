// #3647: the server lists at most 200 waiting files, but stores the true total beside them. The
// drop banner must report that total, not the length of the capped list, and must say that only
// the first rows are listed. A total from an older server (absent) or a stale/hostile value
// (below the listed rows) never makes the banner read lower than the rows on screen.
import { describe, expect, it } from "vitest";
import { drainAll, fakePage } from "../helpers/caseSwitchPage.js";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

type Api = Record<string, (...args: unknown[]) => unknown>;
const ESC = [
  "dashboard-escape.js",
  "dashboard-time.js",
  "dashboard-text.js",
  "dashboard-glyphs.js",
  "dashboard-values.js",
];

async function render(status: Record<string, unknown>) {
  const p = fakePage();
  const store = new Map<string, string>();
  const api = loadDashboardModule<Api>("dashboard-import-changes.js", [...ESC, "dashboard-drop-held.js"], {
    ...p.globals,
    localStorage: {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => void store.set(k, v),
      removeItem: (k: string) => void store.delete(k),
    },
    openSettingsTab: () => {},
    renderTimelineEvents: () => {},
    renderIocs: () => {},
    confirm: () => true,
  });
  p.open("CASE-A");
  api.loadDropStatus("CASE-A");
  const req = [...p.requests].reverse().find((r) => r.url.endsWith("/drop-status"))!;
  req.answer({ status });
  await drainAll();
  return p.el("dropStatus").innerHTML;
}

const rows = (n: number) =>
  Array.from({ length: n }, (_, i) => ({
    relpath: `host/evt${i}.evtx`,
    ext: ".evtx",
    suggestedTool: "evtxecmd",
    configured: true,
  }));

describe("drop-folder raw-file banner: waiting total past the list cap (#3647)", () => {
  it("reports the stored total and says only the first rows are listed", async () => {
    const html = await render({ pendingRawInputs: rows(200), pendingCount: 350 });
    expect(html).toContain("350 raw files dropped");
    expect(html).toContain("showing the first 200");
    expect(html).toContain("Run tools on these 200 files");
    expect(html).toMatch(/other 150 are listed after this run/);
  });

  it("reads exactly as before when the server sends no total", async () => {
    const html = await render({ pendingRawInputs: rows(3) });
    expect(html).toContain("3 raw files dropped — run a tool on them?");
    expect(html).not.toContain("showing the first");
    expect(html).not.toContain("listed after this run");
  });

  it("never reports fewer files than it lists", async () => {
    const html = await render({ pendingRawInputs: rows(3), pendingCount: 1 });
    expect(html).toContain("3 raw files dropped");
    expect(html).not.toContain("1 raw file");
    expect(html).not.toContain("showing the first");
  });
});
