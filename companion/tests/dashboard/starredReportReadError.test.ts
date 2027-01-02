// A saved starred report that cannot be read must say so, not leave the panel empty as if none was saved.
import { describe, it, expect } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

const PRELOAD = [
  "dashboard-state.js",
  "dashboard-escape.js",
  "dashboard-time.js",
  "dashboard-timeline-view.js",
];
const settle = () => new Promise((r) => setTimeout(r, 0));

async function load(status: number, body: unknown) {
  const panel = { hidden: true, innerHTML: "" };
  const elements: Record<string, unknown> = { caseId: { value: "A" }, stAiPanel: panel };
  const api = loadDashboardModule<{ loadSavedStarredReport(c: string): void }>(
    "dashboard-super-timeline.js",
    PRELOAD,
    {
      URLSearchParams,
      document: {
        getElementById: (id: string) => elements[id] ?? null,
        addEventListener: () => {},
        querySelectorAll: () => [],
      },
      fetch: () => Promise.resolve({ ok: status < 400, status, json: () => Promise.resolve(body) }),
    },
  );
  api.loadSavedStarredReport("A");
  await settle();
  await settle();
  return panel;
}

describe("loading the saved starred report", () => {
  it("shows the read failure", async () => {
    const panel = await load(500, { error: "permission denied" });
    expect(panel.hidden).toBe(false);
    expect(panel.innerHTML).toContain("could not be read: permission denied");
  });

  it("stays hidden when nothing was saved or the store is not configured", async () => {
    expect((await load(200, null)).hidden).toBe(true);
    expect((await load(501, { error: "not configured" })).hidden).toBe(true);
  });
});
