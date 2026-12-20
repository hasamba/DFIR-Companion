// #3957: files dropped into a closed case wait unimported. The drop banner says so, with the
// server's own sentence (escaped) and no Run/Dismiss buttons; an open case reads exactly as before.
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

async function render(body: Record<string, unknown>) {
  const p = fakePage();
  const api = loadDashboardModule<Api>("dashboard-import-changes.js", [...ESC, "dashboard-drop-held.js"], {
    ...p.globals,
    localStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
    openSettingsTab: () => {},
    renderTimelineEvents: () => {},
    renderIocs: () => {},
    confirm: () => true,
  });
  p.open("CASE-A");
  api.loadDropStatus("CASE-A");
  const req = [...p.requests].reverse().find((r) => r.url.endsWith("/drop-status"))!;
  req.answer(body);
  await drainAll();
  return p.el("dropStatus");
}

describe("drop banner: files waiting in a closed case (#3957)", () => {
  it("shows the closed-case warning with no action buttons", async () => {
    const el = await render({
      status: { pendingRawInputs: [] },
      closedCase: {
        caseStatus: "closed",
        waitingCount: 2,
        warning: "Case is closed — 2 files wait in the drop folder; reopen the case to import them <b>",
      },
    });
    expect(el.style.display).toBe("block");
    expect(el.innerHTML).toContain("Case is closed — 2 files wait in the drop folder; reopen the case");
    expect(el.innerHTML).toContain("&lt;b&gt;");
    expect(el.innerHTML).not.toContain("dropRunAll");
  });

  it("stays hidden for an open case with nothing waiting", async () => {
    const el = await render({ status: { pendingRawInputs: [] } });
    expect(el.style.display).toBe("none");
    expect(el.innerHTML).toBe("");
  });
});
