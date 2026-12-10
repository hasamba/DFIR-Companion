// The drop-folder "N raw files dropped — run a tool on them?" banner. Files waiting for a tool stay
// in drop/, so every later sweep's drop_status_changed reload lists them again. Dismiss used to
// only hide the banner, so it came straight back with the same file names while the analyst kept
// dropping files. Dismiss now holds for the files it was pressed on; a new waiting file raises it
// again, and opening another case starts afresh.
import { describe, expect, it } from "vitest";
import { drainAll, fakePage } from "../helpers/caseSwitchPage.js";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

type Page = ReturnType<typeof fakePage>;
type Api = Record<string, (...args: unknown[]) => unknown> & { activeCaseId?: string | null };
const ESC = [
  "dashboard-escape.js",
  "dashboard-time.js",
  "dashboard-text.js",
  "dashboard-glyphs.js",
  "dashboard-values.js",
];

function setup() {
  const p = fakePage();
  const api = loadDashboardModule<Api>("dashboard-import-changes.js", [...ESC, "dashboard-drop-held.js"], {
    ...p.globals,
    openSettingsTab: () => {},
    renderTimelineEvents: () => {},
    renderIocs: () => {},
    confirm: () => true,
  });
  return { p, api };
}

const waiting = (...names: string[]) => names.map((relpath) => ({ relpath, ext: "", configured: false }));

/** One drop-status reload for CASE-A that answers with these waiting files. */
async function reload(p: Page, api: Api, files: { relpath: string }[]) {
  api.loadDropStatus("CASE-A");
  const req = [...p.requests].reverse().find((r) => r.url.endsWith("/drop-status"))!;
  req.answer({ status: { pendingRawInputs: files } });
  await drainAll();
}

const shown = (p: Page) => p.el("dropStatus").style.display === "block";
const dismiss = (p: Page) => (p.el("dropDismiss") as unknown as { onclick: () => void }).onclick();

describe("drop-folder raw-file banner: Dismiss", () => {
  it("stays dismissed when a later sweep lists the same files again", async () => {
    const { p, api } = setup();
    await reload(p, api, waiting("a", "b"));
    expect(shown(p)).toBe(true);
    dismiss(p);
    expect(shown(p)).toBe(false);
    await reload(p, api, waiting("a", "b"));
    expect(shown(p)).toBe(false);
    await reload(p, api, waiting("b")); // one of them left drop/
    expect(shown(p)).toBe(false);
  });

  it("comes back when a new file starts waiting", async () => {
    const { p, api } = setup();
    await reload(p, api, waiting("a"));
    dismiss(p);
    await reload(p, api, waiting("a", "c"));
    expect(shown(p)).toBe(true);
  });

  it("comes back for a file that left drop/ and was dropped again", async () => {
    const { p, api } = setup();
    await reload(p, api, waiting("a"));
    dismiss(p);
    await reload(p, api, []);
    await reload(p, api, waiting("a"));
    expect(shown(p)).toBe(true);
  });
});
