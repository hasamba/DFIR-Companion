// The drop-folder "N raw files dropped — run a tool on them?" banner. Files waiting for a tool stay
// in drop/, so every later sweep's drop_status_changed reload lists them again. Dismiss used to
// only hide the banner, so it came straight back with the same file names while the analyst kept
// dropping files. Dismiss now holds for the files it was pressed on; a new waiting file raises it
// again. Dismiss is remembered per case in localStorage, so it survives reopening the case and a reload.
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

/** A working localStorage; pass the same one to two setups to model a reload. */
function memoryStorage() {
  const m = new Map<string, string>();
  return {
    getItem: (k: string) => (m.has(k) ? m.get(k)! : null),
    setItem: (k: string, v: string) => void m.set(k, String(v)),
    removeItem: (k: string) => void m.delete(k),
    keys: () => [...m.keys()],
  };
}

function setup(storage = memoryStorage()) {
  const p = fakePage();
  const api = loadDashboardModule<Api>("dashboard-import-changes.js", [...ESC, "dashboard-drop-held.js"], {
    ...p.globals,
    localStorage: storage,
    openSettingsTab: () => {},
    renderTimelineEvents: () => {},
    renderIocs: () => {},
    confirm: () => true,
  });
  return { p, api };
}

const waiting = (...names: string[]) => names.map((relpath) => ({ relpath, ext: "", configured: false }));

/** One drop-status reload for CASE-A that answers with these waiting files. */
async function reload(p: Page, api: Api, files: { relpath: string }[], caseId = "CASE-A") {
  if (p.el("caseId").value !== caseId) p.open(caseId);
  api.loadDropStatus(caseId);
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

  it("stays dismissed after the page reloads", async () => {
    const storage = memoryStorage();
    const first = setup(storage);
    await reload(first.p, first.api, waiting("a", "b"));
    dismiss(first.p);
    const second = setup(storage);
    await reload(second.p, second.api, waiting("a", "b"));
    expect(shown(second.p)).toBe(false);
  });

  it("stays dismissed after opening another case and coming back", async () => {
    const { p, api } = setup();
    await reload(p, api, waiting("a"));
    dismiss(p);
    await reload(p, api, waiting("a"), "CASE-B");
    expect(shown(p)).toBe(true); // another case's files are its own, even with the same name
    await reload(p, api, waiting("a"));
    expect(shown(p)).toBe(false);
  });

  it("forgets the stored dismissal once the files leave drop/", async () => {
    const storage = memoryStorage();
    const { p, api } = setup(storage);
    await reload(p, api, waiting("a"));
    dismiss(p);
    await reload(p, api, []);
    expect(storage.keys()).toEqual([]);
  });

  it("still works when localStorage throws", async () => {
    const broken = {
      getItem: () => {
        throw new Error("denied");
      },
      setItem: () => {
        throw new Error("denied");
      },
      removeItem: () => {
        throw new Error("denied");
      },
      keys: () => [],
    };
    const { p, api } = setup(broken);
    await reload(p, api, waiting("a"));
    expect(shown(p)).toBe(true);
    dismiss(p);
    await reload(p, api, waiting("a"));
    expect(shown(p)).toBe(false);
  });
});
