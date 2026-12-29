import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { drainAll, fakePage, type Pending } from "../helpers/caseSwitchPage.js";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// #3642 part D — four more panels turned a failed read (HTTP 500, a 503 left after the retries, the
// server not answering, a malformed body) into their empty state: the Activity Log ("No activity
// recorded yet."), the Pinned strip ("No findings pinned yet", and every finding card's 📌 went to
// unpinned), the Case Notebook ("No entries yet.") and Fleet → Live monitors ("No live monitors", and
// the LIVE badge went). Same rule as #3502: a failure says so with a Retry and keeps what this case
// had on screen; the empty text only follows a real empty answer; another case's rows never stay.

type Fn = (...a: unknown[]) => unknown;
type Api = Record<string, Fn> & { activeCaseId?: string | null };
type Page = ReturnType<typeof fakePage>;

const ESC = ["dashboard-escape.js", "dashboard-text.js", "dashboard-time.js", "dashboard-values.js"];
const HELPER = "dashboard-load-error.js";
const HOSTILE = { error: "<img src=x onerror=alert(1)>" };

interface Panel {
  name: string;
  file: string;
  preload?: string[];
  extra?: (p: Page) => Record<string, unknown>;
  loader: string;
  endpoint: string;
  errId: string;
  listId: string;
  what: string;
  empty: RegExp;
  /** A real answer whose rows carry the marker. */
  rows(marker: string): unknown;
  emptyAnswer: unknown;
  malformed: unknown;
}

const findings = [
  { id: "f1", severity: "High", title: "AAA finding" },
  { id: "f2", severity: "Low", title: "BBB finding" },
];

const PANELS: Panel[] = [
  {
    name: "Activity Log",
    file: "dashboard-activity-log.js",
    loader: "loadActivityLog",
    endpoint: "/activity-log",
    errId: "activityLogLoadErr",
    listId: "activityLogPanel",
    what: "the activity log",
    empty: /No activity recorded yet/,
    rows: (m) => [{ timestamp: "2026-01-01T00:00:00Z", category: "import", actor: "analyst", detail: m }],
    emptyAnswer: [],
    malformed: { entries: "nope" },
  },
  {
    name: "Pinned strip",
    file: "dashboard-pinned-findings.js",
    extra: () => ({
      render: () => {},
      ICON_PIN: "<svg/>",
      DfirState: { lastState: () => ({ findings }) },
    }),
    loader: "loadPins",
    endpoint: "/pinned-findings",
    errId: "pinnedLoadErr",
    listId: "pinnedList",
    what: "the pinned findings",
    empty: /No findings pinned yet/,
    rows: (m) => ({ pins: [{ findingId: m === "AAA" ? "f1" : "f2" }], limit: 5 }),
    emptyAnswer: { pins: [], limit: 5 },
    malformed: { pins: "f1" },
  },
  {
    name: "Case Notebook",
    file: "dashboard-notebook.js",
    loader: "loadNotebook",
    endpoint: "/notebook",
    errId: "nbLoadErr",
    listId: "nbList",
    what: "the case notebook",
    empty: /No entries yet/,
    rows: (m) => [{ id: `n-${m}`, type: "note", text: m }],
    emptyAnswer: [],
    malformed: { entries: [] },
  },
  {
    name: "Live monitors",
    file: "dashboard-velo-monitors.js",
    preload: ["dashboard-velo-case.js"],
    extra: () => ({ veloEnabled: false }),
    loader: "loadVeloMonitors",
    endpoint: "/monitors",
    errId: "veloMonLoadErr",
    listId: "veloMonitorList",
    what: "the live monitors",
    empty: /No live monitors/,
    rows: (m) => [{ id: `m-${m}`, artifact: m, status: "active", clientId: "C.0001" }],
    emptyAnswer: [],
    malformed: { monitors: [] },
  },
];

function setup(panel: Panel, withHelper = true) {
  const p = fakePage("CASE-A");
  const api = loadDashboardModule<Api>(
    panel.file,
    [...ESC, ...(panel.preload ?? []), ...(withHelper ? [HELPER] : [])],
    { ...p.globals, ...(panel.extra ? panel.extra(p) : {}) },
  );
  const load = (caseId = "CASE-A") => void api[panel.loader](caseId);
  const last = (): Pending => {
    const all = p.requests.filter((r) => r.url.includes(panel.endpoint));
    return all[all.length - 1];
  };
  const list = () => p.el(panel.listId).innerHTML;
  const err = () => p.el(panel.errId).innerHTML;
  const switchTo = (id: string) => p.switchCase(id, api);
  const loaded = async (marker = "AAA", caseId = "CASE-A") => {
    load(caseId);
    last().answer(panel.rows(marker));
    await drainAll();
  };
  return { p, api, load, last, list, err, switchTo, loaded };
}

describe.each(PANELS)("$name: a failed read is not an empty result (#3642)", (panel) => {
  it("a failed first load shows the load error with Retry, not the empty text, escaped", async () => {
    const t = setup(panel);
    t.load();
    t.last().answer(HOSTILE, false, 500);
    await drainAll();
    expect(t.list()).not.toMatch(panel.empty);
    expect(t.err()).toMatch(new RegExp(`Could not load ${panel.what} \\(HTTP 500\\)`));
    expect(t.err()).toContain("Retry");
    expect(t.err()).not.toContain("<img");
    expect(t.err()).toContain("&lt;img");
  });

  it("the server not answering is a load error", async () => {
    const t = setup(panel);
    t.load();
    t.last().fail();
    await drainAll();
    expect(t.list()).not.toMatch(panel.empty);
    expect(t.err()).toMatch(/the server did not answer/);
  });

  it("a malformed 200 is a load error", async () => {
    const t = setup(panel);
    t.load();
    t.last().answer(panel.malformed);
    await drainAll();
    expect(t.list()).not.toMatch(panel.empty);
    expect(t.err()).toMatch(/unexpected answer/);
  });

  it("a real empty answer shows the empty text and no error line", async () => {
    const t = setup(panel);
    t.load();
    t.last().answer(panel.emptyAnswer);
    await drainAll();
    expect(t.list()).toMatch(panel.empty);
    expect(t.err()).toBe("");
  });

  it("a failed refresh of the same case keeps the rows and says it could not refresh", async () => {
    const t = setup(panel);
    await t.loaded("AAA");
    t.load();
    t.last().answer({ error: "busy" }, false, 503);
    await drainAll();
    expect(t.list()).toContain("AAA");
    expect(t.err()).toMatch(new RegExp(`Could not refresh ${panel.what} \\(HTTP 503\\)`));
  });

  it("a failure after a case switch never shows the previous case's rows", async () => {
    const t = setup(panel);
    await t.loaded("AAA");
    t.switchTo("CASE-B");
    t.load("CASE-B");
    t.last().answer({ error: "busy" }, false, 503);
    await drainAll();
    expect(t.list()).not.toContain("AAA");
    expect(t.list()).not.toMatch(panel.empty);
    expect(t.err()).toMatch(new RegExp(`Could not load ${panel.what}`));
  });

  it("case A's error line goes as soon as case B's load starts", async () => {
    const t = setup(panel);
    t.load();
    t.last().answer(HOSTILE, false, 500);
    await drainAll();
    t.switchTo("CASE-B");
    t.load("CASE-B");
    expect(t.err()).toBe("");
  });

  it("a late failure for a case no longer on screen paints nothing", async () => {
    const t = setup(panel);
    t.load();
    t.switchTo("CASE-B");
    t.last().answer(HOSTILE, false, 500);
    await drainAll();
    expect(t.err()).toBe("");
  });

  it("a cancelled case load clears the error line", async () => {
    const t = setup(panel);
    t.load();
    t.last().answer(HOSTILE, false, 500);
    await drainAll();
    t.p.cancel(t.api);
    expect(t.err()).toBe("");
  });

  it("Retry reloads, is disabled while the load is out, and a good answer clears the error", async () => {
    const t = setup(panel);
    t.load();
    t.last().answer(HOSTILE, false, 500);
    await drainAll();
    const before = t.p.requests.length;
    const retry = t.p.el(`${panel.errId}Retry`) as unknown as { onclick: () => void; disabled: boolean };
    retry.onclick();
    expect(t.p.requests.length).toBe(before + 1);
    expect(retry.disabled).toBe(true);
    t.last().answer(panel.rows("AAA"));
    await drainAll();
    expect(t.list()).toContain("AAA");
    expect(t.p.el(panel.errId).style.display).toBe("none");
  });

  it("a reload started elsewhere (a live push) disables the Retry on screen", async () => {
    const t = setup(panel);
    t.load();
    t.last().answer(HOSTILE, false, 500);
    await drainAll();
    const retry = t.p.el(`${panel.errId}Retry`);
    expect(retry.disabled).toBe(false);
    t.load();
    expect(retry.disabled).toBe(true);
  });

  it("without the shared helper a failure is still not the empty text", async () => {
    const t = setup(panel, false);
    t.load();
    t.last().answer("<html>Bad gateway</html>", false, 502);
    await drainAll();
    expect(t.list()).not.toMatch(panel.empty);
  });
});

describe("Pinned strip: the failed state survives redraws (#3642)", () => {
  const pinned = PANELS[1];

  it("a render() after a failed first load does not bring back 'No findings pinned yet'", async () => {
    const t = setup(pinned);
    t.load();
    t.last().answer(HOSTILE, false, 500);
    await drainAll();
    t.api.renderPinned();
    t.api.renderPinned();
    expect(t.list()).not.toMatch(pinned.empty);
    expect(t.list()).toMatch(/Not loaded/);
  });

  it("a failed refresh keeps the 📌 state on the finding cards", async () => {
    const t = setup(pinned);
    await t.loaded("AAA");
    expect(String(t.api.pinBtn("f1"))).toContain(" pinned");
    t.load();
    t.last().answer({ error: "busy" }, false, 503);
    await drainAll();
    expect(String(t.api.pinBtn("f1"))).toContain(" pinned");
    t.api.renderPinned();
    expect(t.list()).toContain("AAA finding");
  });

  it("a good answer after a failure replaces the 'Not loaded' text", async () => {
    const t = setup(pinned);
    t.load();
    t.last().answer(HOSTILE, false, 500);
    await drainAll();
    t.load();
    t.last().answer(pinned.emptyAnswer);
    await drainAll();
    expect(t.list()).toMatch(pinned.empty);
    expect(t.err()).toBe("");
  });
});

describe("Live monitors: a failure keeps the LIVE badge (#3642)", () => {
  const monitors = PANELS[3];

  it("a failed refresh leaves the LIVE badge on screen", async () => {
    const t = setup(monitors);
    await t.loaded("AAA");
    const badge = t.p.el("veloMonitorBadge");
    expect(badge.textContent).toMatch(/LIVE 1/);
    t.load();
    t.last().answer({ error: "busy" }, false, 503);
    await drainAll();
    expect(badge.textContent).toMatch(/LIVE 1/);
    expect(badge.style.display).toBe("");
  });

  it("another case's badge still goes at the switch, even when the new case's read fails", async () => {
    const t = setup(monitors);
    await t.loaded("AAA");
    t.switchTo("CASE-B");
    t.load("CASE-B");
    t.last().fail();
    await drainAll();
    expect(t.p.el("veloMonitorBadge").textContent).toBe("");
  });
});

// #3648 — the empty text is an answer: it appears only after the server answered with an empty
// list. While a read is out (a first open, a case switch) or after a reset with no read coming
// (another case opening, a cancelled load) the list is blank — not "Loading…", which a reset would
// leave on screen forever. The Activity Log already did this; its row is the regression guard.
describe.each(PANELS)("$name: a read in flight is not an empty result (#3648)", (panel) => {
  it("a first load whose read is out shows a blank list, not the empty text", () => {
    const t = setup(panel);
    t.load();
    expect(t.list()).not.toMatch(panel.empty);
  });

  it("a switch shows neither case A's rows nor the empty text until case B answers", async () => {
    const t = setup(panel);
    await t.loaded("AAA");
    t.switchTo("CASE-B");
    t.load("CASE-B");
    expect(t.list()).not.toContain("AAA");
    expect(t.list()).not.toMatch(panel.empty);
    t.last().answer(panel.emptyAnswer);
    await drainAll();
    expect(t.list()).toMatch(panel.empty);
  });

  it("another case opening blanks the list instead of showing the empty text", async () => {
    const t = setup(panel);
    await t.loaded("AAA");
    t.p.open("CASE-B", t.api);
    expect(t.list()).not.toMatch(panel.empty);
  });

  it("a cancelled case load blanks the list instead of showing the empty text", async () => {
    const t = setup(panel);
    await t.loaded("AAA");
    t.p.cancel(t.api);
    expect(t.list()).not.toContain("AAA");
    expect(t.list()).not.toMatch(panel.empty);
  });
});

describe("Live monitors: the LIVE badge still goes on a reset (#3648)", () => {
  const monitors = PANELS[3];
  for (const how of ["open", "cancel"] as const) {
    it(`${how}: the badge is hidden and the list is blank`, async () => {
      const t = setup(monitors);
      await t.loaded("AAA");
      if (how === "open") t.p.open("CASE-B", t.api);
      else t.p.cancel(t.api);
      const badge = t.p.el("veloMonitorBadge");
      expect(badge.textContent).toBe("");
      expect(badge.style.display).toBe("none");
      expect(t.list()).toBe("");
    });
  }
});

describe("Pinned strip: a state push while the pins read is out (#3648)", () => {
  const base = PANELS[1];
  function withState() {
    let state: { findings: typeof findings } | null = null;
    const panel: Panel = {
      ...base,
      extra: () => ({ render: () => {}, ICON_PIN: "<svg/>", DfirState: { lastState: () => state } }),
    };
    const t = setup(panel);
    return { t, setState: (s: typeof state) => (state = s) };
  }

  it("render() before the pins answer does not say 'No findings pinned yet'", () => {
    const { t, setState } = withState();
    setState({ findings });
    t.load();
    t.api.renderPinned();
    t.api.renderPinned();
    expect(t.list()).not.toMatch(base.empty);
  });

  it("pins read before the case state are not reported as no pins; the state then shows them", async () => {
    const { t, setState } = withState();
    t.load();
    t.last().answer(base.rows("AAA"));
    await drainAll();
    t.api.renderPinned();
    expect(t.list()).not.toMatch(base.empty);
    setState({ findings });
    t.api.renderPinned();
    expect(t.list()).toContain("AAA finding");
    expect(t.list()).toContain("pinned-item");
  });
});

describe("Pinned strip: the static page says nothing before the read (#3648)", () => {
  it("#pinnedList ships blank, not with 'No findings pinned yet'", () => {
    const html = readFileSync(join(process.cwd(), "..", "public", "dashboard.html"), "utf8");
    const m = html.match(/<div id="pinnedList"[^>]*>([\s\S]*?)<\/div><\/div>/);
    expect(m).not.toBeNull();
    expect(m![1]).not.toMatch(/No findings pinned yet|pinned-empty/);
  });
});

describe("Pinned strip: hidden while nothing is pinned", () => {
  const pinned = PANELS[1];
  const hidden = (t: ReturnType<typeof setup>) =>
    (t.p.el("pinnedStrip") as unknown as { hidden: boolean }).hidden;

  it("hides for an empty answer and shows once something is pinned", async () => {
    const t = setup(pinned);
    t.load();
    t.last().answer(pinned.emptyAnswer);
    await drainAll();
    expect(hidden(t)).toBe(true);
    await t.loaded("AAA");
    expect(hidden(t)).toBe(false);
  });

  it("shows for a load error, which is written inside the strip", async () => {
    const t = setup(pinned);
    t.load();
    t.last().answer({ error: "busy" }, false, 503);
    await drainAll();
    expect(hidden(t)).toBe(false);
  });
});
