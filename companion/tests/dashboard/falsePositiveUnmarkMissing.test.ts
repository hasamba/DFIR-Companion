// #3882: un-mark on a marker that is already gone (stale tab, a second analyst, a double click) now
// answers 404. The dashboard read any non-OK answer as "un-mark failed — restart the companion
// server", and a 200 always posted an "un-marked false positive" audit comment. On a 404 it reloads
// the marker list so the stale row goes, says "already un-marked", and posts no audit comment.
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
  "dashboard-fragments.js",
  "dashboard-filters.js",
  "dashboard-ioc.js",
];

function page() {
  const p = fakePage();
  const audits: string[] = [];
  const opened: unknown[][] = [];
  const docClicks: ((e: unknown) => void)[] = [];
  const doc = {
    ...(p.globals.document as object),
    addEventListener: (_t: string, fn: (e: unknown) => void) => docClicks.push(fn),
  };
  const api = loadDashboardModule<Api>("dashboard-exposure-fp.js", ESC, {
    ...p.globals,
    document: doc,
    render: () => {},
    fpMarkers: [],
    fpReasonFilter: "",
    qaAudit: (_c: string, _k: string, _t: string, text: string) => audits.push(text),
    qaResolveIocId: (r: string) => r,
    openFalsePositiveModal: (...args: unknown[]) => opened.push(args),
  });
  api.initExposureFp();
  const click = (selector: string, dataset: Record<string, string>) => {
    const target = { closest: (sel: string) => (sel === selector ? { dataset } : null) };
    docClicks.forEach((fn) => fn({ target }));
  };
  const clickUnmark = (id: string) => click(".unfp-btn", { id });
  return { p, api, audits, opened, click, clickUnmark };
}

const STALE = { id: "event:e1", kind: "event", ref: "e1", markedAt: "2020-01-01T00:00:00Z" };

async function shown(p: ReturnType<typeof fakePage>, api: Api) {
  api.loadFalsePositives("CASE-A");
  p.requests[p.requests.length - 1].answer([STALE]);
  await drainAll();
}

describe("un-mark of a marker that is already gone (#3882)", () => {
  it("reloads the list, says 'already un-marked', posts no audit comment", async () => {
    const { p, api, audits, clickUnmark } = page();
    await shown(p, api);
    clickUnmark("event:e1");
    const remove = p.requests.length - 1;
    expect(p.requests[remove].url).toContain("/false-positive/remove");
    p.requests[remove].answer({ error: "false-positive marker not found" }, false, 404);
    await drainAll();

    const reload = p.requests.length - 1;
    expect(reload).toBeGreaterThan(remove);
    expect(p.requests[reload].url).toMatch(/\/false-positive$/);
    p.requests[reload].answer([]);
    await drainAll();

    expect(audits).toEqual([]);
    expect(p.el("status").textContent).toContain("already un-marked");
    expect(p.el("status").textContent).not.toContain("restart");
    expect(p.el("false-positive").innerHTML).not.toContain("e1");
  });

  it("a real un-mark still posts its audit comment", async () => {
    const { p, api, audits, clickUnmark } = page();
    await shown(p, api);
    clickUnmark("event:e1");
    p.requests[p.requests.length - 1].answer([]);
    await drainAll();
    expect(audits).toEqual(["un-marked false positive: e1"]);
  });

  it("any other failure still says it failed", async () => {
    const { p, api, audits, clickUnmark } = page();
    await shown(p, api);
    clickUnmark("event:e1");
    p.requests[p.requests.length - 1].answer({ error: "boom" }, false, 500);
    await drainAll();
    expect(audits).toEqual([]);
    expect(p.el("status").textContent).toContain("un-mark failed");
  });
});

// #4192: the key of a mark on a rule finding ends in the finding's id, which is not part of its title.
describe("a mark on one of two findings with one title", () => {
  const TITLE = "Script commands on SRV-DEMO: 2 found";
  const MARK = {
    id: `finding:${TITLE.toLowerCase()}#f-cmd-e6`,
    kind: "finding",
    ref: TITLE,
    findingId: "f-cmd-e6",
    markedAt: "2020-01-01T00:00:00Z",
  };

  async function open() {
    const t = page();
    t.api.loadFalsePositives("CASE-A");
    t.p.requests[t.p.requests.length - 1].answer([MARK]);
    await drainAll();
    return t;
  }

  it("opens the mark dialog with the id the card's button carries", async () => {
    const { click, opened } = await open();
    click(".fp-btn", { kind: "finding", ref: TITLE, label: TITLE, findingId: "f-cmd-e6" });
    expect(opened).toEqual([["finding", TITLE, TITLE, [], null, "f-cmd-e6"]]);
  });

  it("shows the finding's id beside the title", async () => {
    const { p } = await open();
    expect(p.el("false-positive").innerHTML).toContain(">f-cmd-e6<");
  });

  it("names the title alone in the un-mark audit comment", async () => {
    const { p, audits, clickUnmark } = await open();
    clickUnmark(MARK.id);
    p.requests[p.requests.length - 1].answer([]);
    await drainAll();
    expect(audits).toEqual([`un-marked false positive: ${TITLE}`]);
  });
});
