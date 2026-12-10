import { describe, expect, it } from "vitest";
import { drainAll, fakePage, type Pending } from "../helpers/caseSwitchPage.js";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// #3530 — Collect requests must never hand out another case's request.
//
// Request keys are host|source|window, so two cases can share one (the same workstation, the same
// Security log, the same UTC day). A late answer for case A, or a Copy button still on screen from
// case A, must not put case A's request text (and its "What we need to settle" claim) on the
// clipboard while case B is open.

type Fn = (...a: unknown[]) => unknown;
type Api = Record<string, Fn>;
const KEY = "ws-example-01|security|2026-11-02T00:00:00.000Z|2026-11-03T00:00:00.000Z";
const list = (claim: string, status = "satisfied") => ({
  requests: [{ requestKey: KEY, status, copyText: `What we need to settle: ${claim}` }],
});

function setup() {
  const p = fakePage("CASE-A");
  const slot = {
    textContent: "",
    className: "",
    getAttribute: (n: string) => (n === "data-collect-key" ? KEY : null),
  };
  let clickFn: ((ev: unknown) => void) | null = null;
  const doc = {
    ...(p.globals.document as object),
    querySelectorAll: () => [slot],
    addEventListener: (_t: string, fn: (ev: unknown) => void) => (clickFn = fn),
  };
  const copied: string[] = [];
  const api = loadDashboardModule<Api>(
    "dashboard-collect-requests.js",
    ["dashboard-escape.js", "dashboard-values.js", "dashboard-load-error.js"],
    {
      ...p.globals,
      document: doc,
      navigator: { clipboard: { writeText: async (t: string) => void copied.push(t) } },
    },
  );
  api.initCollectRequests();
  const btn = {
    textContent: "Copy request",
    getAttribute: (n: string) => (n === "data-collect-key" ? KEY : null),
    setAttribute: () => {},
  };
  const click = () => clickFn!({ target: { closest: () => btn } });
  // render() draws the directives of `id` and asks for their statuses.
  const render = (id: string) => api.refreshCollectRequests(id);
  const reads = (id: string): Pending[] =>
    p.requests.filter((r) => r.url === `/cases/${id}/collect-requests`);
  return { p, api, slot, click, render, reads, copied, btn };
}

describe("Collect requests across a case switch (#3530)", () => {
  it("a late answer for case A neither paints nor copies under case B (shared request key)", async () => {
    const { p, slot, click, render, reads, copied } = setup();
    render("CASE-A");
    p.fireTimers(); // A's read is in flight
    p.switchCase("CASE-B");
    render("CASE-B"); // B's debounced read has not started yet
    reads("CASE-A")[0].answer(list("case A's claim"));
    await drainAll();
    expect(slot.textContent).toBe("");

    click();
    await drainAll();
    expect(copied).toEqual([]);
    // Copy reads case B's own list, never case A's.
    const bRead = reads("CASE-B")[0];
    expect(bRead).toBeDefined();
    bRead.answer(list("case B's claim"));
    await drainAll();
    expect(copied).toEqual(["What we need to settle: case B's claim"]);
  });

  it("a Copy button left from case A does nothing after #caseId moved to B, until B renders", async () => {
    const { p, click, render, reads, copied } = setup();
    render("CASE-A");
    p.fireTimers();
    reads("CASE-A")[0].answer(list("case A's claim"));
    await drainAll();

    p.switchCase("CASE-B"); // case connect sets #caseId before B's state renders
    const before = p.requests.length;
    click();
    await drainAll();
    expect(copied).toEqual([]);
    expect(p.requests.length).toBe(before);

    render("CASE-B");
    p.fireTimers();
    reads("CASE-B")[0].answer(list("case B's claim"));
    await drainAll();
    click();
    await drainAll();
    expect(copied).toEqual(["What we need to settle: case B's claim"]);
  });

  it("a case-B Copy click on the cached A list never uses it, even when the timer has not fired", async () => {
    const { p, click, render, reads, copied } = setup();
    render("CASE-A");
    p.fireTimers();
    reads("CASE-A")[0].answer(list("case A's claim"));
    await drainAll();
    p.switchCase("CASE-B");
    render("CASE-B");
    click();
    await drainAll();
    expect(copied).toEqual([]);
    reads("CASE-B")[0].answer(list("case B's claim"));
    await drainAll();
    expect(copied).toEqual(["What we need to settle: case B's claim"]);
  });

  it("A -> B -> A: the first A read, answered late, is dropped", async () => {
    const { p, slot, render, reads } = setup();
    render("CASE-A");
    p.fireTimers();
    p.switchCase("CASE-B");
    render("CASE-B");
    p.switchCase("CASE-A");
    render("CASE-A");
    reads("CASE-A")[0].answer(list("old A answer"));
    await drainAll();
    expect(slot.textContent).toBe("");
  });

  it("an old timer for case A starts no read once case B is on screen", async () => {
    const { p, render, reads } = setup();
    render("CASE-A");
    p.switchCase("CASE-B"); // no render yet; A's debounce is still queued
    p.fireTimers();
    await drainAll();
    expect(reads("CASE-A")).toHaveLength(0);
  });

  it("a case reset drops case A's in-flight answer before any render", async () => {
    const { p, slot, render, reads, click, copied } = setup();
    render("CASE-A");
    p.fireTimers();
    p.open("CASE-B");
    reads("CASE-A")[0].answer(list("case A's claim"));
    await drainAll();
    expect(slot.textContent).toBe("");
    click(); // A's button is still drawn; B has not rendered
    await drainAll();
    expect(copied).toEqual([]);
  });

  it("a pending Copy does not land after cancel and reopening the same case", async () => {
    const { p, render, reads, click, copied } = setup();
    render("CASE-A");
    click(); // nothing cached: Copy reads the list itself
    const copyRead = reads("CASE-A")[0];
    p.cancel();
    p.open("CASE-A");
    copyRead.answer(list("case A's claim"));
    await drainAll();
    expect(copied).toEqual([]);
  });

  it("a failed first read for case B says coverage is unknown, never case A's status", async () => {
    const { p, slot, render, reads } = setup();
    render("CASE-A");
    p.fireTimers();
    reads("CASE-A")[0].answer(list("case A's claim"));
    await drainAll();
    expect(slot.textContent).toMatch(/covered by a later import/);
    p.switchCase("CASE-B");
    render("CASE-B");
    p.fireTimers();
    reads("CASE-B")[0].answer({ error: "boom" }, false, 500);
    await drainAll();
    expect(slot.textContent).toBe("coverage unknown — could not load");
  });

  it("reopening the same case keeps its last good coverage when the next read fails (#3502)", async () => {
    const { p, slot, render, reads } = setup();
    render("CASE-A");
    p.fireTimers();
    reads("CASE-A")[0].answer(list("case A's claim"));
    await drainAll();
    p.open("CASE-A");
    render("CASE-A");
    p.fireTimers();
    reads("CASE-A").at(-1)!.answer({ error: "boom" }, false, 500);
    await drainAll();
    expect(slot.textContent).toBe("covered by a later import · could not refresh");
  });
});
