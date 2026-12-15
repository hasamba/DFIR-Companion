// "Loading in background" header chip (#3626).
//
// After the case-load overlay closes, the ~60 secondary panels keep loading; on a large case the
// server admits their reads a few at a time, so some arrive minutes later. The chip says so while
// they wait, lists them on hover, says when the server is short of memory, and goes away when every
// panel has answered. It shows only once a load has been slow for two seconds, so small cases never
// see it flash.
import { describe, it, expect } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

class FakeEl {
  hidden = true;
  textContent = "";
  title = "";
  value = "";
  attrs: Record<string, string> = {};
  classes = new Set<string>();
  kids: Record<string, FakeEl> = {};
  classList = {
    toggle: (c: string, on: boolean) => (on ? this.classes.add(c) : this.classes.delete(c)),
    remove: (c: string) => this.classes.delete(c),
  };
  setAttribute(k: string, v: string) {
    this.attrs[k] = v;
  }
  querySelector(sel: string) {
    return this.kids[sel] ?? null;
  }
}

interface Api {
  paint(t: unknown): void;
  hide(): void;
  panelLabel(k: string): string;
  waitingPanels(t: unknown): string[];
  chipLabel(memory: boolean): string;
  chipCount(n: number): string;
  chipTip(names: string[], memory: boolean): string;
}

function harness(memoryAnswers: Array<boolean | "fail"> = []) {
  const chip = new FakeEl();
  chip.kids[".bgl-label"] = new FakeEl();
  chip.kids[".bgl-count"] = new FakeEl();
  const live = new FakeEl();
  const caseBox = new FakeEl();
  caseBox.value = "st1";
  const timers: Array<{ fn: () => void; ms: number; id: number; live: boolean }> = [];
  let nextId = 1;
  const probes: Array<{ url: string; init: RequestInit }> = [];
  const doc = {
    hidden: false,
    getElementById: (id: string) =>
      id === "bgLoadChip" ? chip : id === "caseId" ? caseBox : id === "bgLoadChipLive" ? live : null,
    addEventListener: () => undefined,
  };
  const sandbox = loadDashboardModule<{ DfirBackgroundLoad: Api }>("dashboard-background-load.js", [], {
    document: doc,
    setTimeout: (fn: () => void, ms: number) => {
      const t = { fn, ms, id: nextId++, live: true };
      timers.push(t);
      return t.id;
    },
    clearTimeout: (id: number) => {
      const t = timers.find((x) => x.id === id);
      if (t) t.live = false;
    },
    fetch: async (url: string, init: RequestInit) => {
      probes.push({ url, init });
      const answer = memoryAnswers.shift() ?? false;
      if (answer === "fail") throw new Error("offline");
      return new Response(null, { status: 200, headers: answer ? { "X-DFIR-Read-Memory-Wait": "1" } : {} });
    },
  });
  /** Fire every live timer of exactly `ms`, in order. */
  const fire = (ms: number) => {
    for (const t of timers.filter((x) => x.live && x.ms === ms)) {
      t.live = false;
      t.fn();
    }
  };
  const settle = () => new Promise((r) => setTimeout(r, 0));
  return { api: sandbox.DfirBackgroundLoad, chip, live, timers, probes, fire, settle };
}

const tally = (names: string[], settled: string[] = []) => ({
  total: names.length,
  names,
  settled: new Set(settled),
  failed: new Set<string>(),
});

describe("background load chip (#3626)", () => {
  it("says how many panels wait, singular and plural, and names the memory wait", () => {
    const { api } = harness();
    expect(api.chipCount(1)).toBe("1 panel waiting");
    expect(api.chipCount(6)).toBe("6 panels waiting");
    expect(api.chipLabel(false)).toBe("Loading in background —");
    expect(api.chipLabel(true)).toBe("Server short of memory, panels load one at a time —");
  });

  it("lists the waiting panels by name on hover, capped with a count of the rest", () => {
    const { api } = harness();
    const names = Array.from({ length: 15 }, (_, i) => `panel${i}`);
    const tip = api.chipTip(["geoMap", "iocProvenanceChains", "hostRanking"], false);
    expect(tip).toContain("Still waiting: Geographic map, IOC provenance chains, Host ranking.");
    expect(api.chipTip(names, true)).toMatch(/^The server is short of memory, so panels load one at a time/);
    expect(api.chipTip(names, false)).toMatch(/, and 3 more\.$/);
  });

  it("counts only the panels that have not answered, each once", () => {
    const { api } = harness();
    expect(api.waitingPanels(tally(["a", "b", "c", "b"], ["a"]))).toEqual(["b", "c"]);
    expect(api.waitingPanels(null)).toEqual([]);
  });

  it("stays hidden for a fast load: everything answered before the two-second mark", () => {
    const { api, chip, fire } = harness();
    const t = tally(["geoMap", "hostRanking"]);
    api.paint(t);
    t.settled.add("geoMap");
    t.settled.add("hostRanking");
    api.paint(t);
    fire(2000);
    expect(chip.hidden).toBe(true);
  });

  it("shows after two seconds even when nothing has answered yet, and hides when the last one does", async () => {
    const { api, chip, fire, settle, probes } = harness();
    const t = tally(["geoMap", "hostRanking", "swimlane"]);
    api.paint(t); // the fan-out's first report, before any panel answered
    expect(chip.hidden).toBe(true);
    fire(2000);
    expect(chip.hidden).toBe(false);
    expect(chip.kids[".bgl-label"].textContent).toBe("Loading in background — ");
    expect(chip.kids[".bgl-count"].textContent).toBe("3 panels waiting");
    expect(chip.title).toContain("Geographic map, Host ranking, Host swimlanes");
    fire(0);
    await settle();
    expect(probes[0].url).toBe("/cases/st1/lock-status");
    expect(probes[0].init.method).toBe("HEAD");
    t.settled.add("geoMap");
    api.paint(t);
    expect(chip.kids[".bgl-count"].textContent).toBe("2 panels waiting");
    t.settled.add("hostRanking");
    t.settled.add("swimlane");
    api.paint(t);
    expect(chip.hidden).toBe(true);
    expect(chip.kids[".bgl-count"].textContent).toBe("");
  });

  it("says the server is short of memory while the probe reports it, and drops it when it ends", async () => {
    const { api, chip, fire, settle } = harness([true, false]);
    api.paint(tally(["geoMap"]));
    fire(2000);
    fire(0);
    await settle();
    expect(chip.kids[".bgl-label"].textContent).toBe("Server short of memory, panels load one at a time — ");
    expect(chip.classes.has("bgl-memory")).toBe(true);
    fire(5000);
    await settle();
    expect(chip.kids[".bgl-label"].textContent).toBe("Loading in background — ");
    expect(chip.classes.has("bgl-memory")).toBe(false);
  });

  it("tells a screen reader when it appears and when the memory wording changes, not on every count", async () => {
    const { api, live, fire, settle } = harness([true]);
    const t = tally(["geoMap", "hostRanking"]);
    api.paint(t);
    fire(2000);
    expect(live.textContent).toMatch(/^Panels are still loading in the background/);
    live.textContent = "(read)";
    t.settled.add("geoMap");
    api.paint(t);
    expect(live.textContent).toBe("(read)"); // a count change is not re-announced
    fire(0);
    await settle();
    expect(live.textContent).toMatch(/^The server is short of memory/);
    api.hide();
    expect(live.textContent).toBe("");
  });

  it("a failed probe says nothing about memory rather than something stale", async () => {
    const { api, chip, fire, settle } = harness([true, "fail"]);
    api.paint(tally(["geoMap"]));
    fire(2000);
    fire(0);
    await settle();
    expect(chip.classes.has("bgl-memory")).toBe(true);
    fire(5000);
    await settle();
    expect(chip.classes.has("bgl-memory")).toBe(false);
  });

  it("a cancelled or switched load hides the chip, and a late probe answer cannot bring it back", async () => {
    const { api, chip, fire, settle, timers } = harness([true]);
    api.paint(tally(["geoMap"]));
    fire(2000);
    fire(0); // probe in flight
    api.hide();
    await settle();
    expect(chip.hidden).toBe(true);
    expect(timers.filter((t) => t.live && t.ms === 5000)).toHaveLength(0); // no further probes
    // A new fan-out starts its own two-second wait, with no memory wording carried over.
    api.paint(tally(["hostRanking"]));
    expect(chip.hidden).toBe(true);
    fire(2000);
    expect(chip.hidden).toBe(false);
    expect(chip.classes.has("bgl-memory")).toBe(false);
  });
});
