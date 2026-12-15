// "Loading in background" header chip (#3626).
//
// After the case-load overlay closes, the ~60 secondary panels keep loading; on a large case the
// server admits their reads a few at a time, so some arrive minutes later. The chip says so while
// they wait, lists them on hover, says when the server is short of memory, and goes away when every
// panel has answered. It shows only once a load has been slow for two seconds, so small cases never
// see it flash.
import { describe, it, expect, vi, afterEach } from "vitest";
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

/** "hang" never answers: the probe's own 4 s timeout is what ends it, by aborting the request. */
type Answer = boolean | "fail" | "hang" | 503;

function harness(memoryAnswers: Answer[] = []) {
  const chip = new FakeEl();
  chip.kids[".bgl-label"] = new FakeEl();
  chip.kids[".bgl-count"] = new FakeEl();
  const live = new FakeEl();
  const caseBox = new FakeEl();
  caseBox.value = "st1";
  const timers: Array<{ fn: () => void; ms: number; id: number; live: boolean }> = [];
  let nextId = 1;
  const probes: Array<{ url: string; init: RequestInit }> = [];
  const listeners: Record<string, () => void> = {};
  const doc = {
    hidden: false,
    getElementById: (id: string) =>
      id === "bgLoadChip" ? chip : id === "caseId" ? caseBox : id === "bgLoadChipLive" ? live : null,
    addEventListener: (type: string, fn: () => void) => {
      listeners[type] = fn;
    },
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
    AbortController,
    fetch: async (url: string, init: RequestInit) => {
      probes.push({ url, init });
      const answer = memoryAnswers.shift() ?? false;
      if (answer === "fail") throw new Error("offline");
      if (answer === "hang")
        return new Promise<Response>((_, reject) => {
          const signal = init.signal;
          if (signal?.aborted) return reject(new Error("aborted"));
          signal?.addEventListener("abort", () => reject(new Error("aborted")));
        });
      if (answer === 503) return new Response(null, { status: 503 });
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
  /** The delays of the probe timers still waiting (the 2 s show timer and 4 s timeouts excluded). */
  const pending = () => timers.filter((t) => t.live && t.ms !== 2000 && t.ms !== 4000).map((t) => t.ms);
  return {
    api: sandbox.DfirBackgroundLoad,
    chip,
    live,
    timers,
    probes,
    fire,
    settle,
    pending,
    doc,
    listeners,
  };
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

// #3656: on a large case the server can freeze for seconds (#3660), so the probe ran out of its 4 s
// and was sent again 5 s later, holding one of the browser's six connections much of the time the
// chip was up. After a probe runs out of time the chip waits longer before the next one.
describe("background load chip probe back-off (#3656)", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  /** Show the chip and send its first probe. */
  async function start(h: ReturnType<typeof harness>) {
    h.api.paint(tally(["geoMap"]));
    h.fire(2000);
    h.fire(0);
    await h.settle();
  }

  /** Let the in-flight probe run out of time. */
  async function timeOut(h: ReturnType<typeof harness>) {
    h.fire(4000);
    await h.settle();
  }

  it("waits 10 s after a timed-out probe, then 20 s, and never longer than 20 s", async () => {
    const h = harness(["hang", "hang", "hang", false]);
    await start(h);
    expect(h.probes).toHaveLength(1);
    await timeOut(h);
    expect(h.pending()).toEqual([10000]);
    h.fire(10000);
    await h.settle();
    expect(h.probes).toHaveLength(2);
    await timeOut(h);
    expect(h.pending()).toEqual([20000]);
    h.fire(20000);
    await h.settle();
    await timeOut(h);
    expect(h.pending()).toEqual([20000]); // capped
    h.fire(20000);
    await h.settle();
    expect(h.probes).toHaveLength(4);
    expect(h.pending()).toEqual([5000]); // the fourth answered: back to every 5 s
  });

  it("the timeout really aborts the request, and no second probe starts while one is out", async () => {
    const h = harness(["hang"]);
    await start(h);
    const signal = h.probes[0].init.signal as AbortSignal;
    expect(signal.aborted).toBe(false);
    expect(h.pending()).toEqual([]); // nothing queued while the probe is in flight
    await timeOut(h);
    expect(signal.aborted).toBe(true);
    expect(h.probes).toHaveLength(1);
  });

  it("any answer resets the wait to 5 s, an error status included", async () => {
    const h = harness(["hang", "hang", 503]);
    await start(h);
    await timeOut(h);
    h.fire(10000);
    await h.settle();
    await timeOut(h);
    expect(h.pending()).toEqual([20000]);
    h.fire(20000);
    await h.settle();
    expect(h.pending()).toEqual([5000]);
  });

  it("a quick network failure neither lengthens nor resets the back-off", async () => {
    const h = harness(["hang", "fail", "hang"]);
    await start(h);
    await timeOut(h);
    h.fire(10000);
    await h.settle(); // fails at once, holding no connection
    expect(h.pending()).toEqual([10000]);
    h.fire(10000);
    await h.settle();
    await timeOut(h);
    expect(h.pending()).toEqual([20000]);
  });

  it("keeps the memory wording: a timeout drops it, an answer with the memory header brings it back", async () => {
    const h = harness([true, "hang", true]);
    await start(h);
    expect(h.chip.kids[".bgl-label"].textContent).toBe(
      "Server short of memory, panels load one at a time — ",
    );
    h.fire(5000);
    await h.settle();
    await timeOut(h);
    expect(h.chip.kids[".bgl-label"].textContent).toBe("Loading in background — ");
    expect(h.chip.classes.has("bgl-memory")).toBe(false);
    h.fire(10000);
    await h.settle();
    expect(h.chip.kids[".bgl-label"].textContent).toBe(
      "Server short of memory, panels load one at a time — ",
    );
    expect(h.chip.classes.has("bgl-memory")).toBe(true);
  });

  it("no probe after the chip hides while it is backed off", async () => {
    const h = harness(["hang"]);
    await start(h);
    await timeOut(h);
    expect(h.pending()).toEqual([10000]);
    h.api.hide();
    expect(h.pending()).toEqual([]);
    expect(h.chip.hidden).toBe(true);
  });

  it("a case switch mid-probe aborts it, and its late end leaves the new case at 5 s", async () => {
    const h = harness(["hang", "hang", false]);
    await start(h);
    await timeOut(h);
    h.fire(10000);
    await h.settle(); // second probe in flight, backed off to step 2 if it times out
    const old = h.probes[1].init.signal as AbortSignal;
    h.api.paint(tally(["hostRanking"])); // the analyst opened another case
    expect(old.aborted).toBe(true);
    await h.settle();
    expect(h.pending()).toEqual([]); // the abandoned probe scheduled nothing
    h.fire(2000);
    h.fire(0);
    await h.settle();
    expect(h.probes).toHaveLength(3);
    expect(h.pending()).toEqual([5000]); // the new case starts with no back-off
  });

  it("coming back to the tab does not skip a back-off wait that is not yet due", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(0);
    const h = harness(["hang", false]);
    await start(h);
    await timeOut(h);
    expect(h.pending()).toEqual([10000]);
    vi.setSystemTime(3000);
    h.listeners.visibilitychange();
    expect(h.pending()).toEqual([7000]); // the rest of the wait, not an immediate probe
    vi.setSystemTime(12000);
    h.listeners.visibilitychange();
    expect(h.pending()).toEqual([0]); // already due: probe now
  });

  it("a wall clock set back cannot stretch a back-off wait past its delay", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(100000);
    const h = harness(["hang"]);
    await start(h);
    await timeOut(h);
    expect(h.pending()).toEqual([10000]);
    vi.setSystemTime(40000); // clock moved back a minute
    h.listeners.visibilitychange();
    expect(h.pending()).toEqual([10000]);
  });
});
