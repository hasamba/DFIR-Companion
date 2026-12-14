// #3620: background reads that skipped the page's four-lane cap filled the browser's six HTTP/1.1
// connections, so an analyst's false-positive preview stalled for over a minute. Two reloader
// behaviours close the biggest leaks:
//  - a reload started while another loader's body is running joins THAT loader's lanes instead of
//    taking a second one (a live push now runs under the cap, and render() inside it reloads too);
//  - runLatest: one request per panel in flight, plus one trailing run after the last trigger, so
//    ~25 render() calls during a case open no longer put 25 copies of a panel's read on the wire.
import { readFileSync } from "node:fs";
import { describe, it, expect, afterEach } from "vitest";
import {
  createLanePool,
  createPanelReloader,
  runPanelLoaders,
} from "../../../public/js/case-load-progress.js";

type Pending = { url: string; resolve: () => void };

function fakeFetch() {
  const pending: Pending[] = [];
  const fetchFn = (url: string) =>
    new Promise((resolve) => {
      pending.push({ url, resolve: () => resolve({ ok: true, json: async () => ({}) }) });
    });
  return { pending, fetchFn };
}

const flush = () => new Promise((r) => setTimeout(r, 0));
const realFetch = globalThis.fetch;
afterEach(() => {
  globalThis.fetch = realFetch;
});

describe("a reload started inside a running loader joins its lanes (#3620)", () => {
  it("takes no second lane, so a full pool cannot deadlock", async () => {
    const { pending, fetchFn } = fakeFetch();
    globalThis.fetch = fetchFn as unknown as typeof fetch;
    const lanes = createLanePool(2);
    const reloader = createPanelReloader(lanes);
    reloader.run("outer", "C1", () => {
      void fetch("/outer");
      reloader.run("inner", "C1", () => {
        void fetch("/inner");
      });
    });
    await flush();
    // Two requests, two lanes. A nested run that took its own lane AND went through the outer
    // wrapper would book a third for the same request and leave it waiting on itself.
    expect(pending.map((p) => p.url)).toEqual(["/outer", "/inner"]);
    expect(lanes.snapshot()).toEqual({ cap: 2, running: 2, waiting: 0 });
  });
});

describe("runLatest: one in flight per panel, one trailing run (#3620)", () => {
  function setup() {
    const { pending, fetchFn } = fakeFetch();
    globalThis.fetch = fetchFn as unknown as typeof fetch;
    const reloader = createPanelReloader(createLanePool(4));
    let starts = 0;
    const loader = () => {
      starts++;
      return fetch(`/plan?n=${starts}`).then((r) => r.json());
    };
    return { pending, reloader, loader, starts: () => starts };
  }

  it("coalesces calls made while a read is in flight into one trailing read", async () => {
    const s = setup();
    for (let i = 0; i < 5; i++) s.reloader.runLatest("plan", "C1", s.loader);
    await flush();
    expect(s.starts()).toBe(1);
    s.pending[0].resolve();
    await flush();
    await flush();
    // The trailing read starts after the last trigger, so the final paint matches today's last call.
    expect(s.starts()).toBe(2);
    s.pending[1].resolve();
    await flush();
    await flush();
    expect(s.starts()).toBe(2);
  });

  it("runs again for a call made after the read settled", async () => {
    const s = setup();
    s.reloader.runLatest("plan", "C1", s.loader);
    await flush();
    s.pending[0].resolve();
    await flush();
    await flush();
    s.reloader.runLatest("plan", "C1", s.loader);
    await flush();
    expect(s.starts()).toBe(2);
  });

  it("keeps panels independent", async () => {
    const s = setup();
    s.reloader.runLatest("plan", "C1", s.loader);
    s.reloader.runLatest("kev", "C1", s.loader);
    await flush();
    expect(s.starts()).toBe(2);
  });

  it("a case switch drops the trailing run and frees the panel for the new case", async () => {
    const s = setup();
    s.reloader.runLatest("plan", "C1", s.loader);
    s.reloader.runLatest("plan", "C1", s.loader); // trailing, for C1
    await flush();
    s.reloader.retire("C2"); // abandoned: the C1 read never settles for its loader
    s.reloader.runLatest("plan", "C2", s.loader);
    await flush();
    expect(s.starts()).toBe(2); // C1's first read, then C2's own — never C1's trailing one
  });

  it("a loader that throws still frees the panel", async () => {
    const s = setup();
    s.reloader.runLatest("plan", "C1", () => {
      throw new Error("boom");
    });
    s.reloader.runLatest("plan", "C1", s.loader);
    await flush();
    expect(s.starts()).toBe(1);
  });
});

describe("the leaking call sites go through the cap (#3620)", () => {
  const JS = new URL("../../../public/js/", import.meta.url);
  const read = (f: string) => readFileSync(new URL(f, JS), "utf8").replace(/\r\n/g, "\n");
  const fnBody = (src: string, name: string) => {
    const start = src.indexOf(`function ${name}(`);
    return src.slice(start, src.indexOf("\n  }\n", start));
  };

  it("render() reads the collection plan and the KEV entry points through runLatest", () => {
    const body = fnBody(read("dashboard-render.js"), "render");
    expect(body).toMatch(/renderLatest\("collectionPlan",\s*renderCollectionPlan\)/);
    expect(body).toMatch(/renderLatest\("kevEntryPoints",\s*renderKevEntryPoints\)/);
    expect(body).not.toMatch(/\brenderCollectionPlan\(\)/);
    expect(body).not.toMatch(/\brenderKevEntryPoints\(\)/);
  });

  it("a real live push runs its reloads under the page's lanes; a catch-up keeps its own run", () => {
    const body = fnBody(read("dashboard-live-socket.js"), "deliverLive");
    // A catch-up's replay lands after its runner's synchronous body (a .then), so it goes through
    // the cap too; inside the runner it joins the runner's lanes (loaderDepth).
    expect(body).toMatch(/if \(!liveCaseId \|\| .*\) return handle\(\);/);
    expect(body).not.toMatch(/if \(ctx/);
    expect(body).toMatch(/api\.runPanelReload\("live:" \+ .*, liveCaseId, handle\)/);
  });

  it("the collect-requests debounce reads through runLatest", () => {
    const src = read("dashboard-collect-requests.js");
    expect(fnBody(src, "refreshCollectRequests")).toMatch(/setTimeout\(\(\) => loadLatest\(caseId\), 400\)/);
    expect(fnBody(src, "loadLatest")).toMatch(
      /runLatestPanelReload\("collectRequests", caseId, \(\) => load\(caseId\)\)/,
    );
  });
});

describe("the capture-count poll reads through the cap (#3620)", () => {
  const src = readFileSync(new URL("../../../public/js/dashboard-jobs.js", import.meta.url), "utf8").replace(
    /\r\n/g,
    "\n",
  );
  const start = src.indexOf("function pollCount(");
  const body = src.slice(start, src.indexOf("\n  }\n", start));

  it("each tick's read goes through runPanelReload, and a tick that never started frees the poller", () => {
    expect(body).toMatch(/api\.runPanelReload\("captureCount", caseId, read\)/);
    expect(body).toMatch(/if \(!started && countBusy === tick\) countBusy = null;/);
  });
});

describe("the out-of-scope ledger refresh after a live change reads through the cap (#3620)", () => {
  it("the debounced refresh hands fetchOwn to runPanelReload", () => {
    const src = readFileSync(new URL("../../../public/js/dashboard-oos-filter.js", import.meta.url), "utf8");
    const start = src.indexOf("function outOfScopeLiveChange(");
    const body = src.slice(start, src.indexOf("\n  }\n", start));
    expect(body).toMatch(/api\.runPanelReload\("oosLedger", caseId, \(\) => fetchOwn\(caseId\)\)/);
  });
});

describe("the collection plan paints only its newest read (#3620 review)", () => {
  it("renderCollectionPlan drops an answer older than one already painted", () => {
    const src = readFileSync(
      new URL("../../../public/js/dashboard-collection-plan.js", import.meta.url),
      "utf8",
    );
    const start = src.indexOf("async function renderCollectionPlan(");
    const body = src.slice(start, src.indexOf("\n  }\n", start));
    expect(body).toMatch(/const gen = \+\+planGen;/);
    expect(body).toMatch(/if \(gen < planPaintedGen\) return;\s*planPaintedGen = gen;/);
  });
});

describe("a coalesced read abandoned by an outer run's abort does not wedge the panel (#3620 review)", () => {
  it("the next call starts a fresh read", async () => {
    // The page announces abandonment on window; node has no window, so give globalThis one.
    const bus = new EventTarget();
    const g = globalThis as unknown as Record<string, unknown>;
    const saved = { add: g.addEventListener, dispatch: g.dispatchEvent };
    g.addEventListener = bus.addEventListener.bind(bus);
    g.dispatchEvent = bus.dispatchEvent.bind(bus);
    try {
      const { pending, fetchFn } = fakeFetch();
      globalThis.fetch = fetchFn as unknown as typeof fetch;
      const lanes = createLanePool(4);
      const reloader = createPanelReloader(lanes);
      let starts = 0;
      const loader = () => {
        starts++;
        return fetch(`/plan?n=${starts}`).then((r) => r.json());
      };
      const outer = new AbortController();
      // e.g. a catch-up whose loader redraws: the coalesced read runs inline, under the catch-up's signal
      runPanelLoaders([["catchUp", () => reloader.runLatest("plan", "C1", loader)]], undefined, {
        lanes,
        signal: outer.signal,
      });
      await flush();
      expect(starts).toBe(1);
      outer.abort(); // the socket dropped again: no retire(), the read never settles
      await flush();
      reloader.runLatest("plan", "C1", loader);
      await flush();
      expect(starts).toBe(2);
      expect(pending.length).toBe(2);
    } finally {
      g.addEventListener = saved.add;
      g.dispatchEvent = saved.dispatch;
    }
  });
});
