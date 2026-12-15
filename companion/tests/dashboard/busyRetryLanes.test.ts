// A "server busy" retry gives its background lane back while it waits (#3623).
//
// The page's four background lanes (js/case-load-progress.js) wrap the dashboard's fetch, and the
// busy retry (js/dashboard-busy-retry.js, #1915) sits inside them. A busy 503 used to sleep and retry
// inside its lane, so four busy reads held every lane and the other panels stopped loading until the
// retries ended. Now a busy 503 drains its body, frees its lane, sleeps outside the pool and takes a
// lane again for the next attempt, under the same cancellation.
import { describe, it, expect, afterEach } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";
import { createLanePool, runPanelLoaders } from "../../../public/js/case-load-progress.js";

class FakeEl {
  id = "";
  className = "";
  hidden = false;
  textContent = "";
  children: unknown[] = [];
  attrs: Record<string, string> = {};
  setAttribute(k: string, v: string) {
    this.attrs[k] = v;
  }
  appendChild(c: unknown) {
    this.children.push(c);
    return c;
  }
  addEventListener() {}
}

type Reply = () => Response | Promise<Response>;

/** A busy 503 whose body records (and can hold up) its own disposal. */
function busyReply(disposal: { cancelled: number; hold?: Promise<void> }): Reply {
  return () =>
    new Response(
      new ReadableStream({
        cancel() {
          disposal.cancelled++;
          return disposal.hold;
        },
      }),
      { status: 503, headers: { "Retry-After": "2", "X-DFIR-Server-Busy": "1" } },
    );
}
const plainBusy: Reply = () =>
  new Response("{}", { status: 503, headers: { "Retry-After": "2", "X-DFIR-Server-Busy": "1" } });
const ok: Reply = () => new Response("{}", { status: 200 });

function gate() {
  let open: () => void = () => undefined;
  const p = new Promise<void>((r) => (open = r));
  return { p, open };
}

const tick = () => new Promise((r) => setTimeout(r, 0));
const flush = async () => {
  for (let i = 0; i < 6; i++) await tick();
};

/** The busy-retry module over a scripted base fetch, with its sleeps fired by hand. */
function harness(replies: Record<string, Reply[]>) {
  const elements: Record<string, FakeEl> = {};
  const body = new FakeEl();
  const calls: string[] = [];
  const timers: Array<{ fn: () => void; ms: number } | null> = [];
  const api = loadDashboardModule<{ fetch: typeof fetch }>("dashboard-busy-retry.js", [], {
    fetch: async (input: unknown, init?: RequestInit) => {
      if (init && init.signal && init.signal.aborted) throw init.signal.reason;
      const url = String(input);
      calls.push(url);
      const next = (replies[url] || []).shift();
      if (!next) throw new Error(`no reply left for ${url}`);
      return next();
    },
    setTimeout: (fn: () => void, ms: number) => {
      timers.push({ fn, ms });
      return timers.length - 1;
    },
    clearTimeout: (id: number) => {
      timers[id] = null;
    },
    document: {
      body: Object.assign(body, {
        appendChild: (c: FakeEl) => {
          elements[c.id] = c;
          return c;
        },
      }),
      getElementById: (id: string) => elements[id] ?? null,
      createElement: () => new FakeEl(),
      createTextNode: (t: string) => t,
    },
    location: { reload: () => undefined },
    Math: Object.assign(Object.create(Math), { random: () => 0 }),
  });
  const sleeping = () => timers.filter(Boolean).length;
  // Wake every sleep pending now (not ones a woken retry starts).
  const wake = () => {
    const due = timers.splice(0).filter(Boolean) as Array<{ fn: () => void }>;
    due.forEach((t) => t.fn());
  };
  return { fetch: api.fetch, calls, sleeping, wake, note: () => elements.serverBusyNote };
}

const reads = (urls: string[], seen?: Record<string, number>) =>
  urls.map(
    (url) =>
      [
        url,
        () =>
          void fetch(url)
            .then((r) => {
              if (seen) seen[url] = r.status;
              return r.json();
            })
            .catch(() => undefined),
      ] as [string, () => void],
  );

describe("a server-busy retry gives its lane back while it waits (#3623)", () => {
  const realFetch = globalThis.fetch;
  afterEach(() => {
    globalThis.fetch = realFetch;
  });

  it("lets a fifth background read go out while four busy reads sleep", async () => {
    const disposal = { cancelled: 0 };
    const fifth = gate();
    const h = harness({
      "/a": [busyReply(disposal), ok],
      "/b": [busyReply(disposal), ok],
      "/c": [busyReply(disposal), ok],
      "/d": [busyReply(disposal), ok],
      "/e": [() => fifth.p.then(ok)],
    });
    globalThis.fetch = h.fetch;
    const lanes = createLanePool(4);
    runPanelLoaders(reads(["/a", "/b", "/c", "/d"]), undefined, { lanes });
    runPanelLoaders(reads(["/e"]), undefined, { lanes });
    expect(h.calls).toEqual(["/a", "/b", "/c", "/d"]);
    expect(lanes.snapshot()).toEqual({ cap: 4, running: 4, waiting: 1 });

    await flush();
    // Every busy body was drained, every busy read is asleep, and the fifth read is on the wire.
    expect(disposal.cancelled).toBe(4);
    expect(h.sleeping()).toBe(4);
    expect(h.calls).toEqual(["/a", "/b", "/c", "/d", "/e"]);
    expect(lanes.snapshot()).toEqual({ cap: 4, running: 1, waiting: 0 });

    h.wake();
    await flush();
    expect(h.calls.slice(5).sort()).toEqual(["/a", "/b", "/c", "/d"]);
    fifth.open();
    await flush();
    expect(lanes.snapshot()).toEqual({ cap: 4, running: 0, waiting: 0 });
  });

  it("frees the lane only once the busy body has been disposed of", async () => {
    const hold = gate();
    const disposal = { cancelled: 0, hold: hold.p };
    const h = harness({ "/a": [busyReply(disposal), ok], "/e": [ok] });
    globalThis.fetch = h.fetch;
    const lanes = createLanePool(1);
    runPanelLoaders(reads(["/a"]), undefined, { lanes });
    runPanelLoaders(reads(["/e"]), undefined, { lanes });
    await flush();
    expect(disposal.cancelled).toBe(1);
    expect(h.calls).toEqual(["/a"]);
    expect(h.sleeping()).toBe(0);
    expect(lanes.snapshot()).toEqual({ cap: 1, running: 1, waiting: 1 });

    hold.open();
    await flush();
    expect(h.calls).toEqual(["/a", "/e"]);
    expect(h.sleeping()).toBe(1);
    h.wake();
    await flush();
    expect(h.calls).toEqual(["/a", "/e", "/a"]);
    expect(lanes.snapshot()).toEqual({ cap: 1, running: 0, waiting: 0 });
  });

  it("waits for a free lane before the next attempt", async () => {
    const other = gate();
    const h = harness({ "/a": [plainBusy, ok], "/b": [() => other.p.then(ok)] });
    globalThis.fetch = h.fetch;
    const lanes = createLanePool(1);
    runPanelLoaders(reads(["/a"]), undefined, { lanes });
    runPanelLoaders(reads(["/b"]), undefined, { lanes });
    await flush();
    expect(h.calls).toEqual(["/a", "/b"]);
    h.wake();
    await flush();
    // Awake, but /b holds the only lane: the retry queues instead of going out.
    expect(h.calls).toEqual(["/a", "/b"]);
    expect(lanes.snapshot()).toEqual({ cap: 1, running: 1, waiting: 1 });
    other.open();
    await flush();
    expect(h.calls).toEqual(["/a", "/b", "/a"]);
    expect(lanes.snapshot()).toEqual({ cap: 1, running: 0, waiting: 0 });
  });

  it("an abort during the sleep issues nothing and frees nothing extra", async () => {
    const other = gate();
    const h = harness({ "/a": [plainBusy, ok], "/b": [() => other.p.then(ok)] });
    globalThis.fetch = h.fetch;
    const lanes = createLanePool(1);
    const run = new AbortController();
    runPanelLoaders(reads(["/a"]), undefined, { lanes, signal: run.signal });
    runPanelLoaders(reads(["/b"]), undefined, { lanes });
    await flush();
    expect(h.sleeping()).toBe(1);
    expect(lanes.snapshot()).toEqual({ cap: 1, running: 1, waiting: 0 });

    run.abort();
    await flush();
    expect(h.sleeping()).toBe(0);
    expect(h.note()?.hidden).toBe(true);
    expect(h.calls).toEqual(["/a", "/b"]);
    // /b still holds its lane: a second free would have dropped this to 0.
    expect(lanes.snapshot()).toEqual({ cap: 1, running: 1, waiting: 0 });
    other.open();
    await flush();
    expect(lanes.snapshot()).toEqual({ cap: 1, running: 0, waiting: 0 });
  });

  it("an abort while queued for the next lane leaves the queue and issues nothing", async () => {
    const other = gate();
    const h = harness({ "/a": [plainBusy, ok], "/b": [() => other.p.then(ok)] });
    globalThis.fetch = h.fetch;
    const lanes = createLanePool(1);
    const run = new AbortController();
    runPanelLoaders(reads(["/a"]), undefined, { lanes, signal: run.signal });
    runPanelLoaders(reads(["/b"]), undefined, { lanes });
    await flush();
    h.wake();
    await flush();
    expect(lanes.snapshot()).toEqual({ cap: 1, running: 1, waiting: 1 });

    expect(h.note()?.hidden).toBe(false);
    run.abort();
    await flush();
    expect(lanes.snapshot()).toEqual({ cap: 1, running: 1, waiting: 0 });
    expect(h.note()?.hidden).toBe(true); // the last retry is gone: no "retrying…" left behind
    other.open();
    await flush();
    expect(h.calls).toEqual(["/a", "/b"]);
    expect(lanes.snapshot()).toEqual({ cap: 1, running: 0, waiting: 0 });
  });

  it("a lane granted just as the run is cancelled goes straight back, once", async () => {
    const h = harness({ "/a": [plainBusy, ok] });
    globalThis.fetch = h.fetch;
    const lanes = createLanePool(1);
    const run = new AbortController();
    runPanelLoaders(reads(["/a"]), undefined, { lanes, signal: run.signal });
    await flush();
    expect(lanes.take()).toBeNull(); // someone else takes the lane while /a sleeps
    h.wake();
    await flush();
    expect(lanes.snapshot()).toEqual({ cap: 1, running: 1, waiting: 1 });

    lanes.free(); // handed to /a's retry...
    run.abort(); // ...and cancelled before its continuation runs
    await flush();
    expect(h.calls).toEqual(["/a"]);
    expect(lanes.snapshot()).toEqual({ cap: 1, running: 0, waiting: 0 });
  });

  describe("a request with its own signal inside a cancellable run", () => {
    function start() {
      const h = harness({ "/a": [plainBusy, ok] });
      globalThis.fetch = h.fetch;
      const lanes = createLanePool(2);
      const run = new AbortController();
      const own = new AbortController();
      const seen = { failure: "", answered: false };
      runPanelLoaders(
        [
          [
            "/a",
            () =>
              void fetch("/a", { signal: own.signal }).then(
                () => (seen.answered = true),
                (err: Error) => (seen.failure = err.name),
              ),
          ],
        ],
        undefined,
        { lanes, signal: run.signal },
      );
      return { h, lanes, run, own, seen };
    }

    it("the run's abort ends the sleep: nothing issued, nothing reported to the loader", async () => {
      const { h, lanes, run, seen } = start();
      await flush();
      expect(h.sleeping()).toBe(1);
      run.abort();
      await flush();
      expect(h.sleeping()).toBe(0);
      expect(h.calls).toEqual(["/a"]);
      expect(seen).toEqual({ failure: "", answered: false });
      expect(lanes.snapshot()).toEqual({ cap: 2, running: 0, waiting: 0 });
    });

    it("the request's own abort ends the sleep with AbortError", async () => {
      const { h, lanes, own, seen } = start();
      await flush();
      own.abort();
      await flush();
      expect(h.calls).toEqual(["/a"]);
      expect(seen.failure).toBe("AbortError");
      expect(lanes.snapshot()).toEqual({ cap: 2, running: 0, waiting: 0 });
    });
  });

  it("a page-wide read the caller cancels mid-sleep rejects with AbortError and frees its lane once", async () => {
    const h = harness({ "/a": [plainBusy, ok] });
    globalThis.fetch = h.fetch;
    const lanes = createLanePool(2);
    const own = new AbortController();
    let failure = "";
    runPanelLoaders(
      [
        [
          "/a",
          () =>
            void fetch("/a", { signal: own.signal }).catch((err: Error) => {
              failure = err.name;
            }),
        ],
      ],
      undefined,
      { lanes },
    );
    await flush();
    expect(lanes.snapshot()).toEqual({ cap: 2, running: 0, waiting: 0 });
    own.abort();
    await flush();
    expect(failure).toBe("AbortError");
    expect(h.calls).toEqual(["/a"]);
    expect(lanes.snapshot()).toEqual({ cap: 2, running: 0, waiting: 0 });
  });

  it("keeps the retry limit, the reload offer and a readable final 503", async () => {
    const h = harness({ "/a": [plainBusy, plainBusy, plainBusy, plainBusy, plainBusy] });
    globalThis.fetch = h.fetch;
    const lanes = createLanePool(4);
    const seen: Record<string, number> = {};
    runPanelLoaders(reads(["/a"], seen), undefined, { lanes });
    for (let i = 0; i < 4; i++) {
      await flush();
      expect(lanes.snapshot().running).toBe(0);
      h.wake();
    }
    await flush();
    expect(h.calls).toHaveLength(5);
    expect(seen["/a"]).toBe(503);
    expect(h.note()?.textContent).toContain("could not load");
    expect(lanes.snapshot()).toEqual({ cap: 4, running: 0, waiting: 0 });
  });

  it("busyRetry: false still gets the first answer in its lane, with no retry", async () => {
    const h = harness({ "/a": [plainBusy] });
    globalThis.fetch = h.fetch;
    const lanes = createLanePool(4);
    let status = 0;
    runPanelLoaders(
      [
        [
          "/a",
          () =>
            void fetch("/a", { busyRetry: false } as RequestInit).then((r) => {
              status = r.status;
              expect(lanes.snapshot().running).toBe(1);
              return r.json();
            }),
        ],
      ],
      undefined,
      { lanes },
    );
    await flush();
    expect(status).toBe(503);
    expect(h.calls).toEqual(["/a"]);
    expect(h.sleeping()).toBe(0);
    expect(lanes.snapshot()).toEqual({ cap: 4, running: 0, waiting: 0 });
  });
});
