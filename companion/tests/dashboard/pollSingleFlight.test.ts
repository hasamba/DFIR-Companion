import { readFileSync } from "node:fs";
import { createContext, runInContext } from "node:vm";
import { describe, expect, it } from "vitest";

// #3486 — the dashboard's two background polls must be single-flight.
//
// The capture count polled every 5 s and the held-files list every 30 s, each without waiting for
// its previous request. On a large case the browser's six HTTP/1.1 connections were held by slow
// panel reads, so these tiny requests stalled for minutes, and every tick queued another one: an
// analyst's capture showed ~160 requests, dozens of them `count`, each Stalled 4.4 min. Once the
// jam cleared they all went out together and took the connections a click needed.
//
// Now each poll sends at most one request at a time. A tick that finds one still out does nothing.
// A request started for a case the analyst has left never paints the case now on screen, and it
// never blocks the new case's first request.

const read = (f: string) => readFileSync(new URL(`../../../public/js/${f}`, import.meta.url), "utf8");

interface Pending {
  url: string;
  resolve: (body: unknown) => void;
  /** Headers of an error answer now; its body lands only when `text` resolves. */
  resolveError: (status: number, text: Promise<string>) => void;
  reject: (err: Error) => void;
}

function fakeFetch() {
  const pending: Pending[] = [];
  const fetch = (url: string) =>
    new Promise((resolve, reject) => {
      pending.push({
        url,
        resolve: (body) => resolve({ ok: true, status: 200, json: async () => body }),
        resolveError: (status, text) => resolve({ ok: false, status, text: () => text, json: () => text }),
        reject,
      });
    });
  return { fetch, pending };
}

const flush = () => new Promise((r) => setTimeout(r, 0));

function element(id: string) {
  return {
    id,
    value: "",
    textContent: "",
    innerHTML: "",
    style: {} as Record<string, string>,
    hidden: true,
    classList: { add() {}, remove() {}, toggle() {}, contains: () => false },
    addEventListener() {},
    querySelectorAll: () => [],
    setAttribute() {},
    removeAttribute() {},
  };
}

function jobsContext() {
  const els = new Map<string, ReturnType<typeof element>>();
  const get = (id: string) => {
    if (!els.has(id)) els.set(id, element(id));
    return els.get(id)!;
  };
  const net = fakeFetch();
  const intervals: Array<() => void> = [];
  const ctx: Record<string, unknown> = {
    console,
    fetch: net.fetch,
    setInterval: (fn: () => void) => (intervals.push(fn), intervals.length),
    clearInterval: () => {},
    setTimeout,
    clearTimeout,
    document: { hidden: false, getElementById: get, addEventListener() {}, querySelectorAll: () => [] },
    countTimer: null,
    countUpdate: null,
  };
  ctx.window = ctx;
  createContext(ctx);
  runInContext(read("dashboard-jobs.js"), ctx);
  get("caseId").value = "c1";
  return {
    ctx,
    net,
    count: () => get("captureCountNum").textContent,
    setCase: (c: string) => (get("caseId").value = c),
  };
}

describe("capture count poll is single-flight (#3486)", () => {
  it("a tick while a request is out sends nothing; the next tick after it lands sends one", async () => {
    const { ctx, net, count } = jobsContext();
    (ctx.pollCount as (c: string) => void)("c1");
    expect(net.pending).toHaveLength(1);
    const tick = ctx.countUpdate as () => void;
    tick();
    tick();
    expect(net.pending).toHaveLength(1); // stalled request: no pile-up

    net.pending[0].resolve({ count: 7 });
    await flush();
    expect(count()).toBe(7);
    tick();
    expect(net.pending).toHaveLength(2);
  });

  it("a failed request frees the poll too", async () => {
    const { ctx, net } = jobsContext();
    (ctx.pollCount as (c: string) => void)("c1");
    net.pending[0].reject(new Error("network"));
    await flush();
    (ctx.countUpdate as () => void)();
    expect(net.pending).toHaveLength(2);
  });

  it("a case switch is not blocked by the old case's request, and that request never paints", async () => {
    const { ctx, net, count, setCase } = jobsContext();
    (ctx.pollCount as (c: string) => void)("c1");
    setCase("c2");
    (ctx.pollCount as (c: string) => void)("c2");
    expect(net.pending.map((p) => p.url)).toEqual(["/cases/c1/captures/count", "/cases/c2/captures/count"]);
    net.pending[1].resolve({ count: 2 });
    await flush();
    net.pending[0].resolve({ count: 99 }); // the old case answers late
    await flush();
    expect(count()).toBe(2);
  });

  it("between the switch and the new case's poll, the old poll neither paints nor sends (#3486 review)", async () => {
    const { ctx, net, count, setCase } = jobsContext();
    (ctx.pollCount as (c: string) => void)("c1");
    setCase("c2"); // the new case is on screen; its count loader has not run yet
    net.pending[0].resolve({ count: 99 });
    await flush();
    expect(count()).toBe("");
    (ctx.countUpdate as () => void)(); // a timer tick or refocus for the case just left
    expect(net.pending).toHaveLength(1);
  });

  it("after retireCount a late answer paints nothing", async () => {
    const { ctx, net, count } = jobsContext();
    (ctx.pollCount as (c: string) => void)("c1");
    (ctx.retireCount as () => void)();
    net.pending[0].resolve({ count: 5 });
    await flush();
    expect(count()).toBe("");
  });
});

function importContext() {
  const els = new Map<string, ReturnType<typeof element>>();
  const get = (id: string) => {
    if (!els.has(id)) els.set(id, element(id));
    return els.get(id)!;
  };
  get("caseId").value = "c1";
  const net = fakeFetch();
  const timers: Array<{ fn: () => void; ms: number }> = [];
  const ctx: Record<string, unknown> = {
    console,
    fetch: net.fetch,
    setTimeout: (fn: () => void, ms: number) =>
      ms >= 1000 ? (timers.push({ fn, ms }), timers.length) : setTimeout(fn, ms),
    clearTimeout: () => {},
    encodeURIComponent,
    document: { getElementById: get, querySelectorAll: () => [], addEventListener() {} },
  };
  ctx.window = ctx;
  createContext(ctx);
  runInContext(read("dashboard-import-changes.js"), ctx);
  runInContext(read("dashboard-drop-held.js"), ctx);
  const held = () => net.pending.filter((p) => p.url.endsWith("/drop/held"));
  return { ctx, net, timers, held, setCase: (c: string) => (get("caseId").value = c) };
}

describe("held-files poll is single-flight (#3486)", () => {
  it("a refresh while the held request is out sends nothing, and the 30 s timer is armed only after it lands", async () => {
    const { ctx, timers, held } = importContext();
    const load = ctx.loadDropStatus as (c: string) => void;
    load("c1");
    expect(held()).toHaveLength(1);
    expect(timers.filter((t) => t.ms === 30000)).toHaveLength(0); // not re-armed while out
    load("c1");
    expect(held()).toHaveLength(1);

    held()[0].resolve({ files: [], limits: {} });
    await flush();
    // The refresh that arrived while the first was out runs once, now, so it sees fresh data.
    expect(held()).toHaveLength(2);
    held()[1].resolve({ files: [], limits: {} });
    await flush();
    expect(held()).toHaveLength(2);
    expect(timers.filter((t) => t.ms === 30000).length).toBeGreaterThanOrEqual(1);
  });

  it("an error answer holds the guard until its body has been read (#3486 review)", async () => {
    const { ctx, held } = importContext();
    const load = ctx.loadDropStatus as (c: string) => void;
    load("c1");
    let landBody: (t: string) => void = () => {};
    held()[0].resolveError(503, new Promise<string>((r) => (landBody = r)));
    load("c1"); // a refresh arrives while the error body is still downloading
    await flush();
    expect(held()).toHaveLength(1);
    landBody("busy");
    await flush();
    expect(held()).toHaveLength(2); // the queued refresh goes out once the body has landed
  });

  it("the re-poll timer sends nothing while a request is still out", async () => {
    const { ctx, timers, held } = importContext();
    (ctx.loadDropStatus as (c: string) => void)("c1");
    held()[0].resolve({ files: [], limits: {} });
    await flush();
    const timer = timers.filter((t) => t.ms === 30000).at(-1)!;
    timer.fn(); // tick 1: sends
    timer.fn(); // tick 2 while tick 1 is still out: nothing
    expect(held()).toHaveLength(2);
  });

  it("a request for a case the analyst left neither blocks nor re-polls for it", async () => {
    const { ctx, timers, held, setCase } = importContext();
    (ctx.loadDropStatus as (c: string) => void)("c1");
    setCase("c2");
    (ctx.loadDropStatus as (c: string) => void)("c2");
    expect(held().map((p) => p.url)).toEqual(["/cases/c1/drop/held", "/cases/c2/drop/held"]);
    held()[0].resolve({ files: [], limits: {} }); // c1 answers after the switch
    await flush();
    timers.forEach((t) => t.fn());
    expect(held().filter((p) => p.url === "/cases/c1/drop/held")).toHaveLength(1);
  });
});
