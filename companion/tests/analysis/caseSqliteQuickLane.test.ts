import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseSqliteWorkerPool, READ_OPS } from "../../src/analysis/caseSqliteWorkerPool.js";
import { isQuickRead, QUICK_READ_ITEM_CAP } from "../../src/analysis/caseSqliteQuickReads.js";

// #3558: short, bounded reads have a reader of their own, so they never queue behind two whole-case
// loads or super-timeline searches; heavy reads keep the two general readers and never use it.

// A stand-in worker: holds its thread for `holdMs` (as a long read does), then answers with its
// thread id, so a test can see which thread served each read. A failure flag answers NEEDS_INIT once.
const SLOW = `
const { parentPort, threadId } = require("node:worker_threads");
const failed = new Set();
parentPort.on("message", (m) => {
  if (m.op === "ensureDatabase") return parentPort.postMessage({ requestId: m.requestId, value: true });
  if (m.needsInitOnce && !failed.has(m.dbPath)) {
    failed.add(m.dbPath);
    return parentPort.postMessage({ requestId: m.requestId, error: { name: "Error", message: "init", code: "DFIR_SQLITE_NEEDS_INIT" } });
  }
  const until = Date.now() + (m.holdMs || 0);
  while (Date.now() < until) { /* hold the thread */ }
  parentPort.postMessage({ requestId: m.requestId, value: threadId });
});
`;

const HEAVY_MS = 1500;

describe("isQuickRead (#3558)", () => {
  it("names only reads the pool already treats as reads", () => {
    for (const op of ["loadEventAliases", "tagsQuery"]) {
      expect(READ_OPS.has(op), op).toBe(true);
    }
  });

  it("admits the bounded reads", () => {
    expect(isQuickRead({ op: "loadEventAliases" })).toBe(true);
    expect(isQuickRead({ op: "tagsQuery", query: { scope: "analyst" } })).toBe(true);
    expect(isQuickRead({ op: "tagsQuery", query: { scope: "tagger", offset: 0, limit: 200 } })).toBe(true);
    expect(
      isQuickRead({
        op: "tagsQuery",
        query: { scope: "tagger", offset: QUICK_READ_ITEM_CAP, limit: QUICK_READ_ITEM_CAP },
      }),
    ).toBe(true);
  });

  it("never admits a heavy read, a write, or anything it does not recognise", () => {
    for (const op of [
      "loadState",
      "loadStateOpen", // #3660: the paged whole-case read, pinned to a general reader
      "loadStatePage",
      "scanSuper",
      "querySuper",
      "pageSuperWindow",
      "queryEntities",
      "tagsList",
      "forensicOutline",
      "entityRows",
      "hasEntityIds",
      "distinctHosts",
      "iocCandidatesRead",
      "saveState",
      "appendSuper",
      "restoreDatabase",
      "somethingNew",
      // the status checks a heavy read asks first stay with it (fast-tracking them slowed case open)
      "stateExists",
      "superMigrateNeeded",
      "superMeta",
      "eventIocTextState",
      "eventHuntFieldsState",
    ]) {
      expect(isQuickRead({ op }), op).toBe(false);
    }
    expect(isQuickRead({})).toBe(false);
    expect(isQuickRead({ op: "tagsQuery" })).toBe(false);
    expect(isQuickRead({ op: "tagsQuery", query: { scope: "taggerFor", targetIds: ["a"] } })).toBe(false);
    expect(isQuickRead({ op: "tagsQuery", query: { scope: "taggerByAuthor", prefix: "tagger:" } })).toBe(
      false,
    );
    expect(isQuickRead({ op: "tagsQuery", query: { scope: "nope" } })).toBe(false);
    for (const page of [
      { offset: 0, limit: QUICK_READ_ITEM_CAP + 1 },
      { offset: QUICK_READ_ITEM_CAP + 1, limit: 10 },
      { offset: 0.5, limit: 10 },
      { offset: 0, limit: -1 },
      { offset: "0", limit: 10 },
      { limit: 10 },
    ]) {
      expect(
        isQuickRead({ op: "tagsQuery", query: { scope: "tagger", ...page } }),
        JSON.stringify(page),
      ).toBe(false);
    }
  });
});

describe("CaseSqliteWorkerPool quick-read lane (#3558)", () => {
  it("a quick read does not wait behind two long reads", async () => {
    const pool = new CaseSqliteWorkerPool(SLOW);
    // Start all three threads so worker start-up is not timed.
    await Promise.all([
      pool.request({ op: "loadState", dbPath: "/a" }),
      pool.request({ op: "loadState", dbPath: "/b" }),
      pool.request({ op: "loadEventAliases", dbPath: "/c" }),
    ]);
    let heavySettled = 0;
    const heavy = [
      pool.request<number>({ op: "loadState", dbPath: "/a", holdMs: HEAVY_MS }),
      pool.request<number>({ op: "scanSuper", dbPath: "/b", holdMs: HEAVY_MS }),
    ].map((p) => p.finally(() => heavySettled++));
    const quick = await pool.request<number>({ op: "loadEventAliases", dbPath: "/c" });
    expect(heavySettled).toBe(0); // answered while both long reads still hold their threads
    const heavyThreads = await Promise.all(heavy);
    expect(new Set(heavyThreads).size).toBe(2);
    expect(heavyThreads).not.toContain(quick);
  });

  it("heavy reads never use the quick lane: a third waits for a general reader", async () => {
    const pool = new CaseSqliteWorkerPool(SLOW);
    const quick = await pool.request<number>({ op: "loadEventAliases", dbPath: "/q" });
    const threads = await Promise.all(
      ["/a", "/b", "/c", "/d"].map((dbPath) =>
        pool.request<number>({ op: "loadState", dbPath, holdMs: 200 }),
      ),
    );
    expect(new Set(threads).size).toBe(2);
    expect(threads).not.toContain(quick);
  });

  it("a quick read retried after initialisation stays on the quick lane", async () => {
    const pool = new CaseSqliteWorkerPool(SLOW);
    const fresh = join(await mkdtemp(join(tmpdir(), "dfir-quicklane-")), "investigation.sqlite");
    const first = await pool.request<number>({ op: "loadEventAliases", dbPath: "/q" });
    const retried = await pool.request<number>({
      op: "tagsQuery",
      query: { scope: "analyst" },
      dbPath: fresh,
      needsInitOnce: true,
    });
    expect(retried).toBe(first);
  });
});
