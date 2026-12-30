// Column sort follow-ups (#4389): a sorted page never mixes two versions of the store, newest-first
// reads the time index without a temporary sort, and IPv6 addresses sort by their number.
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { runInNewContext } from "node:vm";
import { describe, expect, it } from "vitest";
import { SUPER_SORT_WORKER_SOURCE } from "../../src/analysis/caseSqliteWorkerSuperSort.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import { SuperTimelineChangedError } from "../../src/analysis/superTimeline.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { SUPER_TIME_ORDER } from "../../src/analysis/timelineColumnSql.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

const ev = (id: string, s: number, p: Partial<ForensicEvent> = {}): ForensicEvent => ({
  id,
  timestamp: s < 0 ? "" : `2026-01-05T10:00:${String(s).padStart(2, "0")}Z`,
  description: `row ${id} ACME`,
  severity: "Info",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  ...p,
});

async function open(rows: ForensicEvent[]) {
  const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-rev-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const store = new SuperTimelineStore(cases, 1000);
  await store.append("c1", rows);
  return { cases, store };
}

const PORTS = [1, 2, 3, 4, 5].map((n) => ev(`p${n}`, n, { port: n * 10 }));
const byPort = { sort: { column: "destination.port", dir: "asc" as const }, limit: 2 };
const newest = { sort: { column: "time", dir: "desc" as const }, limit: 2 };

describe("sorted pages are bound to one version of the store", () => {
  it.each([
    ["a column sort", byPort],
    ["newest first", newest],
    ["a column sort with a text search", { ...byPort, search: "acme" }],
  ])("says so when a row was added between two pages: %s", async (_name, q) => {
    const { store } = await open(PORTS);
    const first = await store.query("c1", q);
    const same = await store.query("c1", { ...q, offset: 2, version: first.version });
    expect([same.sortStale, same.events.length]).toEqual([undefined, 2]);
    await store.append("c1", [ev("new", 30, { port: 1 })]);
    const after = await store.query("c1", { ...q, offset: 2, version: first.version });
    expect(after.sortStale).toBe(true);
    expect(after.events).toEqual([]);
    expect(after.version).not.toBe(first.version);
  });

  it("keeps the version through the analyst's own labels and protection", async () => {
    const { store } = await open(PORTS);
    const first = await store.query("c1", byPort);
    expect(await store.setLabels("c1", "p1", ["starred"])).toBe(true);
    expect(await store.protect("c1", "p2")).toBe(true);
    await store.unprotect("c1", "p2");
    const after = await store.query("c1", { ...byPort, offset: 2, version: first.version });
    expect(after.sortStale).toBeUndefined();
  });

  it("says so when a row was deleted between two pages", async () => {
    const { cases, store } = await open(PORTS);
    const first = await store.query("c1", byPort);
    await new SuperTimelineStore(cases, 4).enforceCap("c1");
    const after = await store.query("c1", { ...byPort, offset: 2, version: first.version });
    expect(after.sortStale).toBe(true);
  });

  it("fails a column export that the store changed under", async () => {
    const { store } = await open(PORTS);
    const read = async (change: boolean): Promise<number> => {
      let n = 0;
      for await (const _row of store.matching("c1", {}))
        if (n++ === 0 && change) await store.append("c1", [ev("late", 40)]);
      return n;
    };
    expect(await read(false)).toBe(5);
    await expect(read(true)).rejects.toBeInstanceOf(SuperTimelineChangedError);
  });

  it("restarts the screen at page 1 with a note", () => {
    const data = new Map([
      [
        "dfir.timelineColumns",
        JSON.stringify({ super: { ids: ["user"], sort: { column: "user", dir: "asc" } } }),
      ],
    ]);
    const api = loadDashboardModule<{
      timelineSuperHead: (d: unknown) => string;
      timelineSuperPageQuery: (offset: number) => string;
      timelineSuperStale: (d: unknown) => boolean;
    }>("dashboard-columns.js", [], {
      URLSearchParams,
      esc: String,
      escAttr: String,
      localStorage: { getItem: (k: string) => data.get(k) ?? null },
    });
    api.timelineSuperHead({ version: "v1" });
    expect(api.timelineSuperPageQuery(0)).toBe("");
    expect(api.timelineSuperPageQuery(500)).toBe("&version=v1");
    expect(api.timelineSuperStale({ version: "v1" })).toBe(false);
    expect(api.timelineSuperStale({ version: "v2", sortStale: true })).toBe(true);
    expect(api.timelineSuperHead({ version: "v2" })).toContain("back at page 1");
    api.timelineSuperPageQuery(500);
    expect(api.timelineSuperHead({ version: "v2" })).not.toContain("back at page 1");
  });
});

describe("newest first reads the time index", () => {
  it("builds no temporary B-tree, and keeps undated rows last", async () => {
    const { store } = await open([ev("a", 1), ev("u1", -1), ev("b", 2), ev("u2", -1), ev("c", 3)]);
    const ids = async (offset: number): Promise<string[]> =>
      (await store.query("c1", { ...newest, offset })).events.map((e) => e.id);
    expect([await ids(0), await ids(2), await ids(4)]).toEqual([["c", "b"], ["a", "u2"], ["u1"]]);
    const path = (store as unknown as { databasePath(id: string): string }).databasePath("c1");
    const db = new DatabaseSync(path, { readOnly: true });
    for (const order of [SUPER_TIME_ORDER.desc, SUPER_TIME_ORDER.asc])
      for (const tail of [order.dated, order.undated]) {
        const plan = db
          .prepare(
            `EXPLAIN QUERY PLAN SELECT e.payload FROM entities e WHERE e.kind='superTimeline' AND ${tail} LIMIT 2 OFFSET 2`,
          )
          .all()
          .map((r) => String(r.detail))
          .join(" | ");
        expect(plan).toContain("USING INDEX");
        expect(plan).not.toContain("TEMP B-TREE");
      }
    db.close();
  });
});

// Ascending by number: IPv4, then IPv6, then other text. Equal addresses keep time order.
const ADDRESSES = [
  "192.0.2.9",
  "192.0.2.10",
  "::1",
  "2001:db8::2",
  "2001:0DB8:0000:0000:0000:0000:0000:0002",
  "2001:db8::10",
  "2001:db8:1::",
  "::ffff:192.0.2.1",
  "fe80::1%eth0",
  "acme-gateway",
  "",
];
const ORDER = [2, 7, 3, 4, 5, 6, 8];
const EXPECTED = [0, 1, ...ORDER, 9, 10].map((n) => `ip${n}`);
// "::ffff:192.0.2.1" is 0:0:0:0:0:ffff:..., which is below 2001:db8::.
const rows = ADDRESSES.map((a, n) => ev(`ip${n}`, n + 1, a ? { dstIp: a } : {}));

describe("IPv6 addresses sort by their number", () => {
  it("gives a fixed-width key, the same for every spelling", () => {
    const key = runInNewContext(`${SUPER_SORT_WORKER_SOURCE}; superIpKey;`) as (v: unknown) => string;
    expect(key("2001:db8::2")).toBe(key(" 2001:0DB8:0:0::0:2 "));
    expect(key("2001:db8::2")).toHaveLength(33);
    expect(key("::")).toBe(`6${"0".repeat(32)}`);
    for (const text of ["1::2::3", "2001:db8:::1", "gg::1", "1:2:3", "::ffff:999.0.0.1"])
      expect(key(text).startsWith("7")).toBe(true);
    expect(key("")).toBeNull();
  });

  it("orders them the same way in the server and the browser", async () => {
    const { store } = await open(rows);
    const server = await store.query("c1", { sort: { column: "destination.ip", dir: "asc" } });
    const stored = new Map([
      ["dfir.timelineColumns", JSON.stringify({ forensic: { ids: ["destination.ip"] } })],
    ]);
    const api = loadDashboardModule<{ timelineColumnSorted: (e: unknown[]) => ForensicEvent[] }>(
      "dashboard-columns.js",
      [],
      {
        localStorage: { getItem: (k: string) => stored.get(k) ?? null },
        timelineSort: { key: "destination.ip", dir: "asc" },
      },
    );
    expect(server.events.map((e) => e.id)).toEqual(EXPECTED);
    expect(api.timelineColumnSorted(rows).map((e) => e.id)).toEqual(EXPECTED);
  });
});
