// #3560: a forensic page read no longer parses rows in the SQLite worker and structured-clones the
// objects to the main thread. queryEntities with `rawPayloads` answers each row's stored JSON text
// (`payloads`) and the store parses it on the main thread. These tests pin that every caller still
// gets exactly the objects the old object reply gave, and that the paths that did not opt in
// (no flag, the Hunt ioc= merge) still answer parsed objects.
import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { caseSqliteWorker } from "../../src/analysis/caseSqliteWorker.js";
import { upgradeForensicEvent } from "../../src/analysis/canonicalEvent.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import { CaseStore } from "../../src/storage/caseStore.js";

interface ObjectPage {
  entities: ForensicEvent[];
  ordinals: number[];
  nextCursor: number | null;
  total: number;
}

function events(count: number): ForensicEvent[] {
  return Array.from({ length: count }, (_, i) => ({
    id: `ev-${i}`,
    timestamp: new Date(Date.UTC(2026, 0, 1) + i * 1000).toISOString(),
    description: `Process started tool${i % 3}.exe on WS-${i % 4} contacting 198.51.100.${i % 5}`,
    severity: i % 2 ? "High" : "Medium",
    host: `WS-${i % 4}`,
    mitreTechniques: i % 3 ? ["T1059.001"] : [],
    nested: { list: [1, -0, { deep: [i, "x"] }], empty: {} },
    ...(i === 4 ? JSON.parse('{"__proto__": {"polluted": true}}') : {}),
  })) as unknown as ForensicEvent[];
}

describe("forensic page read returns raw payloads parsed on the main thread (#3560)", () => {
  let root: string;
  let store: StateStore;
  let dbPath: string;

  beforeEach(async () => {
    root = await mkdtemp(join(tmpdir(), "dfir-raw-page-"));
    store = new StateStore(new CaseStore(root));
    await store.save({ ...emptyState("c1"), forensicTimeline: events(25) });
    dbPath = join(root, "c1", "state", "investigation.sqlite");
  });
  afterEach(async () => {
    await rm(root, { recursive: true, force: true });
  });

  it("answers payload strings, not objects, when the read opts in", async () => {
    const page = await caseSqliteWorker.request<{
      payloads?: string[];
      entities?: unknown[];
      ordinals: number[];
    }>({
      op: "queryEntities",
      dbPath,
      kind: "forensicTimeline",
      query: { limit: 10, rawPayloads: true },
    });
    expect(page.entities).toBeUndefined();
    expect(page.payloads).toHaveLength(10);
    expect(typeof page.payloads?.[0]).toBe("string");
    expect(page.ordinals).toHaveLength(10);
  });

  it("still answers parsed objects without the flag (super-timeline and linked reads)", async () => {
    const page = await caseSqliteWorker.request<ObjectPage>({
      op: "queryEntities",
      dbPath,
      kind: "forensicTimeline",
      query: { limit: 10 },
    });
    expect(page).not.toHaveProperty("payloads");
    expect(typeof page.entities[0]).toBe("object");
  });

  it("gives queryForensicTimeline callers exactly the objects the object reply gave", async () => {
    for (const query of [
      { limit: 10 },
      { limit: 10, cursor: 9 },
      { limit: 0 },
      { limit: 500, host: "WS-1" },
    ]) {
      const oracle = await caseSqliteWorker.request<ObjectPage>({
        op: "queryEntities",
        dbPath,
        kind: "forensicTimeline",
        query: { limit: query.limit, afterOrdinal: query.cursor, host: query.host },
      });
      const page = await store.queryForensicTimeline("c1", query);
      const expected = oracle.entities.map(upgradeForensicEvent);
      expect(page.entities).toEqual(expected);
      expect(JSON.stringify(page.entities)).toBe(JSON.stringify(expected));
      expect(page.entities.map((e) => Object.keys(e))).toEqual(expected.map((e) => Object.keys(e)));
      expect(page.ordinals).toEqual(oracle.ordinals);
      expect(page.nextCursor).toBe(oracle.nextCursor);
      expect(page.total).toBe(oracle.total);
      expect(page).not.toHaveProperty("payloads");
    }
  });

  it("keeps a literal __proto__ key as an own data property, as the clone did", async () => {
    const page = await store.queryForensicTimeline("c1", { limit: 10 });
    const row = page.entities.find((e) => e.id === "ev-4") as unknown as Record<string, unknown>;
    expect(Object.prototype.hasOwnProperty.call(row, "__proto__")).toBe(true);
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
  });

  it("answers an empty page for a case with no database file", async () => {
    const page = await caseSqliteWorker.request({
      op: "queryEntities",
      dbPath: join(root, "missing.sqlite"),
      kind: "forensicTimeline",
      query: { rawPayloads: true },
    });
    expect(page).toEqual({ entities: [], nextCursor: null, total: 0 });
  });
});
