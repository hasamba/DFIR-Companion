// #3572: an analyst unstar made while a batched import holds its evictions (#2816) evicts nothing at
// that moment — neither the unprotect's own cap pass nor the protection re-derive the tag delete
// triggers. The import's commit cap pass carries out what the unstar would have evicted; a rollback
// leaves every row the case held before the import. With no import open, an unstar caps at once.
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { INVESTIGATION_DB_FILENAME, StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { TagsStore } from "../../src/analysis/tags.js";
import { openSuperEvictionHold, superEvictionsHeld } from "../../src/analysis/superEvictionHold.js";
import { loadDatabaseSync } from "../../src/analysis/sqliteRuntime.js";
import { caseSqliteWorker } from "../../src/analysis/caseSqliteWorker.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

const CAP = 100;
const event = (id: string, importBatchId: string): ForensicEvent =>
  ({
    id,
    timestamp: "2026-01-01T00:00:00Z",
    description: `row ${id}`,
    severity: "Info",
    sources: ["test"],
    importBatchId,
  }) as ForensicEvent;
const rows = (prefix: string, from: number, n: number, batch: string): ForensicEvent[] =>
  Array.from({ length: n }, (_, i) => event(`${prefix}${from + i}`, batch));

const superIds = (dbPath: string): string[] => {
  const db = new (loadDatabaseSync())(dbPath);
  try {
    return db
      .prepare("SELECT entity_id AS id FROM entities WHERE kind='superTimeline' ORDER BY row_id")
      .all()
      .map((r) => String((r as { id: string }).id));
  } finally {
    db.close();
  }
};

describe("an unstar during a held batched import (#3572)", () => {
  let root: string;
  let seq = 0;
  beforeEach(async () => {
    root = await mkdtemp(join(tmpdir(), "dfir-unprotect-hold-"));
  });
  afterEach(async () => {
    await rm(root, { recursive: true, force: true });
  });

  async function openCase(cap = CAP) {
    const cases = new CaseStore(root);
    const caseId = `c${seq++}`;
    await cases.createCase({ caseId, name: "n", investigator: "i", aiProvider: "mock" });
    const state = new StateStore(cases);
    await state.save(await state.load(caseId));
    // The import holds through one store; the analyst unstars through another, as the runtime has.
    const runStore = new SuperTimelineStore(cases, cap);
    const tags = new TagsStore(cases, new SuperTimelineStore(cases, cap));
    return { caseId, state, runStore, tags, db: join(cases.stateDir(caseId), INVESTIGATION_DB_FILENAME) };
  }
  type Case = Awaited<ReturnType<typeof openCase>>;
  const star = (c: Case, id: string) =>
    c.tags.add(c.caseId, { targetType: "event", targetId: id, label: "starred", author: "analyst" });

  // `seed` rows held, one of them starred, then a 4-batch run of 20 rows; the unstar lands after
  // batch 1 ("mid") or before the run starts ("before").
  async function scenario(when: "mid" | "before", end: "commit" | "rollback", seed = 99, cap = CAP) {
    const c = await openCase(cap);
    await c.runStore.appendReporting(c.caseId, rows("old", 1, seed, "run-old"));
    const starred = await star(c, "old70");
    const before = superIds(c.db);
    const unstar = () => c.tags.remove(c.caseId, starred.id);
    if (when === "before") await unstar();
    const fence = await c.state.importRowIdMark(c.caseId);
    const release = c.runStore.holdEvictions(c.caseId);
    let afterUnstar: { ids: string[]; evictedTotal: number; rows: number } | null = null;
    for (let b = 0; b < 4; b++) {
      if (when === "mid" && b === 1) {
        const ids0 = superIds(c.db);
        const e0 = (await c.runStore.meta(c.caseId)).evictedTotal;
        await unstar();
        const m = await c.runStore.meta(c.caseId);
        afterUnstar = { ids: superIds(c.db), evictedTotal: m.evictedTotal - e0, rows: m.rows };
        expect(afterUnstar.ids).toEqual(ids0);
      }
      await c.runStore.appendReporting(c.caseId, rows("new", b * 5 + 1, 5, "run-a"), { holdRowId: fence });
    }
    if (end === "rollback") {
      await c.state.rollbackImportBatch(c.caseId, fence, "run-a", ["superTimeline"]);
      release();
      return { c, before, afterUnstar, ids: superIds(c.db), committed: 0 };
    }
    release();
    const committed = (await c.runStore.enforceCap(c.caseId)).count;
    return { c, before, afterUnstar, ids: superIds(c.db), committed };
  }

  it("evicts nothing at the moment it is made, over the cap", async () => {
    // 100 held rows (one starred) + 5 run rows: over the cap once the star is gone.
    const r = await scenario("mid", "rollback", 100);
    expect(r.afterUnstar?.evictedTotal).toBe(0);
    expect(r.afterUnstar?.rows).toBe(105);
    expect(superEvictionsHeld(join(r.c.db))).toBe(false); // released after the rollback
  });

  it("a rollback leaves every row the case held before the import", async () => {
    const r = await scenario("mid", "rollback", 100);
    expect(r.ids).toEqual(r.before);
    expect(await r.c.tags.load(r.c.caseId)).toEqual([]);
  });

  it("the commit reports and leaves exactly what an unstar made before the import does", async () => {
    const mid = await scenario("mid", "commit");
    const control = await scenario("before", "commit");
    expect(mid.ids).toEqual(control.ids);
    expect(mid.committed).toBe(control.committed);
    expect(mid.committed).toBe(19);
    expect(mid.ids).toHaveLength(CAP);
  });

  it("over the cap, the commit pass carries out the deferred eviction", async () => {
    const r = await scenario("mid", "commit", 100);
    expect(r.ids).toHaveLength(CAP);
    expect(r.committed).toBe(20); // 120 rows, nothing protected any more
    expect((await r.c.runStore.meta(r.c.caseId)).evictedTotal).toBe(20);
  });

  it("with no import open, an unstar still caps at once", async () => {
    const c = await openCase(10);
    await c.runStore.appendReporting(c.caseId, rows("r", 1, 10, "run-old"));
    const starred = await star(c, "r1");
    await c.runStore.appendReporting(c.caseId, rows("r", 11, 1, "run-old"));
    expect(superIds(c.db)).toHaveLength(11);
    await c.tags.remove(c.caseId, starred.id);
    expect(superIds(c.db)).toEqual(rows("r", 2, 10, "x").map((e) => e.id));
    const meta = await c.runStore.meta(c.caseId);
    expect(meta.rows).toBe(10);
    expect(meta.evictedTotal).toBe(1);
  });

  it("an unstar already under way when the import opens its hold evicts nothing after it", async () => {
    const c = await openCase();
    await c.runStore.appendReporting(c.caseId, rows("old", 1, 100, "run-old"));
    const starred = await star(c, "old70");
    await c.runStore.appendReporting(c.caseId, rows("old", 101, 1, "run-old")); // at the cap, plus the star
    const before = superIds(c.db);
    expect(before).toHaveLength(101);
    // The run opens its hold while the unstar waits on its migration check — after the unstar
    // started, before its writes are posted.
    let release: (() => void) | null = null;
    const request = caseSqliteWorker.request.bind(caseSqliteWorker);
    const spy = vi.spyOn(caseSqliteWorker, "request").mockImplementation((message) => {
      if (!release && (message as { op?: string }).op === "superMigrateNeeded")
        release = c.runStore.holdEvictions(c.caseId);
      return request(message);
    });
    try {
      await c.tags.remove(c.caseId, starred.id);
    } finally {
      spy.mockRestore();
    }
    expect(release).not.toBeNull();
    expect(superIds(c.db)).toEqual(before);
    expect((await c.runStore.meta(c.caseId)).evictedTotal).toBe(0);
    release!();
  });

  it("a hold is counted per case database and its release is idempotent", () => {
    const a = openSuperEvictionHold("/x/a.db");
    const b = openSuperEvictionHold("/x/a.db");
    a();
    a();
    expect(superEvictionsHeld("/x/a.db")).toBe(true);
    expect(superEvictionsHeld("/x/b.db")).toBe(false);
    b();
    expect(superEvictionsHeld("/x/a.db")).toBe(false);
  });
});
