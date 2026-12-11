// #3561: an analyst star or tag made while a batched import holds its evictions (#2816) must not
// evict the rows the import is holding back. Starring re-derives protection (reconcileSuperProtection);
// that re-derive enforces the cap only over what it RELEASED, so a star or tag — which releases
// nothing — leaves a rolled-back import's store exactly as the case had it, and leaves the import's
// commit pass to report every eviction it caused. A genuine release still evicts at once.
import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { INVESTIGATION_DB_FILENAME, StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { TagsStore } from "../../src/analysis/tags.js";
import { loadDatabaseSync } from "../../src/analysis/sqliteRuntime.js";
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

function withDb<T>(dbPath: string, fn: (db: InstanceType<ReturnType<typeof loadDatabaseSync>>) => T): T {
  const db = new (loadDatabaseSync())(dbPath);
  try {
    return fn(db);
  } finally {
    db.close();
  }
}
const superIds = (dbPath: string): string[] =>
  withDb(dbPath, (db) =>
    db
      .prepare("SELECT entity_id AS id FROM entities WHERE kind='superTimeline' ORDER BY row_id")
      .all()
      .map((r) => String((r as { id: string }).id)),
  );

type Action = "none" | "star" | "tag-non-row";

describe("a star or tag during a held batched import (#3561)", () => {
  let root: string;
  let seq = 0;
  beforeEach(async () => {
    root = await mkdtemp(join(tmpdir(), "dfir-protect-hold-"));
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
    const store = new SuperTimelineStore(cases, cap);
    const tags = new TagsStore(cases, store);
    return { caseId, state, store, tags, db: join(cases.stateDir(caseId), INVESTIGATION_DB_FILENAME) };
  }

  // 99 rows held, then a 4-batch run of 20 rows; the action lands after batch 1 ("mid") or before
  // the run starts ("before"). Returns what a check right after the action, a rollback or a commit sees.
  async function scenario(action: Action, when: "mid" | "before", end: "commit" | "rollback") {
    const c = await openCase();
    await c.store.appendReporting(c.caseId, rows("old", 1, 99, "run-old"));
    const before = superIds(c.db);
    const act = async () => {
      if (action === "star")
        await c.tags.add(c.caseId, {
          targetType: "event",
          targetId: "old70",
          label: "starred",
          author: "analyst",
        });
      if (action === "tag-non-row")
        await c.tags.add(c.caseId, {
          targetType: "event",
          targetId: "forensic-1",
          label: "x",
          author: "analyst",
        });
    };
    if (when === "before") await act();
    const fence = await c.state.importRowIdMark(c.caseId);
    let afterAction: { ids: string[]; evictedTotal: number } | null = null;
    for (let b = 0; b < 4; b++) {
      if (when === "mid" && b === 1) {
        await act();
        afterAction = { ids: superIds(c.db), evictedTotal: (await c.store.meta(c.caseId)).evictedTotal };
      }
      const out = await c.store.appendReporting(c.caseId, rows("new", b * 5 + 1, 5, "run-a"), {
        holdRowId: fence,
      });
      expect(out.evicted.count).toBe(0);
    }
    if (end === "rollback") {
      await c.state.rollbackImportBatch(c.caseId, fence, "run-a", ["superTimeline"]);
      return { before, afterAction, ids: superIds(c.db), committed: 0, tags: await c.tags.load(c.caseId) };
    }
    const committed = (await c.store.enforceCap(c.caseId)).count;
    return { before, afterAction, ids: superIds(c.db), committed, tags: await c.tags.load(c.caseId) };
  }

  for (const action of ["star", "tag-non-row"] as const) {
    it(`${action}: evicts nothing at the moment it is made`, async () => {
      const r = await scenario(action, "mid", "rollback");
      expect(r.afterAction?.ids).toEqual([...r.before, ...rows("new", 1, 5, "run-a").map((e) => e.id)]);
      expect(r.afterAction?.evictedTotal).toBe(0);
    });

    it(`${action}: a rollback leaves every row the case held before the import`, async () => {
      const r = await scenario(action, "mid", "rollback");
      expect(r.ids).toEqual(r.before);
      expect(r.tags.map((t) => t.targetId)).toEqual([action === "star" ? "old70" : "forensic-1"]);
    });

    it(`${action}: the commit reports and leaves exactly what the matching control does`, async () => {
      const mid = await scenario(action, "mid", "commit");
      // A star takes its row out of the cap's count, so its control is the same star made earlier.
      const control =
        action === "star"
          ? await scenario("star", "before", "commit")
          : await scenario("none", "mid", "commit");
      expect(mid.ids).toEqual(control.ids);
      expect(mid.committed).toBe(control.committed);
      expect(mid.committed).toBe(action === "star" ? 18 : 19);
    });
  }

  it("a re-derive that releases a row still enforces the cap at once", async () => {
    const c = await openCase(10);
    await c.store.appendReporting(c.caseId, rows("r", 1, 10, "run-old"));
    // Protection with no tag behind it (a crash between a tag delete and its unprotect).
    withDb(c.db, (db) => db.prepare("INSERT INTO super_protected(event_id) VALUES('r1')").run());
    await c.store.appendReporting(c.caseId, rows("r", 11, 1, "run-old"));
    expect(superIds(c.db)).toHaveLength(11);
    withDb(c.db, (db) => db.prepare("UPDATE tags_protect_gen SET n = n + 1 WHERE id = 1").run());
    const meta = await c.store.meta(c.caseId); // the read re-derives, releases r1 and caps
    expect(superIds(c.db)).toEqual(rows("r", 2, 10, "x").map((e) => e.id));
    expect(meta.rows).toBe(10);
    expect(meta.evictedTotal).toBe(1);
  });
});
