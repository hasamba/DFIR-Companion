// #3549: every star, unstar and analyst tag moves the protect generation, so the next super-timeline
// call re-derives protection (reconcileSuperProtection) and runs the cap pass. Two of its reads were
// planned as walks of the big tables — every tagger tag, every super-timeline row. They are restated
// so the planner drives from the small index/table; the answers must not move. Cases never get
// ANALYZE statistics, so a plan on a tiny case is the plan on a 370k-row one.
import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadDatabaseSync } from "../../src/analysis/sqliteRuntime.js";
import {
  CASE_SQLITE_SCHEMA_SQL,
  PROTECTED_TAG_TARGETS_SQL,
  SUPER_PROTECTED_JOIN_COUNT_SQL,
  SUPER_PROTECTED_WALK_COUNT_SQL,
  TAGGER_PREFIX_SQL,
} from "../../src/analysis/caseSqliteSchema.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import { TAGS_WORKER_SOURCE } from "../../src/analysis/caseSqliteWorkerTags.js";

type Db = InstanceType<ReturnType<typeof loadDatabaseSync>>;

// What master read (caseSqliteWorkerSuper.ts before #3549).
const OLD_TARGETS =
  "SELECT target_id FROM tags WHERE target_type='event' AND target_id <> '' " +
  "AND (?1 = '' OR substr(author, 1, length(?1)) <> ?1)";
const OLD_COUNT =
  "SELECT count(*) AS n FROM entities e WHERE e.kind='superTimeline' " +
  "AND EXISTS (SELECT 1 FROM super_protected p WHERE p.event_id=e.entity_id)";
it("keeps the walk count verbatim for a mostly protected store", () => {
  expect(SUPER_PROTECTED_WALK_COUNT_SQL).toBe(OLD_COUNT);
});

async function openDb(): Promise<Db> {
  const dir = await mkdtemp(join(tmpdir(), "dfir-super-protect-reads-"));
  const db = new (loadDatabaseSync())(join(dir, "investigation.sqlite"));
  db.exec(CASE_SQLITE_SCHEMA_SQL);
  return db;
}

let ordinal = 0;
function addTag(db: Db, targetType: string, targetId: string, author: string, label = "x"): void {
  db.prepare(
    "INSERT INTO tags(id, target_type, target_id, label, author, created_at) VALUES (?, ?, ?, ?, ?, '2026-01-01')",
  ).run(`t${ordinal++}`, targetType, targetId, label, author);
}
function addRow(db: Db, kind: string, entityId: string | null): void {
  db.prepare("INSERT INTO entities(kind, entity_id, ordinal, payload) VALUES (?, ?, ?, '{}')").run(
    kind,
    entityId,
    ordinal++,
  );
}

const planOf = (db: Db, sql: string): string =>
  db
    .prepare(`EXPLAIN QUERY PLAN ${sql}`)
    .all()
    .map((r) => String((r as { detail: unknown }).detail))
    .join(" | ");
const ids = (db: Db, sql: string, ...p: string[]): string[] =>
  db
    .prepare(sql)
    .all(...p)
    .map((r) => String((r as { target_id: unknown }).target_id))
    .sort();
const count = (db: Db, sql: string): number => Number((db.prepare(sql).get() as { n: unknown }).n);

describe("protection re-derive reads (#3549)", () => {
  it("reads the same analyst event targets as before, duplicates included", async () => {
    const db = await openDb();
    addTag(db, "event", "e1", "analyst", "starred");
    addTag(db, "event", "e1", "analyst", "suspicious"); // two qualifying tags, one target
    addTag(db, "event", "e1", `${TAGGER_PREFIX_SQL}rules`); // and a tagger tag on it
    addTag(db, "event", "e2", `${TAGGER_PREFIX_SQL}rules`);
    addTag(db, "event", "e3", "Tagger:case"); // case-sensitive: an analyst
    addTag(db, "event", "e4", "tagger"); // shorter than the prefix: an analyst
    addTag(db, "event", "e5", "");
    addTag(db, "event", "", "analyst"); // empty target
    addTag(db, "ioc", "i1", "analyst"); // not an event
    addTag(db, "ioc", "i2", `${TAGGER_PREFIX_SQL}rules`);
    const before = ids(db, OLD_TARGETS, TAGGER_PREFIX_SQL);
    expect(before).toEqual(["e1", "e1", "e3", "e4", "e5"]);
    expect(ids(db, PROTECTED_TAG_TARGETS_SQL)).toEqual(before);
    db.close();
  });

  it("counts the same protected rows as before", async () => {
    const db = await openDb();
    for (let i = 0; i < 6; i++) addRow(db, "superTimeline", `s${i}`);
    addRow(db, "superTimeline", "s1"); // two rows share an id: both count
    addRow(db, "superTimeline", "");
    addRow(db, "superTimeline", null);
    addRow(db, "forensicTimeline", "s2"); // another kind: never counts
    for (const id of ["s1", "s2", "", "gone"])
      db.prepare("INSERT INTO super_protected(event_id) VALUES (?)").run(id);
    db.prepare("INSERT INTO super_protected(event_id) VALUES (NULL)").run();
    expect(count(db, OLD_COUNT)).toBe(4);
    expect(count(db, SUPER_PROTECTED_JOIN_COUNT_SQL)).toBe(4);
    db.close();
  });

  it("plans both reads from the small side", async () => {
    const db = await openDb();
    expect(planOf(db, PROTECTED_TAG_TARGETS_SQL)).toContain("tags_analyst_idx");
    const join = planOf(db, SUPER_PROTECTED_JOIN_COUNT_SQL);
    expect(join).toMatch(/^SCAN p/);
    expect(join).toContain("entities_id_idx");
    db.close();
  });

  it("still answers on a case whose read indexes are missing", async () => {
    const db = await openDb();
    addTag(db, "event", "e1", "analyst");
    addTag(db, "event", "e2", `${TAGGER_PREFIX_SQL}rules`);
    addRow(db, "superTimeline", "e1");
    db.prepare("INSERT INTO super_protected(event_id) VALUES ('e1')").run();
    db.exec("DROP INDEX tags_analyst_idx; DROP INDEX entities_id_idx;");
    expect(ids(db, PROTECTED_TAG_TARGETS_SQL)).toEqual(ids(db, OLD_TARGETS, TAGGER_PREFIX_SQL));
    expect(count(db, SUPER_PROTECTED_JOIN_COUNT_SQL)).toBe(count(db, OLD_COUNT));
    db.close();
  });

  it("the worker splices the restated reads in", () => {
    expect(TAGS_WORKER_SOURCE).toContain(JSON.stringify(PROTECTED_TAG_TARGETS_SQL));
    expect(TAGS_WORKER_SOURCE).toContain(JSON.stringify(SUPER_PROTECTED_JOIN_COUNT_SQL));
  });
});

describe("the cap evicts the same rows on either count path (#3549)", () => {
  const ev = (id: string, day: number): ForensicEvent => ({
    id,
    timestamp: `2026-06-${String(day).padStart(2, "0")}T00:00:00Z`,
    description: `event ${id}`,
    severity: "Info",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
  });
  // cap 3; ten rows, then `protect` of them protected, then four more appended past the cap. The cap
  // keeps every protected row plus the newest three unprotected inserts.
  async function survivors(protect: string[]): Promise<string[]> {
    const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-super-cap-paths-")));
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    const store = new SuperTimelineStore(cases, 3);
    const rows = Array.from({ length: 10 }, (_, i) => ev(`r${i}`, 20 - i));
    for (const row of rows) await new SuperTimelineStore(cases, 1000).append("c1", [row]);
    for (const id of protect) expect(await store.protect("c1", id)).toBe(true);
    await store.append("c1", [ev("n0", 1), ev("n1", 2), ev("n2", 3), ev("n3", 4)]);
    return (await store.query("c1", {})).events.map((e) => e.id).sort();
  }

  it("few protected rows (the join count)", async () => {
    expect(await survivors(["r0", "r5"])).toEqual(["n1", "n2", "n3", "r0", "r5"]);
  });

  it("most rows protected (the walk count)", async () => {
    const most = ["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8"];
    expect(await survivors(most)).toEqual([...["n1", "n2", "n3"], ...most].sort());
  });
});
