// #4333: at the row limit, choosing the rows to drop read every super row in full, up to three times.
// The choice now reads index entries only and is made once. Which rows go, their order and the report
// must not move, so the pass is compared with the statements it had before.
import { randomUUID } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runInNewContext } from "node:vm";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  CASE_SQLITE_SCHEMA_SQL,
  SUPER_DOOMED_SQL,
  SUPER_FLOOR_SQL,
} from "../../src/analysis/caseSqliteSchema.js";
import { SUPER_WORKER_SOURCE } from "../../src/analysis/caseSqliteWorkerSuper.js";
import { TAGS_WORKER_SOURCE } from "../../src/analysis/caseSqliteWorkerTags.js";
import { loadDatabaseSync } from "../../src/analysis/sqliteRuntime.js";

type Db = InstanceType<ReturnType<typeof loadDatabaseSync>>;
type Evicted = { count: number; setAside: number; from: string; to: string };

const sandbox: Record<string, unknown> = { randomUUID };
runInNewContext(
  `${TAGS_WORKER_SOURCE}\n${SUPER_WORKER_SOURCE}\nthis.enforceSuperCap = enforceSuperCap;`,
  sandbox,
);
const enforce = sandbox.enforceSuperCap as (db: Db, max: number, hold?: number) => Evicted;

// The floor and the choice as they were before #4333.
const OLD_FLOOR =
  "SELECT e.row_id AS row_id FROM entities e WHERE e.kind='superTimeline' " +
  "AND EXISTS(SELECT 1 FROM super_set_aside s WHERE s.event_id=e.entity_id) " +
  "AND NOT EXISTS(SELECT 1 FROM super_protected p WHERE p.event_id=e.entity_id) " +
  "ORDER BY e.row_id DESC LIMIT 1 OFFSET ?";
const OLD_DOOMED =
  "SELECT e.row_id AS row_id, e.timestamp AS ts, e.timestamp_ms AS ms, " +
  "(CASE WHEN EXISTS(SELECT 1 FROM super_set_aside s WHERE s.event_id=e.entity_id) THEN 1 ELSE 0 END) AS member, " +
  "(CASE WHEN e.row_id>=? AND EXISTS(SELECT 1 FROM super_set_aside s WHERE s.event_id=e.entity_id) THEN 1 ELSE 0 END) AS aside " +
  "FROM entities e WHERE e.kind='superTimeline' " +
  "AND NOT EXISTS (SELECT 1 FROM super_protected p WHERE p.event_id=e.entity_id) " +
  "ORDER BY aside ASC, e.row_id ASC LIMIT ?";

const superIds = (db: Db): number[] =>
  db
    .prepare("SELECT row_id FROM entities WHERE kind='superTimeline' ORDER BY row_id")
    .all()
    .map((r) => Number((r as { row_id: unknown }).row_id));
const listed = (db: Db, table: string): string[] =>
  db
    .prepare(`SELECT DISTINCT event_id FROM ${table} ORDER BY event_id`)
    .all()
    .map((r) => String((r as { event_id: unknown }).event_id));

/** What the pass before #4333 deleted: the row ids, how many were set aside, and their times. */
function oldChoice(db: Db, cap: number, hold = -1): { ids: number[]; setAside: number; times: string[] } {
  const free = Number(
    (
      db
        .prepare(
          "SELECT count(*) AS n FROM entities e WHERE e.kind='superTimeline' AND NOT EXISTS (SELECT 1 FROM super_protected p WHERE p.event_id=e.entity_id)",
        )
        .get() as { n: unknown }
    ).n,
  );
  if (free <= cap) return { ids: [], setAside: 0, times: [] };
  const keep = cap - Math.max(1, Math.ceil(cap * 0.1));
  const floorRow = keep > 0 ? (db.prepare(OLD_FLOOR).get(keep - 1) as { row_id: unknown } | undefined) : null;
  const floor = keep <= 0 ? Number.MAX_SAFE_INTEGER : floorRow ? Number(floorRow.row_id) : 0;
  const rows = (
    db.prepare(OLD_DOOMED).all(floor, free - cap) as { row_id: number; ts: string | null; member: number }[]
  ).filter((r) => r.row_id > hold);
  return {
    ids: rows.map((r) => r.row_id),
    setAside: rows.filter((r) => r.member).length,
    times: rows.flatMap((r) => (r.ts ? [r.ts] : [])).sort(),
  };
}

describe("the cap pass reads index entries only (#4333)", () => {
  let dir = "";
  let db: Db;
  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), "dfir-super-cap-"));
    db = new (loadDatabaseSync())(join(dir, "investigation.sqlite"));
    db.exec(CASE_SQLITE_SCHEMA_SQL);
  });
  afterEach(async () => {
    db.close();
    await rm(dir, { recursive: true, force: true });
  });

  const add = (id: string | null, ordinal: number, at: number | null = ordinal): void => {
    const ts = at === null ? null : new Date(1.7e12 + at * 1000).toISOString();
    db.prepare(
      "INSERT INTO entities(kind, entity_id, ordinal, timestamp, timestamp_ms, payload) VALUES ('superTimeline', ?, ?, ?, ?, '{}')",
    ).run(id, ordinal, ts, ts ? Date.parse(ts) : null);
  };
  const mark = (table: "super_protected" | "super_set_aside", id: string): void => {
    db.prepare(`INSERT OR IGNORE INTO ${table}(event_id) VALUES (?)`).run(id);
  };
  const plan = (sql: string, ...params: number[]): string =>
    db
      .prepare(`EXPLAIN QUERY PLAN ${sql}`)
      .all(...params)
      .map((r) => String((r as { detail: unknown }).detail))
      .join(" | ");

  it("plans the choice and the floor on a covering index", () => {
    for (const text of [plan(SUPER_DOOMED_SQL, 0, 5), plan(SUPER_FLOOR_SQL, 5)]) {
      expect(text).toContain("SEARCH e USING COVERING INDEX");
      expect(text).not.toMatch(/(?:SCAN|SEARCH) e (?!USING COVERING INDEX)/);
    }
  });

  it("does not look for the set-aside floor when nothing was set aside", () => {
    for (let i = 0; i < 6; i++) add(`e${i}`, i);
    const asked: string[] = [];
    const spy = new Proxy(db, {
      get(target, key) {
        if (key === "prepare") return (sql: string) => (asked.push(sql), target.prepare(sql));
        const value = Reflect.get(target, key) as unknown;
        return typeof value === "function" ? (value as (...a: unknown[]) => unknown).bind(target) : value;
      },
    });
    expect(enforce(spy, 4).count).toBe(2);
    expect(asked).not.toContain(SUPER_FLOOR_SQL);
    expect(asked.filter((sql) => sql.includes(SUPER_DOOMED_SQL))).toHaveLength(1);
  });

  // A small fixed generator, so a failure repeats.
  const random = (seed: number) => () => {
    seed = (seed * 1103515245 + 12345) % 2147483648;
    return seed / 2147483648;
  };

  it.each(Array.from({ length: 24 }, (_, i) => i + 1))("drops the same rows as before, mix %i", (seed) => {
    const next = random(seed);
    const rows = 20 + Math.floor(next() * 40);
    // Some stores hold ordinals that run against the row ids: a restored case may, and the row id decides.
    const reversed = seed % 4 === 0;
    for (let i = 0; i < rows; i++) {
      // Now and then a row without an id, an undated row, or an id that an older row already has.
      const id = next() < 0.05 ? null : `e${next() < 0.1 ? Math.floor(next() * (i + 1)) : i}`;
      add(id, reversed ? rows - i : i, next() < 0.1 ? null : Math.floor(next() * 500));
      if (id && next() < (seed % 3 === 0 ? 0.8 : 0.2)) mark("super_set_aside", id);
      if (id && next() < 0.1) mark("super_protected", id);
      if (id && next() < 0.3)
        db.prepare("INSERT OR IGNORE INTO super_labels(event_id, label) VALUES (?, 'x')").run(id);
    }
    // One cap after the other on the same store: each pass starts with an empty choice.
    for (const cap of [rows - 5, Math.floor(rows / 2), 10, 3, 1, 0]) {
      const held = seed % 2 === 0 ? Math.floor(next() * rows) : undefined;
      const before = superIds(db);
      const expected = oldChoice(db, cap, held);
      db.exec("BEGIN IMMEDIATE");
      const evicted = enforce(db, cap, held);
      db.exec("COMMIT");
      const gone = new Set(expected.ids);
      expect(superIds(db)).toEqual(before.filter((id) => !gone.has(id)));
      expect({ count: evicted.count, setAside: evicted.setAside }).toEqual({
        count: expected.ids.length,
        setAside: expected.setAside,
      });
      if (expected.times.length === expected.ids.length && expected.ids.length)
        expect([evicted.from, evicted.to]).toEqual([expected.times[0], expected.times.at(-1)]);
      if (expected.ids.length) {
        const live = new Set(
          db
            .prepare("SELECT entity_id FROM entities WHERE kind='superTimeline' AND entity_id IS NOT NULL")
            .all()
            .map((r) => String((r as { entity_id: unknown }).entity_id)),
        );
        for (const table of ["super_labels", "super_set_aside"])
          expect(listed(db, table).filter((id) => !live.has(id))).toEqual([]);
      }
    }
  });

  it("starts clean after a pass that was rolled back", () => {
    for (let i = 0; i < 8; i++) add(`e${i}`, i);
    db.exec("BEGIN IMMEDIATE");
    expect(enforce(db, 3).count).toBe(5);
    db.exec("ROLLBACK");
    expect(superIds(db)).toHaveLength(8);
    db.exec("BEGIN IMMEDIATE");
    expect(enforce(db, 6).count).toBe(2);
    db.exec("COMMIT");
    expect(superIds(db)).toEqual([3, 4, 5, 6, 7, 8]);
  });
});
