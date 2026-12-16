// #3676: a full save ships the forensic timeline to the sqlite worker as JSON text instead of
// cloning every row object. It must leave the database exactly as the object save does — the same
// rows, row ids, ordinals, versions and payloads, the same value and term index, the same counts and
// grade marks — on every save of a sequence. Each test runs the same saves into two databases, one
// through each form, and compares every table after every save.
import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { caseSqliteWorker } from "../../src/analysis/caseSqliteWorker.js";
import { loadDatabaseSync } from "../../src/analysis/sqliteRuntime.js";
import { emptyState, type ForensicEvent, type InvestigationState } from "../../src/analysis/stateTypes.js";
import { jsonExact, shipForensicRows } from "../../src/analysis/stateStoreShip.js";

function event(id: string, day: number, extra: Record<string, unknown> = {}): ForensicEvent {
  return {
    id,
    timestamp: `2026-07-${String(day).padStart(2, "0")}T10:00:00.000Z`,
    description: `row ${id} ran C:\\Temp\\${id}.exe from 10.0.0.${day}`,
    path: `C:\\Temp\\${id}.exe`,
    asset: `WS-${day % 3}`,
    severity: "Medium",
    sources: ["test"],
    mitreTechniques: ["T1059.001"],
    ...extra,
  } as unknown as ForensicEvent;
}

const state = (rows: ForensicEvent[]): InvestigationState => ({ ...emptyState("c"), forensicTimeline: rows });

const saveObjects = (dbPath: string, rows: ForensicEvent[]) =>
  caseSqliteWorker.request<number>({ op: "saveState", dbPath, state: state(rows), unsettleMerge: true });

const saveShipped = (dbPath: string, rows: ForensicEvent[]) =>
  caseSqliteWorker.request<number>({
    op: "saveState",
    dbPath,
    state: state([]),
    unsettleMerge: true,
    forensicRows: shipForensicRows(rows),
  });

const TABLES: Record<string, string> = {
  entities:
    "SELECT row_id, kind, entity_id, ordinal, version, timestamp, timestamp_ms, host, source, severity, " +
    "content_key, payload FROM entities ORDER BY row_id",
  values: "SELECT row_id, name, value, kind, host, ordinal FROM entity_values ORDER BY row_id, name, value",
  terms: "SELECT rowid, * FROM event_terms ORDER BY rowid",
  counts: "SELECT kind, count FROM entity_counts ORDER BY kind",
};

function dump(dbPath: string): Record<string, unknown[]> {
  const DatabaseSync = loadDatabaseSync();
  const db = new DatabaseSync(dbPath);
  try {
    return Object.fromEntries(Object.entries(TABLES).map(([name, sql]) => [name, db.prepare(sql).all()]));
  } finally {
    db.close();
  }
}

let dir: string;
let objectsDb: string;
let shippedDb: string;

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "save-shipped-"));
  objectsDb = join(dir, "objects.sqlite");
  shippedDb = join(dir, "shipped.sqlite");
});
afterEach(async () => {
  await rm(dir, { recursive: true, force: true });
});

async function sameAfterEverySave(saves: ForensicEvent[][], before?: (dbPath: string) => Promise<void>) {
  for (const dbPath of [objectsDb, shippedDb]) {
    await saveObjects(dbPath, []);
    await before?.(dbPath);
  }
  for (const rows of saves) {
    const a = await saveObjects(objectsDb, rows);
    const b = await saveShipped(shippedDb, rows);
    expect(b).toBe(a); // the merge generation
    expect(dump(shippedDb)).toEqual(dump(objectsDb));
  }
}

describe("a shipped forensic timeline saves exactly as the object form (#3676)", () => {
  it("inserts, moves, rewrites and deletes rows the same way", async () => {
    const base = [event("a", 10), event("b", 11), event("c", 12)];
    await sameAfterEverySave([
      base,
      [event("x", 1), event("y", 2), ...base], // earlier evidence: rows move, nothing rewritten
      [event("x", 1), event("b", 11, { severity: "High", description: "row b changed" }), event("d", 13)],
      [event("x", 1), event("b", 11, { severity: "High", description: "row b changed" }), event("d", 13)],
    ]);
  });

  it("respaces ordinals the same way when a gap is full", async () => {
    const list = Array.from({ length: 40 }, (_, i) => event(`e${i}`, 1 + (i % 28)));
    await sameAfterEverySave([list, [...list].reverse(), list.slice(5), [event("first", 1), ...list]]);
  });

  it("matches duplicate ids the same way, a changed sibling included", async () => {
    const d1 = event("d", 10, { description: "d first" });
    const d2 = event("d", 11, { description: "d second" });
    const d3 = event("d", 12, { description: "d third" });
    await sameAfterEverySave([
      [d1, d2, d3],
      [event("d", 1, { description: "d new" }), d3, d2, d1],
      [d3, { ...d2, description: "d second changed" }, d1],
    ]);
  });

  it("treats a missing, empty or non-string id as id-less, the same way", async () => {
    const idless = (n: number, id: unknown) => ({ ...event(`n${n}`, n), id }) as unknown as ForensicEvent;
    const rows = [idless(1, undefined), idless(2, ""), idless(3, 7), event("k", 4)];
    await sameAfterEverySave([rows, rows, [event("z", 1), ...rows]]);
  });

  it("indexes a row whose JSON reading differs from the object from the object, as before", async () => {
    const odd = [
      event("nan", 3, { asset: Number.NaN }),
      event("date", 4, { path: new Date("2026-07-04T00:00:00.000Z") }),
      event("undef", 5, { asset: undefined, user: undefined }),
      event("neg", 6, { pid: -0 }),
      event("sparse", 7, { mitreTechniques: ["T1003", , "T1059"] }), // eslint-disable-line no-sparse-arrays
    ];
    expect(shipForensicRows(odd).objectAt).toEqual([0, 1, 2, 3, 4]);
    await sameAfterEverySave([odd, [event("first", 1), ...odd], odd.slice(1)]);
  });

  it("marks inserted rows for grading the same way in both grade-arm modes", async () => {
    for (const mode of [true, "held"] as const) {
      const arm = async (dbPath: string) => {
        await caseSqliteWorker.request({ op: "armGrade", dbPath, token: "t", mode });
      };
      objectsDb = join(dir, `objects-${mode}.sqlite`);
      shippedDb = join(dir, `shipped-${mode}.sqlite`);
      const marked = event("m", 9, { gradePending: true });
      await sameAfterEverySave(
        [
          [event("a", 10), marked],
          [event("x", 1), event("a", 10, { severity: "High" }), marked],
        ],
        arm,
      );
    }
  });
});

describe("jsonExact (#3676)", () => {
  it("accepts plain JSON data", () => {
    expect(jsonExact({ a: "x", b: [1, 2.5, true, null], c: { d: "" } })).toBe(true);
    expect(jsonExact(Object.assign(Object.create(null), { a: 1 }))).toBe(true);
  });

  it("refuses anything that does not come back from JSON as it went in", () => {
    for (const v of [
      undefined,
      Number.NaN,
      Infinity,
      -0,
      10n,
      () => 1,
      Symbol("s"),
      new Date(0),
      new Map(),
      Buffer.from("x"),
      { a: undefined },
      { toJSON: () => 1 },
      JSON.parse('{"__proto__": 1}'),
      [1, , 2], // eslint-disable-line no-sparse-arrays
      Object.assign([1], { extra: 2 }),
    ]) {
      expect(jsonExact({ v })).toBe(false);
    }
  });
});
