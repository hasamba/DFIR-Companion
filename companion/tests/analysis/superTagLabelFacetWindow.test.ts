// #3523: the super-timeline Tags facet with a time window reads the window's own rows (by
// entities_time_idx) instead of one ordinal walk per label. It must list exactly the labels the old
// per-label check listed — on every window shape, on either side of its row thresholds, with undated
// rows, NULL and duplicate entity ids, equal timestamps, stars, sidecar labels and event tags whose
// target is not a super row. The worker fragment runs in a VM against a reference copy of the old SQL.
import { describe, it, expect } from "vitest";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runInNewContext } from "node:vm";
import { loadDatabaseSync } from "../../src/analysis/sqliteRuntime.js";
import { CASE_SQLITE_SCHEMA_SQL } from "../../src/analysis/caseSqliteSchema.js";
import { SUPER_WORKER_SOURCE } from "../../src/analysis/caseSqliteWorkerSuper.js";
import { SUPER_QUERY_WORKER_SOURCE } from "../../src/analysis/caseSqliteWorkerSuperQuery.js";
import { SUPER_SORT_WORKER_SOURCE } from "../../src/analysis/caseSqliteWorkerSuperSort.js";

type Db = InstanceType<ReturnType<typeof loadDatabaseSync>>;
interface Query {
  labelsFromTags?: boolean;
  from?: string;
  to?: string;
  limit?: number;
  offset?: number;
}
interface Worker {
  facet: (db: Db, query: Query) => string[];
  querySuper: (dbPath: string, query: Query) => unknown;
}

const BASE = Date.UTC(2026, 0, 1);
const ROWS = 400;
const at = (slot: number): number => BASE + slot * 1000;
const iso = (ms: number): string => new Date(ms).toISOString();
// Time order differs from insert order, and every third slot is shared by three rows.
const slotOf = (i: number): number => Math.floor(((i * 7919) % ROWS) / 3);
const undated = (i: number): boolean => i % 13 === 0;

function seed(): string {
  const dbPath = join(mkdtempSync(join(tmpdir(), "dfir-facet-window-")), "case.sqlite");
  const db = new (loadDatabaseSync())(dbPath);
  db.exec(CASE_SQLITE_SCHEMA_SQL);
  const entity = db.prepare(
    "INSERT INTO entities(kind, entity_id, ordinal, timestamp_ms, payload) VALUES (?, ?, ?, ?, ?)",
  );
  for (let i = 0; i < ROWS; i += 1) {
    // a NULL id every 37th row, and every 50th row repeats the id before it
    const id = i % 37 === 0 ? null : i % 50 === 1 ? `st-${i - 1}` : `st-${i}`;
    entity.run("superTimeline", id, i, undated(i) ? null : at(slotOf(i)), JSON.stringify({ id, n: i }));
  }
  // A legacy row whose timestamp_ms is not a number: SQLite sorts TEXT above every number.
  entity.run("superTimeline", "st-legacy", ROWS, "legacy", "{}");
  for (let i = 0; i < 20; i += 1) entity.run("forensicTimeline", `fe-${i}`, i, at(i), "{}");
  const tag = db.prepare(
    "INSERT INTO tags(id, target_type, target_id, label, author, created_at) VALUES (?, ?, ?, ?, ?, ?)",
  );
  let n = 0;
  const add = (type: string, target: string, label: string): void => {
    n += 1;
    tag.run(`t-${n}`, type, target, label, label.startsWith("rule") ? "tagger:rules" : "analyst", iso(BASE));
  };
  for (let i = 0; i < ROWS; i += 3) add("event", `st-${i}`, `rule-${i % 7}`);
  for (let i = 0; i < ROWS; i += 41) add("event", `st-${i}`, "starred");
  add("event", "st-26", "only-undated"); // 26 % 13 === 0: an undated row
  add("event", "st-37", "only-null-id-row"); // row 37 has a NULL id: no row carries it
  add("event", "st-50", "only-duplicate"); // rows 50 and 51 share st-50
  add("event", `st-${ROWS - 2}`, "lone-late");
  for (let i = 0; i < 20; i += 1) add("event", `fe-${i}`, "forensic-only");
  add("ioc", "st-4", "ioc-not-event");
  add("event", "st-999", "no-such-row");
  add("event", "st-legacy", "legacy-ts");
  add("event", `st-${ROWS - 5}`, "nul\u0000inside");
  for (let k = 0; k < 30; k += 1) add("event", "st-9", `many-on-one-${k}`);
  const sidecar = db.prepare("INSERT INTO super_labels(event_id, label) VALUES (?, ?)");
  for (let i = 1; i < ROWS; i += 17) sidecar.run(`st-${i}`, i % 2 ? "sidecar-a" : "starred");
  sidecar.run("st-3", "sidecar-hidden-by-tag"); // st-3 carries an event tag, so its sidecar label is not its own
  sidecar.run("st-41", "sidecar-hidden-by-star"); // st-41's only event tag is a star: it still hides the sidecar
  db.close();
  return dbPath;
}

const functionText = (source: string, name: string): string => {
  const start = source.indexOf(`function ${name}(`);
  expect(start).toBeGreaterThanOrEqual(0);
  return source.slice(start, source.indexOf("\n}\n", start) + 2);
};

function worker(windowRows?: number, probeRows?: number): Worker {
  let source = SUPER_QUERY_WORKER_SOURCE;
  const set = (name: string, value: number | undefined): void => {
    if (value === undefined) return;
    const before = source;
    source = source.replace(new RegExp(`const ${name} = \\d+;`), `const ${name} = ${value};`);
    expect(source).not.toBe(before);
  };
  set("SUPER_FACET_WINDOW_ROWS", windowRows);
  set("SUPER_FACET_PROBE_ROWS", probeRows);
  const sandbox: Record<string, unknown> = {
    existsSync: () => true,
    openDatabase: (path: string) => new (loadDatabaseSync())(path, { readOnly: true }),
    hasTagsTable: () => true,
    tagsMarkerSet: () => true,
  };
  runInNewContext(
    `${functionText(SUPER_WORKER_SOURCE, "superWindowClauses")}\n${SUPER_SORT_WORKER_SOURCE}\n${source}\n` +
      "this.superWindowClauses = superWindowClauses; this.superTagLabelFacet = superTagLabelFacet; " +
      "this.querySuper = querySuper;",
    sandbox,
  );
  const windowOf = sandbox.superWindowClauses as (q: Query) => {
    where: string[];
    params: number[];
    fromMs: number | null;
    toMs: number | null;
  };
  const facet = sandbox.superTagLabelFacet as (
    db: Db,
    sql: string,
    params: number[],
    bounds: object,
  ) => Set<string>;
  return {
    facet: (db, query) => {
      const { where, params, fromMs, toMs } = windowOf(query);
      return [...facet(db, where.join(" AND "), params, { fromMs, toMs })].sort();
    },
    // JSON round trip: VM objects carry their own prototypes, so toEqual compares values only.
    querySuper: (dbPath, query) =>
      JSON.parse(JSON.stringify((sandbox.querySuper as Worker["querySuper"])(dbPath, query))),
  };
}

// The facet as it was before #3523 (both halves), verbatim apart from the window being inlined.
function referenceFacet(db: Db, query: Query): string[] {
  const where = ["e.kind='superTimeline'"];
  const params: number[] = [];
  // superWindowClauses ignores a bound that does not parse
  const parsed = (value: string | undefined): number | null =>
    typeof value === "string" && Number.isFinite(Date.parse(value)) ? Date.parse(value) : null;
  const from = parsed(query.from);
  const to = parsed(query.to);
  if (from !== null) {
    where.push("(e.timestamp_ms IS NULL OR e.timestamp_ms>=?)");
    params.push(from);
  }
  if (to !== null) {
    where.push("(e.timestamp_ms IS NULL OR e.timestamp_ms<=?)");
    params.push(to);
  }
  const windowSql = where.join(" AND ");
  const labels = new Set(
    db
      .prepare(
        "SELECT DISTINCT l.label AS v FROM super_labels l WHERE l.label<>? AND " +
          "NOT EXISTS (SELECT 1 FROM tags t WHERE t.target_type='event' AND t.target_id=l.event_id) AND " +
          `EXISTS (SELECT 1 FROM entities e WHERE e.entity_id=l.event_id AND ${windowSql})`,
      )
      .all("starred", ...params)
      .map((row) => String((row as { v: unknown }).v)),
  );
  for (const row of db
    .prepare(
      "SELECT d.label AS v FROM (SELECT DISTINCT label FROM tags WHERE target_type='event' AND label<>?) d " +
        "WHERE EXISTS (SELECT 1 FROM tags t JOIN entities e ON e.entity_id=t.target_id " +
        `WHERE t.target_type='event' AND t.label=d.label AND ${windowSql})`,
    )
    .all("starred", ...params))
    labels.add(String((row as { v: unknown }).v));
  return [...labels].sort();
}

const lateSlot = slotOf(ROWS - 2);
const WINDOWS: Array<[string, Query]> = [
  ["no window", {}],
  ["whole range", { from: iso(at(0)), to: iso(at(ROWS)) }],
  ["early slice", { from: iso(at(0)), to: iso(at(10)) }],
  ["middle slice", { from: iso(at(40)), to: iso(at(70)) }],
  ["one shared slot", { from: iso(at(20)), to: iso(at(20)) }],
  ["from only", { from: iso(at(60)) }],
  ["to only", { to: iso(at(30)) }],
  ["just the lone late row's slot", { from: iso(at(lateSlot)), to: iso(at(lateSlot)) }],
  ["before every row", { from: iso(at(-100)), to: iso(at(-50)) }],
  ["after every row", { from: iso(at(ROWS * 2)) }],
  ["inverted", { from: iso(at(80)), to: iso(at(10)) }],
  ["unparseable from (ignored)", { from: "not a date", to: iso(at(30)) }],
  ["epoch zero is a real bound", { from: iso(0), to: iso(at(5)) }],
];

// Thresholds: the shipped ones (every window here is small: one pass), a window read whole only when
// tiny, the large-window path from the very first row, a probe bigger than the window, and the cutoff
// on either side of the whole-range window's ROWS rows (dated and undated together).
const CONFIGS: Array<[string, number | undefined, number | undefined]> = [
  ["shipped thresholds", undefined, undefined],
  ["large-window path, no probe", 0, 0],
  ["large-window path, 3-row probe", 5, 3],
  ["large-window path, probe past the window", 5, 100_000],
  ["cutoff one below the whole range", ROWS - 1, 3],
  ["cutoff exactly the whole range", ROWS, 3],
];

describe("super-timeline Tags facet with a window (#3523)", () => {
  const dbPath = seed();

  it("covers the shapes it claims to: undated, NULL-id, duplicate-id and late rows sit where intended", () => {
    const db = new (loadDatabaseSync())(dbPath, { readOnly: true });
    try {
      const reference = referenceFacet(db, { from: iso(at(lateSlot)), to: iso(at(lateSlot)) });
      expect(reference).toContain("lone-late");
      expect(reference).toContain("only-undated"); // undated rows are in every window
      expect(referenceFacet(db, {})).not.toContain("only-null-id-row");
      expect(referenceFacet(db, {})).toContain("only-duplicate");
      expect(referenceFacet(db, {})).not.toContain("forensic-only");
      expect(referenceFacet(db, {})).not.toContain("starred");
      expect(referenceFacet(db, {})).not.toContain("sidecar-hidden-by-star");
      expect(referenceFacet(db, { from: iso(at(0)) })).toContain("legacy-ts"); // TEXT sorts above from
      expect(referenceFacet(db, { to: iso(at(ROWS)) })).not.toContain("legacy-ts");
      // the whole-range window really holds ROWS rows, so the cutoff configs sit on its boundary
      const n = db
        .prepare(
          "SELECT count(*) AS n FROM entities WHERE kind='superTimeline' AND (timestamp_ms IS NULL OR " +
            "(timestamp_ms>=? AND timestamp_ms<=?))",
        )
        .get(at(0), at(ROWS)) as { n: number };
      expect(Number(n.n)).toBe(ROWS);
    } finally {
      db.close();
    }
  });

  for (const [config, windowRows, probeRows] of CONFIGS) {
    it(`lists the same labels as the old per-label check — ${config}`, () => {
      const w = worker(windowRows, probeRows);
      const db = new (loadDatabaseSync())(dbPath, { readOnly: true });
      try {
        for (const [name, query] of WINDOWS) {
          expect({ name, labels: w.facet(db, query) }).toEqual({ name, labels: referenceFacet(db, query) });
        }
      } finally {
        db.close();
      }
    });
  }

  it("leaves the rest of querySuper alone: totals, page order and paging agree across thresholds", () => {
    const shipped = worker();
    const forced = worker(0, 0);
    const db = new (loadDatabaseSync())(dbPath, { readOnly: true });
    try {
      for (const [name, window] of WINDOWS) {
        for (const page of [
          { limit: 50, offset: 0 },
          { limit: 50, offset: 300 },
          { limit: 0, offset: 0 },
        ]) {
          const query = { ...window, ...page, labelsFromTags: true };
          const out = shipped.querySuper(dbPath, query) as { labelsAvailable: string[] };
          expect({ name, page, out: forced.querySuper(dbPath, query) }).toEqual({ name, page, out });
          expect({ name, labels: out.labelsAvailable }).toEqual({ name, labels: referenceFacet(db, window) });
        }
      }
    } finally {
      db.close();
    }
  });
});
