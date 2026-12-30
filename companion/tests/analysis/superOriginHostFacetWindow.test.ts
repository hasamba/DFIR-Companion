// #3540: the super-timeline Origins and Hosts facets with a time window range-read a small window by
// entities_time_idx and make one table pass for a large one, instead of two index walks that fetched
// every super row. They must list exactly the values the old two DISTINCT queries listed — on every
// window shape, on either side of the row cutoff, with undated rows, NULL and empty values, values
// only on undated or late rows, a TEXT timestamp_ms and other kinds' rows in the same table, and
// whatever origin/host/label selection the request carries. The worker fragment runs in a VM
// against a reference copy of the old SQL.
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
  labelMap?: Record<string, string[]>;
  from?: string;
  to?: string;
  limit?: number;
  offset?: number;
  origins?: string[];
  exclude?: string[];
  excludeHosts?: string[];
  labels?: string[];
  excludeLabels?: string[];
  taggedOnly?: boolean;
}
interface Facets {
  origins: string[];
  hosts: string[];
}
type QuerySuper = (dbPath: string, query: Query) => Facets & Record<string, unknown>;
type Path = "index walks" | "range read" | "table pass";

const BASE = Date.UTC(2026, 0, 1);
const ROWS = 400;
const at = (slot: number): number => BASE + slot * 1000;
const iso = (ms: number): string => new Date(ms).toISOString();
// Time order differs from insert order, and every third slot is shared by three rows.
const slotOf = (i: number): number => Math.floor(((i * 7919) % ROWS) / 3);
// The default fixture has undated rows (in every window); the "no undated rows" one lets a window be
// truly empty; the "super rows a minority" one says, by entity_counts, that other kinds fill most of
// the table, which sends a large window back to the per-list index walks, as does a case whose super
// count was never recorded (unknown). The others record counts as the writers do.
type Variant = "default" | "no undated rows" | "super rows a minority" | "super count not recorded";
const VARIANTS: Variant[] = [
  "default",
  "no undated rows",
  "super rows a minority",
  "super count not recorded",
];
let undatedRows = true;
const undated = (i: number): boolean => undatedRows && i % 13 === 0;
const LATE = ROWS - 2;

function sourceOf(i: number): string | null {
  if (i % 31 === 0) return null;
  if (i % 29 === 0) return "";
  if (undated(i) && i % 3 === 0) return "Only.Undated"; // undated rows are in every window
  if (i === LATE) return "Only.Late";
  if (i === 17) return "[1]"; // JSON-looking values stay strings
  if (i === 11) return 'Quote"Back\\slash \u00e9 \u{1F600}'; // survives the JSON aggregate as is
  return `Synthetic.Source${i % 9}`;
}

function hostOf(i: number): string | null {
  if (i % 23 === 0) return null;
  if (i % 19 === 0) return "";
  if (i === LATE) return "host-only-late";
  if (i === 13) return "null";
  if (i === 17) return "123";
  return `host-${(i * 37) % 17}`;
}

function seed(variant: Variant): string {
  undatedRows = variant !== "no undated rows";
  const dbPath = join(mkdtempSync(join(tmpdir(), "dfir-origin-host-window-")), "case.sqlite");
  const db = new (loadDatabaseSync())(dbPath);
  db.exec(CASE_SQLITE_SCHEMA_SQL);
  const entity = db.prepare(
    "INSERT INTO entities(kind, entity_id, ordinal, timestamp_ms, host, source, payload) VALUES (?, ?, ?, ?, ?, ?, ?)",
  );
  for (let i = 0; i < ROWS; i += 1) {
    entity.run(
      "superTimeline",
      `st-${i}`,
      i,
      undated(i) ? null : at(slotOf(i)),
      hostOf(i),
      sourceOf(i),
      JSON.stringify({ id: `st-${i}`, n: i }),
    );
  }
  // A legacy row whose timestamp_ms is not a number: SQLite sorts TEXT above every number.
  entity.run("superTimeline", "st-legacy", ROWS, "legacy", "host-legacy", "Legacy.Source", "{}");
  // Numbers bound into the TEXT columns (stored as "42.0" / "7.0"), and other kinds' rows that must never leak into the lists.
  entity.run("superTimeline", "st-num", ROWS + 1, at(5), 42, 7, "{}");
  for (let i = 0; i < 20; i += 1) {
    entity.run("forensicTimeline", `fe-${i}`, i, at(i), "host-forensic-only", "Forensic.Only", "{}");
  }
  const tag = db.prepare(
    "INSERT INTO tags(id, target_type, target_id, label, author, created_at) VALUES (?, 'event', ?, ?, 'analyst', ?)",
  );
  for (let i = 0; i < ROWS; i += 5) tag.run(`t-${i}`, `st-${i}`, `label-${i % 3}`, iso(BASE));
  const count = db.prepare("INSERT INTO entity_counts(kind, count) VALUES (?, ?)");
  if (variant !== "super count not recorded") count.run("superTimeline", ROWS + 2);
  count.run("forensicTimeline", 20);
  if (variant === "super rows a minority") count.run("cloudLogs", ROWS * 10);
  db.close();
  undatedRows = true;
  return dbPath;
}

const functionText = (source: string, name: string): string => {
  const start = source.indexOf(`function ${name}(`);
  expect(start).toBeGreaterThanOrEqual(0);
  return source.slice(start, source.indexOf("\n}\n", start) + 2);
};

// The statements the worker prepared, so a test can tell which path answered.
const prepared: string[] = [];
// The walks answer last whenever they run (no window, other kinds fill the table, or a value the JSON
// aggregate cannot carry), so they win over a statement prepared before them.
const pathTaken = (): Path => {
  if (prepared.some((sql) => sql.startsWith("SELECT DISTINCT e.source AS v"))) return "index walks";
  if (prepared.some((sql) => sql.includes("NOT INDEXED"))) return "table pass";
  if (
    prepared.some((sql) => sql.startsWith("SELECT json_group_array(DISTINCT s)") && sql.includes("UNION ALL"))
  )
    return "range read";
  return "index walks";
};

function worker(cutoff?: number): QuerySuper {
  let source = SUPER_QUERY_WORKER_SOURCE;
  if (cutoff !== undefined) {
    const before = source;
    source = source.replace(
      /const SUPER_ORIGIN_HOST_WINDOW_ROWS = \d+;/,
      `const SUPER_ORIGIN_HOST_WINDOW_ROWS = ${cutoff};`,
    );
    expect(source).not.toBe(before);
  }
  const sandbox: Record<string, unknown> = {
    existsSync: () => true,
    openDatabase: (path: string) => {
      const db = new (loadDatabaseSync())(path, { readOnly: true });
      const prepare = db.prepare.bind(db);
      db.prepare = (sql: string) => {
        prepared.push(sql);
        return prepare(sql);
      };
      return db;
    },
    hasTagsTable: () => true,
    tagsMarkerSet: () => true,
  };
  runInNewContext(
    `${functionText(SUPER_WORKER_SOURCE, "superWindowClauses")}\n${SUPER_SORT_WORKER_SOURCE}\n${source}\nthis.querySuper = querySuper;`,
    sandbox,
  );
  // JSON round trip: VM objects carry their own prototypes, so toEqual compares values only.
  return (dbPath, query) => {
    prepared.length = 0;
    return JSON.parse(JSON.stringify((sandbox.querySuper as QuerySuper)(dbPath, query)));
  };
}

// The two facets as they were before #3540, verbatim apart from the window being inlined.
function referenceFacets(db: Db, query: Query): Facets {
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
  const list = (column: string, empty: string): string[] =>
    [
      ...new Set(
        db
          .prepare(`SELECT DISTINCT e.${column} AS v FROM entities e WHERE ${windowSql}`)
          .all(...params)
          .map((row) => {
            const v = (row as { v: unknown }).v;
            return v === null || v === "" ? empty : String(v);
          }),
      ),
    ].sort();
  return { origins: list("source", "Unknown"), hosts: list("host", "(no host)") };
}

const lateSlot = slotOf(LATE);
const WINDOWS: Array<[string, Query]> = [
  ["no window", {}],
  ["whole range", { from: iso(at(0)), to: iso(at(ROWS)) }],
  ["early slice", { from: iso(at(0)), to: iso(at(10)) }],
  ["middle slice", { from: iso(at(40)), to: iso(at(70)) }],
  ["one shared slot", { from: iso(at(20)), to: iso(at(20)) }],
  ["from only", { from: iso(at(60)) }],
  ["to only", { to: iso(at(30)) }],
  ["just the late row's slot", { from: iso(at(lateSlot)), to: iso(at(lateSlot)) }],
  ["before every row", { from: iso(at(-100)), to: iso(at(-50)) }],
  ["after every row", { from: iso(at(ROWS * 2)) }],
  ["inverted", { from: iso(at(80)), to: iso(at(10)) }],
  ["unparseable from (ignored)", { from: "not a date", to: iso(at(30)) }],
  ["epoch zero is a real bound", { from: iso(0), to: iso(at(5)) }],
];

// The selection a request carries never narrows the facets.
const SELECTIONS: Array<[string, Query]> = [
  ["no selection", {}],
  [
    "origins, excluded origins and hosts, labels",
    {
      origins: ["Synthetic.Source1", "Unknown"],
      exclude: ["Synthetic.Source2"],
      excludeHosts: ["host-3", "(no host)"],
      labels: ["label-1"],
    },
  ],
  ["tagged only, a hidden label", { taggedOnly: true, excludeLabels: ["label-2"] }],
];

// Cutoffs: the shipped one (every window here is small: the range read), the table pass for every
// window, and the cutoff on either side of the whole-range window's ROWS + 1 rows (dated and undated,
// the numeric row included; the "no undated rows" fixture holds the same number of rows).
const CUTOFFS: Array<[string, number | undefined]> = [
  ["shipped cutoff", undefined],
  ["table pass for every window", 0],
  ["cutoff one below the whole range", ROWS],
  ["cutoff exactly the whole range", ROWS + 1],
];

describe("super-timeline Origins and Hosts facets with a window (#3540)", () => {
  const dbPaths = new Map(VARIANTS.map((variant) => [variant, seed(variant)]));
  const dbPath = dbPaths.get("default") as string;

  it("covers the shapes it claims to: undated, late, empty, numeric and other-kind values sit where intended", () => {
    const db = new (loadDatabaseSync())(dbPath, { readOnly: true });
    try {
      const late = referenceFacets(db, { from: iso(at(lateSlot)), to: iso(at(lateSlot)) });
      expect(late.origins).toContain("Only.Late");
      expect(late.hosts).toContain("host-only-late");
      expect(late.origins).toContain("Only.Undated");
      expect(referenceFacets(db, { from: iso(at(0)), to: iso(at(10)) }).origins).not.toContain("Only.Late");
      const all = referenceFacets(db, {});
      expect(all.origins).toEqual(expect.arrayContaining(["Unknown", "7.0", "[1]"]));
      expect(all.hosts).toEqual(expect.arrayContaining(["(no host)", "42.0", "null", "123"]));
      expect(all.origins).not.toContain("Forensic.Only");
      expect(all.hosts).not.toContain("host-forensic-only");
      expect(referenceFacets(db, { from: iso(at(0)) }).origins).toContain("Legacy.Source"); // TEXT sorts above from
      expect(referenceFacets(db, { to: iso(at(ROWS)) }).origins).not.toContain("Legacy.Source");
      // the whole-range window really holds ROWS + 1 rows (the numeric row included), so the
      // cutoff configs sit on its boundary
      const n = db
        .prepare(
          "SELECT count(*) AS n FROM entities WHERE kind='superTimeline' AND (timestamp_ms IS NULL OR " +
            "(timestamp_ms>=? AND timestamp_ms<=?))",
        )
        .get(at(0), at(ROWS)) as { n: number };
      expect(Number(n.n)).toBe(ROWS + 1);
    } finally {
      db.close();
    }
  });

  // The path a window should take: no window walks the indexes; a window up to the cutoff is
  // range-read; a larger one is one table pass unless entity_counts says other kinds fill the table.
  const expectedPath = (db: Db, variant: Variant, window: Query, cutoff: number): Path => {
    const bound = (value: string | undefined): number | null =>
      typeof value === "string" && Number.isFinite(Date.parse(value)) ? Date.parse(value) : null;
    const from = bound(window.from);
    const to = bound(window.to);
    if (from === null && to === null) return "index walks";
    const n = db
      .prepare(
        "SELECT count(*) AS n FROM entities WHERE kind='superTimeline' AND (timestamp_ms IS NULL OR " +
          "((? IS NULL OR timestamp_ms>=?) AND (? IS NULL OR timestamp_ms<=?)))",
      )
      .get(from, from, to, to) as { n: number };
    if (Number(n.n) <= cutoff) return "range read";
    return variant === "default" || variant === "no undated rows" ? "table pass" : "index walks";
  };

  for (const variant of VARIANTS)
    for (const [config, cutoff] of CUTOFFS) {
      it(`lists the same origins and hosts as the old queries — ${variant}, ${config}`, () => {
        const querySuper = worker(cutoff);
        const dbPath = dbPaths.get(variant) as string;
        const db = new (loadDatabaseSync())(dbPath, { readOnly: true });
        const paths = new Set<Path>();
        try {
          for (const [name, window] of WINDOWS) {
            for (const [selection, filters] of SELECTIONS) {
              for (const fromTags of [true, false]) {
                const query: Query = {
                  ...window,
                  ...filters,
                  limit: 10,
                  ...(fromTags ? { labelsFromTags: true } : { labelMap: { "st-5": ["label-1"] } }),
                };
                const out = querySuper(dbPath, query);
                const path = pathTaken();
                paths.add(path);
                expect({ name, path }).toEqual({
                  name,
                  path: expectedPath(db, variant, window, cutoff ?? 32768),
                });
                expect({ name, selection, fromTags, origins: out.origins, hosts: out.hosts }).toEqual({
                  name,
                  selection,
                  fromTags,
                  ...referenceFacets(db, window),
                });
              }
            }
          }
          // every path this configuration can reach was reached
          if (cutoff === 0)
            expect(
              paths.has(
                variant === "default" || variant === "no undated rows" ? "table pass" : "index walks",
              ),
            ).toBe(true);
          if (cutoff !== 0) expect(paths.has("range read")).toBe(true);
        } finally {
          db.close();
        }
      });
    }

  it("lists BLOB and NUL-holding values as the old queries did (the JSON aggregate goes back to the walks)", () => {
    const blobPath = join(mkdtempSync(join(tmpdir(), "dfir-origin-host-blob-")), "case.sqlite");
    const db = new (loadDatabaseSync())(blobPath);
    db.exec(CASE_SQLITE_SCHEMA_SQL);
    const entity = db.prepare(
      "INSERT INTO entities(kind, entity_id, ordinal, timestamp_ms, host, source, payload) VALUES (?, ?, ?, ?, ?, ?, ?)",
    );
    entity.run("superTimeline", "st-0", 0, at(1), "host-a", new Uint8Array([1, 2, 3]), "{}");
    entity.run("superTimeline", "st-1", 1, at(2), new Uint8Array([4]), "Plain.Source", "{}");
    db.close();
    const nulPath = join(mkdtempSync(join(tmpdir(), "dfir-origin-host-nul-")), "case.sqlite");
    const nul = new (loadDatabaseSync())(nulPath);
    nul.exec(CASE_SQLITE_SCHEMA_SQL);
    const nulRow = nul.prepare(
      "INSERT INTO entities(kind, entity_id, ordinal, timestamp_ms, host, source, payload) VALUES (?, ?, ?, ?, ?, ?, ?)",
    );
    nulRow.run("superTimeline", "st-0", 0, at(1), "host\u0000one", "Plain.Source", "{}");
    nulRow.run("superTimeline", "st-1", 1, at(2), "host\u0000two", "Source\u0000x", "{}");
    nulRow.run("superTimeline", "st-2", 2, at(3), "host", "Source", "{}");
    nul.close();
    const window = { from: iso(at(0)), to: iso(at(10)) };
    for (const path of [blobPath, nulPath]) {
      const reference = new (loadDatabaseSync())(path, { readOnly: true });
      try {
        for (const cutoff of [undefined, 0]) {
          const out = worker(cutoff)(path, { ...window, labelsFromTags: true, limit: 0 });
          expect({ path, origins: out.origins, hosts: out.hosts }).toEqual({
            path,
            ...referenceFacets(reference, window),
          });
          expect(pathTaken()).toBe("index walks");
        }
      } finally {
        reference.close();
      }
    }
  });

  it("leaves the rest of querySuper alone: totals, page, paging and labels agree across cutoffs", () => {
    const shipped = worker();
    const forced = worker(0);
    for (const [name, window] of WINDOWS) {
      for (const page of [
        { limit: 50, offset: 0 },
        { limit: 50, offset: 300 },
        { limit: 0, offset: 0 },
      ]) {
        const query = { ...window, ...page, labelsFromTags: true };
        expect({ name, page, out: forced(dbPath, query) }).toEqual({
          name,
          page,
          out: shipped(dbPath, query),
        });
      }
    }
  });
});
