/**
 * #3523: the super-timeline Tags facet (labelsAvailable, read from the tag table) on a synthetic large
 * case, master's code (A) against this checkout's (B), on one seeded database, alternating A/B rounds.
 * #3540: also the Origins and Hosts facets.
 *
 *   npx tsx scripts/bench-tag-label-facet.ts --a-root=<master checkout> [--seed=<file>] [--rounds=9]
 *     [--super=370000] [--tagger=200000] [--labels=40] [--extras=1] [--e2e=1]
 *     [--payload=0] [--shuffle=0] [--hosts=50] [--sources=12] [--undated=0]
 *
 * Made-up data only. --seed keeps the seeded database between runs (bench-tag-indexes.ts --seed builds
 * the same shape; a different --labels needs its own seed file). With --extras=1 (the default) a copy
 * then gets two realistic extras: an analyst label on one late row, and event tags on forensic-timeline
 * events that no super row carries. --extras=0 is the old query's best case: every label early on.
 * Exits non-zero when A and B ever disagree.
 *
 * Row shape (#3540; each needs its own seed file): --payload=<bytes> pads every row's JSON (the table
 * pass reads every page); --shuffle=1 gives rows timestamps in a different order from insert order
 * (a range read by time then reads the table at random); --hosts/--sources set how many distinct values
 * (sources then run in blocks of 997 rows, uncorrelated with hosts, when either is non-default);
 * --undated=<percent> leaves that share of rows with no timestamp (they are in every window).
 *
 * Prints, per window: the facet alone (median / min, A vs B) and whether both list the same labels;
 * with --e2e=1 also a whole querySuper call (counts + page + facets) and whether both results match.
 */
import { copyFileSync, existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { performance } from "node:perf_hooks";
import { DatabaseSync } from "node:sqlite";
import { runInNewContext } from "node:vm";

const arg = (name: string, fallback: number): number => {
  const hit = process.argv.find((value) => value.startsWith(`--${name}=`));
  const n = hit ? Number(hit.slice(name.length + 3)) : fallback;
  return Number.isSafeInteger(n) && n >= 0 ? n : fallback;
};
const strArg = (name: string): string | undefined =>
  process.argv.find((value) => value.startsWith(`--${name}=`))?.slice(name.length + 3);
const SUPER_ROWS = arg("super", 370_000);
const TAGGER_TAGS = arg("tagger", 200_000);
const ROUNDS = Math.max(3, arg("rounds", 9));
const RUN_E2E = arg("e2e", 1) === 1;
const EXTRAS = arg("extras", 1) === 1;
const TAGGED_ROWS = Math.floor(SUPER_ROWS * 0.8); // tagger tags name only the first 80% of the rows
const PAYLOAD_PAD = "x".repeat(arg("payload", 0));
const SHUFFLE = arg("shuffle", 0) === 1;
const HOSTS = Math.max(1, arg("hosts", 50));
const SOURCES = Math.max(1, arg("sources", 12));
const LOCKSTEP = HOSTS === 50 && SOURCES === 12; // the original shape
const UNDATED_PCT = Math.min(100, arg("undated", 0));
const TAGGER_LABELS = Array.from({ length: Math.max(1, arg("labels", 40)) }, (_, i) => `rule-label-${i}`);
const BASE_MS = Date.UTC(2026, 0, 1);
const rowMs = (i: number): number => BASE_MS + i * 500;
// Row i's slot in time: i itself, or a permutation of it (7919 is prime and does not divide 370,000).
const slotOf = (i: number): number => (SHUFFLE ? (i * 7919) % SUPER_ROWS : i);
const isUndated = (i: number): boolean => (i * 2654435761) % 100 < UNDATED_PCT;
const iso = (ms: number): string => new Date(ms).toISOString();
const ms = (n: number): string => `${n < 10 ? n.toFixed(2) : n.toFixed(0)} ms`;
const median = (xs: number[]): number => [...xs].sort((x, y) => x - y)[Math.floor(xs.length / 2)];

// ── Seeding (the shape bench-tag-indexes.ts seeds) ───────────────────────────────────────────────
async function seed(path: string): Promise<void> {
  const { CASE_SQLITE_SCHEMA_SQL } = await import("../src/analysis/caseSqliteSchema.js");
  const start = performance.now();
  const db = new DatabaseSync(path);
  db.exec(`PRAGMA journal_mode=WAL;${CASE_SQLITE_SCHEMA_SQL}`);
  db.exec("BEGIN");
  const row = db.prepare(
    "INSERT INTO entities(kind, entity_id, ordinal, timestamp, timestamp_ms, host, source, severity, payload) " +
      "VALUES ('superTimeline', ?, ?, ?, ?, ?, ?, 'Info', ?)",
  );
  for (let i = 0; i < SUPER_ROWS; i += 1) {
    const stamp = isUndated(i) ? null : rowMs(slotOf(i));
    const at = stamp === null ? null : iso(stamp);
    row.run(
      `st-${i}`,
      i,
      at,
      stamp,
      LOCKSTEP ? `HOST-${i % 50}` : `HOST-${(i * 40503) % HOSTS}`,
      LOCKSTEP ? `Synthetic.Source${i % 12}` : `Synthetic.Source${Math.floor(i / 997) % SOURCES}`,
      JSON.stringify({
        id: `st-${i}`,
        timestamp: at,
        description: `Synthetic row ${i}`,
        ...(PAYLOAD_PAD ? { pad: PAYLOAD_PAD } : {}),
      }),
    );
  }
  const tag = db.prepare(
    "INSERT INTO tags(id, target_type, target_id, label, author, created_at) VALUES (?, 'event', ?, ?, 'tagger:rules', ?)",
  );
  for (let i = 0; i < TAGGER_TAGS; i += 1) {
    tag.run(
      `t-${i}`,
      `st-${(i * 7919) % TAGGED_ROWS}`,
      TAGGER_LABELS[i % TAGGER_LABELS.length],
      iso(BASE_MS),
    );
  }
  db.prepare("INSERT OR IGNORE INTO storage_meta(key, value) VALUES('tags_migrated', '1')").run();
  db.exec("COMMIT");
  db.exec("PRAGMA wal_checkpoint(TRUNCATE)");
  db.close();
  console.log(
    `seeded ${SUPER_ROWS} super rows, ${TAGGER_TAGS} tagger tags in ${ms(performance.now() - start)}`,
  );
}

function addExtras(path: string): void {
  const db = new DatabaseSync(path);
  db.exec("BEGIN");
  const tag = db.prepare(
    "INSERT INTO tags(id, target_type, target_id, label, author, created_at) VALUES (?, 'event', ?, ?, 'analyst', ?)",
  );
  tag.run("x-lone", `st-${SUPER_ROWS - 100}`, "lone-late-label", iso(BASE_MS));
  for (let i = 0; i < 300; i += 1)
    tag.run(`x-star-${i}`, `st-${(i * 977) % SUPER_ROWS}`, "starred", iso(BASE_MS));
  for (let i = 0; i < 300; i += 1)
    tag.run(`x-fe-${i}`, `fe-${i}`, i % 2 ? "forensic-only" : "follow-up", iso(BASE_MS));
  const forensic = db.prepare(
    "INSERT INTO entities(kind, entity_id, ordinal, timestamp_ms, payload) VALUES ('forensicTimeline', ?, ?, ?, '{}')",
  );
  for (let i = 0; i < 300; i += 1) forensic.run(`fe-${i}`, i, rowMs(i * 1000));
  db.exec("COMMIT");
  db.exec("PRAGMA wal_checkpoint(TRUNCATE)");
  db.close();
}

// The per-kind counts the writers keep (#3540's facet reads them to pick its large-window path).
// Written on the copy, so a seed file shared with bench-tag-indexes.ts is left as it was.
function recordCounts(path: string): void {
  const db = new DatabaseSync(path);
  db.exec(
    "INSERT OR REPLACE INTO entity_counts(kind, count) SELECT kind, count(*) FROM entities GROUP BY kind",
  );
  db.exec("PRAGMA wal_checkpoint(TRUNCATE)");
  db.close();
}

// ── The code under test, run from each checkout's worker source ──────────────────────────────────
interface Query {
  labelsFromTags: true;
  limit: number;
  from?: string;
  to?: string;
}
interface Side {
  facet: (db: DatabaseSync, query: Query) => string[];
  originHost: (db: DatabaseSync, query: Query) => { origins: string[]; hosts: string[] };
  querySuper: (dbPath: string, query: Query) => unknown;
}

const functionText = (source: string, name: string): string => {
  const start = source.indexOf(`function ${name}(`);
  if (start < 0) throw new Error(`${name} not found`);
  return source.slice(start, source.indexOf("\n}\n", start) + 2);
};

async function loadSide(root: string): Promise<Side> {
  const src = (file: string): string => resolve(root, "companion/src/analysis", file);
  const { SUPER_QUERY_WORKER_SOURCE } = await import(src("caseSqliteWorkerSuperQuery.ts"));
  const { SUPER_WORKER_SOURCE } = await import(src("caseSqliteWorkerSuper.ts"));
  const sandbox: Record<string, unknown> = {
    existsSync,
    openDatabase: (path: string) => new DatabaseSync(path, { readOnly: true }),
    hasTagsTable: () => true,
    tagsMarkerSet: () => true,
  };
  runInNewContext(
    `${functionText(SUPER_WORKER_SOURCE, "superWindowClauses")}\n${SUPER_QUERY_WORKER_SOURCE}\n` +
      "this.superWindowClauses = superWindowClauses; this.superTagLabelFacet = superTagLabelFacet; " +
      "this.querySuper = querySuper; this.superFacets = superFacets;",
    sandbox,
  );
  // The tag-label facet alone (origins and hosts run the same code on both sides). Master's takes
  // (db, windowSql, params) and ignores the bounds this branch adds.
  const windowOf = sandbox.superWindowClauses as (q: Query) => {
    where: string[];
    params: number[];
    fromMs?: number | null;
    toMs?: number | null;
  };
  const tagFacet = sandbox.superTagLabelFacet as (
    db: DatabaseSync,
    windowSql: string,
    params: number[],
    bounds: object,
  ) => Set<string>;
  return {
    facet: (db, query) => {
      const { where, params, fromMs, toMs } = windowOf(query);
      return [...tagFacet(db, where.join(" AND "), params, { fromMs, toMs })].sort();
    },
    // The whole facet set (both sides share the signature); only origins and hosts are reported.
    originHost: (db, query) => {
      const all = (
        sandbox.superFacets as (
          db: DatabaseSync,
          q: Query,
          map: object,
          ids: string[],
          fromTags: boolean,
        ) => { origins: string[]; hosts: string[] }
      )(db, query, {}, [], true);
      return { origins: [...all.origins], hosts: [...all.hosts] };
    },
    querySuper: sandbox.querySuper as Side["querySuper"],
  };
}

// ── Measuring ─────────────────────────────────────────────────────────────────────────────────────
function alternate(runA: () => unknown, runB: () => unknown): string {
  runA();
  runB();
  const a: number[] = [];
  const b: number[] = [];
  const time = (run: () => unknown, into: number[]): void => {
    const start = performance.now();
    run();
    into.push(performance.now() - start);
  };
  for (let r = 0; r < ROUNDS; r += 1) {
    const order: Array<[() => unknown, number[]]> =
      r % 2 === 0
        ? [
            [runA, a],
            [runB, b],
          ]
        : [
            [runB, b],
            [runA, a],
          ];
    for (const [run, into] of order) time(run, into);
  }
  const side = (xs: number[]): string => `${ms(median(xs)).padStart(9)} / ${ms(Math.min(...xs)).padStart(9)}`;
  return `A ${side(a)}   B ${side(b)}`;
}

const WINDOWS: Array<[string, number | null, number | null]> = [
  ["no window", null, null],
  ["first 65,536 rows", rowMs(0), rowMs(65_535)],
  ["first 65,537 rows", rowMs(0), rowMs(65_536)],
  ["first 16,384 rows", rowMs(0), rowMs(16_383)],
  ["first 16,385 rows", rowMs(0), rowMs(16_384)],
  ["first 32,768 rows", rowMs(0), rowMs(32_767)],
  ["first 32,769 rows", rowMs(0), rowMs(32_768)],
  ["1 min, many tagged rows", rowMs(40_000), rowMs(40_000) + 60_000],
  ["6 h, many tagged rows", rowMs(40_000), rowMs(40_000) + 6 * 3600_000],
  ["few tagged rows (tail edge)", rowMs(TAGGED_ROWS - 30), rowMs(SUPER_ROWS - 200)],
  ["no tagged row (tail)", rowMs(TAGGED_ROWS + 10), rowMs(SUPER_ROWS - 200)],
  ["whole case as a window", rowMs(0), rowMs(SUPER_ROWS)],
  ["from only (row 10k on)", rowMs(10_000), null],
  ["to only (up to row 200k)", null, rowMs(200_000)],
  ["second half (150k on)", rowMs(150_000), rowMs(SUPER_ROWS)],
];

// The rows a window really holds (undated rows are in every window), so a run shows which side of
// each cutoff it measured. Window names count slots, which --shuffle and --undated move off rows.
const windowRows = (db: DatabaseSync, from: number | null, to: number | null): number =>
  Number(
    (
      db
        .prepare(
          "SELECT count(*) AS n FROM entities WHERE kind='superTimeline' AND (timestamp_ms IS NULL OR " +
            "((? IS NULL OR timestamp_ms>=?) AND (? IS NULL OR timestamp_ms<=?)))",
        )
        .get(from, from, to, to) as { n: number }
    ).n,
  );

const queryOf = (from: number | null, to: number | null): Query => ({
  labelsFromTags: true,
  limit: 100,
  ...(from === null ? {} : { from: iso(from) }),
  ...(to === null ? {} : { to: iso(to) }),
});

async function main(): Promise<void> {
  const aRoot = strArg("a-root");
  if (!aRoot) throw new Error("--a-root=<master checkout> is required");
  const dir = mkdtempSync(join(tmpdir(), "dfir-facet-bench-"));
  try {
    const seedPath = strArg("seed") ?? join(dir, "seed.sqlite");
    if (!existsSync(seedPath)) await seed(seedPath);
    const dbPath = join(dir, "case.sqlite");
    copyFileSync(seedPath, dbPath);
    if (EXTRAS) addExtras(dbPath);
    recordCounts(dbPath);
    let differ = false;
    const A = await loadSide(aRoot);
    const B = await loadSide(resolve(import.meta.dirname, "../.."));
    const db = new DatabaseSync(dbPath, { readOnly: true });
    console.log(`\n== Tags facet alone, ${ROUNDS} alternating rounds (median / min) ==`);
    for (const [name, from, to] of WINDOWS) {
      const q = queryOf(from, to);
      const labels = B.facet(db, q);
      const same = JSON.stringify(A.facet(db, q)) === JSON.stringify(labels);
      differ ||= !same;
      const timing = alternate(
        () => A.facet(db, q),
        () => B.facet(db, q),
      );
      console.log(
        `${name.padEnd(30)} ${timing}  ${same ? "same" : "LABELS DIFFER"} (${labels.length} labels)`,
      );
    }
    console.log(`\n== all facets (Origins + Hosts + Tags), ${ROUNDS} alternating rounds (median / min) ==`);
    for (const [name, from, to] of WINDOWS) {
      const q = queryOf(from, to);
      const lists = B.originHost(db, q);
      const same = JSON.stringify(A.originHost(db, q)) === JSON.stringify(lists);
      differ ||= !same;
      const timing = alternate(
        () => A.originHost(db, q),
        () => B.originHost(db, q),
      );
      console.log(
        `${name.padEnd(30)} ${timing}  ${same ? "same" : "LISTS DIFFER"} (${windowRows(db, from, to)} rows, ` +
          `${lists.origins.length} origins, ${lists.hosts.length} hosts)`,
      );
    }
    db.close();
    if (RUN_E2E) {
      console.log(`\n== whole querySuper (counts + page + facets), ${ROUNDS} alternating rounds ==`);
      for (const [name, from, to] of WINDOWS) {
        const q = queryOf(from, to);
        const same = JSON.stringify(A.querySuper(dbPath, q)) === JSON.stringify(B.querySuper(dbPath, q));
        differ ||= !same;
        const timing = alternate(
          () => A.querySuper(dbPath, q),
          () => B.querySuper(dbPath, q),
        );
        console.log(`${name.padEnd(30)} ${timing}  ${same ? "identical" : "RESULTS DIFFER"}`);
      }
    }
    if (differ) process.exitCode = 1;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

void main();
