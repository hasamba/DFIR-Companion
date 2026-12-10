/**
 * #3504: the tag-table reads on a synthetic large case, master's schema and SQL (A) against this
 * branch's (B), measured A/B on two copies of one seeded database in alternating rounds.
 *
 *   npx tsx scripts/bench-tag-indexes.ts [--seed=<file>] [--super=370000] [--tagger=200000]
 *     [--analyst=400] [--rounds=9] [--insert=20000] [--e2e=1]
 *
 * Made-up data only. --seed keeps the seeded database between runs (seeding takes a minute or two).
 * Prints: the one-time index build, every tag statement's query plan A vs B, read timings (median and
 * min over the rounds), bulk tagger insert cost per index (the shipped one and the candidates the issue
 * suggested), and an end-to-end pass through the worker pool (the analyst tag list and a super-timeline
 * query) on a case whose database predates the index, then its first write.
 */
import { copyFileSync, existsSync, mkdtempSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { performance } from "node:perf_hooks";
import { DatabaseSync } from "node:sqlite";
import {
  CASE_SQLITE_SCHEMA_SQL,
  TAGGER_EVENT_SQL,
  TAGGER_PREFIX_SQL,
  TAGS_READ_INDEX_SQL,
} from "../src/analysis/caseSqliteSchema.js";

const arg = (name: string, fallback: number): number => {
  const hit = process.argv.find((value) => value.startsWith(`--${name}=`));
  const n = hit ? Number(hit.slice(name.length + 3)) : fallback;
  return Number.isSafeInteger(n) && n >= 0 ? n : fallback;
};
const seedArg = process.argv.find((value) => value.startsWith("--seed="))?.slice(7);
const SUPER_ROWS = arg("super", 370_000);
const TAGGER_TAGS = arg("tagger", 200_000);
const ANALYST_TAGS = arg("analyst", 400);
const ROUNDS = Math.max(3, arg("rounds", 9));
const INSERT_BATCH = arg("insert", 20_000);
const RUN_E2E = arg("e2e", 1) === 1;
const RUN_READS = arg("reads", 1) === 1;
const INSERT_ROUNDS = Math.max(1, arg("insert-rounds", 5));
// Tagger tags name only the first 80% of the rows, so a window over the tail holds no tagged row:
// the tag-label facet's worst case once tags drive the join.
const TAGGED_ROWS = Math.floor(SUPER_ROWS * 0.8);
const TAGGER_LABELS = Array.from({ length: 40 }, (_, i) => `rule-label-${i}`);
const ANALYST_LABELS = ["starred", "suspicious", "lateral-movement", "follow-up"];
const BASE_MS = Date.UTC(2026, 0, 1);
const ROW_MS = 500;
const rowMs = (i: number): number => BASE_MS + i * ROW_MS;
const TAGGER_AUTHOR = `${TAGGER_PREFIX_SQL}rules`;

const beforeSchema = (): string => {
  if (!CASE_SQLITE_SCHEMA_SQL.includes(TAGS_READ_INDEX_SQL))
    throw new Error("tag read indexes not in the schema");
  return CASE_SQLITE_SCHEMA_SQL.replace(TAGS_READ_INDEX_SQL, "");
};

// ── The statements (verbatim from caseSqliteWorkerTags.ts / caseSqliteWorkerSuper*.ts) ──────────
type Param = string | number;
interface Statement {
  name: string;
  a: string; // master's SQL
  b?: string; // this branch's SQL, when it differs
  params: Param[];
  timed?: boolean;
}
const ANALYST_EVENT = `target_type = 'event' AND substr(author, 1, ${TAGGER_PREFIX_SQL.length}) <> '${TAGGER_PREFIX_SQL}'`;
const TAG_SELECT = "SELECT id, target_type, target_id, label, author, created_at FROM tags";
const TAGGER_COUNT = `(SELECT count(*) FROM tags) - (SELECT count(*) FROM tags WHERE NOT (${TAGGER_EVENT_SQL}))`;
const facet = (join: string, window: string): string =>
  "SELECT d.label AS v FROM (SELECT DISTINCT label FROM tags WHERE target_type='event' AND label<>?) d " +
  `WHERE EXISTS (SELECT 1 FROM tags t ${join} entities e ON e.entity_id=t.target_id ` +
  `WHERE t.target_type='event' AND t.label=d.label AND e.kind='superTimeline'${window})`;
const WINDOW =
  " AND (e.timestamp_ms IS NULL OR e.timestamp_ms>=?) AND (e.timestamp_ms IS NULL OR e.timestamp_ms<=?)";
const someIds = JSON.stringify(Array.from({ length: 50 }, (_, i) => `st-${i * 4001}`));
const STATEMENTS: Statement[] = [
  {
    name: "analystList (GET /tags)",
    a: `${TAG_SELECT} WHERE NOT (${TAGGER_EVENT_SQL}) ORDER BY seq`,
    params: [],
    timed: true,
  },
  {
    name: "taggerVersion (GET /tags)",
    a: `SELECT count(*) AS n, coalesce(max(seq), 0) AS s FROM tags WHERE ${TAGGER_EVENT_SQL}`,
    b: `SELECT ${TAGGER_COUNT} AS n, coalesce((SELECT seq FROM tags NOT INDEXED WHERE ${TAGGER_EVENT_SQL} ORDER BY seq DESC LIMIT 1), 0) AS s`,
    params: [],
    timed: true,
  },
  {
    name: "taggerCount",
    a: `SELECT count(*) AS n FROM tags WHERE ${TAGGER_EVENT_SQL}`,
    b: `SELECT ${TAGGER_COUNT} AS n`,
    params: [],
    timed: true,
  },
  {
    name: "taggerPage (offset 0)",
    a: `${TAG_SELECT} WHERE ${TAGGER_EVENT_SQL} ORDER BY seq LIMIT ? OFFSET ?`,
    b: `${TAG_SELECT} NOT INDEXED WHERE ${TAGGER_EVENT_SQL} ORDER BY seq LIMIT ? OFFSET ?`,
    params: [500, 0],
    timed: true,
  },
  {
    name: "taggerPage (offset 100k)",
    a: `${TAG_SELECT} WHERE ${TAGGER_EVENT_SQL} ORDER BY seq LIMIT ? OFFSET ?`,
    b: `${TAG_SELECT} NOT INDEXED WHERE ${TAGGER_EVENT_SQL} ORDER BY seq LIMIT ? OFFSET ?`,
    params: [500, 100_000],
    timed: true,
  },
  {
    name: "taggerFor (50 rows)",
    a: `${TAG_SELECT} WHERE target_type = 'event' AND target_id IN (SELECT value FROM json_each(?)) AND ${TAGGER_EVENT_SQL} ORDER BY seq`,
    params: [someIds],
    timed: true,
  },
  { name: "labelFacet (no window)", a: facet("JOIN", ""), params: ["starred"], timed: true },
  {
    name: "labelFacet (6 h window)",
    a: facet("JOIN", WINDOW),
    params: ["starred", rowMs(40_000), rowMs(40_000) + 6 * 3600_000],
    timed: true,
  },
  {
    name: "labelFacet (window, no tagged row)",
    a: facet("JOIN", WINDOW),
    params: ["starred", rowMs(TAGGED_ROWS + 10), rowMs(SUPER_ROWS)],
    timed: true,
  },
  {
    name: "facet sidecar half",
    a:
      "SELECT DISTINCT l.label AS v FROM super_labels l WHERE l.label<>? AND " +
      "NOT EXISTS (SELECT 1 FROM tags t WHERE t.target_type='event' AND t.target_id=l.event_id) AND " +
      "EXISTS (SELECT 1 FROM entities e WHERE e.entity_id=l.event_id AND e.kind='superTimeline')",
    params: ["starred"],
  },
  {
    name: "super label filter IN-subquery",
    a:
      "SELECT count(*) AS n FROM entities e WHERE e.kind='superTimeline' AND (e.entity_id IN (SELECT t.target_id FROM tags t " +
      "WHERE t.target_type='event' AND t.label IN (SELECT value FROM json_each(?))) OR (e.entity_id IN (SELECT l.event_id FROM super_labels l " +
      "WHERE l.label IN (SELECT value FROM json_each(?))) AND NOT EXISTS (SELECT 1 FROM tags t WHERE t.target_type='event' AND t.target_id=e.entity_id)))",
    params: ['["rule-label-3"]', '["rule-label-3"]'],
    timed: true,
  },
  {
    name: "super page tag_labels",
    a: "SELECT p.entity_id, (SELECT json_group_array(t.label) FROM tags t WHERE t.target_type='event' AND t.target_id=p.entity_id) AS tag_labels FROM entities p WHERE p.kind='superTimeline' AND p.timestamp_ms>=? ORDER BY p.timestamp_ms, p.row_id LIMIT 1000",
    params: [rowMs(1000)],
  },
  {
    name: "dup lookup (tagsPlan)",
    a: `${TAG_SELECT} WHERE target_type = ? AND target_id = ? AND label = ? ORDER BY seq LIMIT 1`,
    params: ["event", "st-7", "rule-label-1"],
  },
  {
    name: "analyst held",
    a: `SELECT 1 AS x FROM tags WHERE target_type = 'event' AND target_id = ? AND ${ANALYST_EVENT} LIMIT 1`,
    params: ["st-7"],
  },
  {
    name: "readProtectedTagIds",
    a: "SELECT target_id FROM tags WHERE target_type='event' AND target_id <> '' AND (?1 = '' OR substr(author, 1, length(?1)) <> ?1)",
    params: [TAGGER_PREFIX_SQL],
    timed: true,
  },
  { name: "remove by id", a: `${TAG_SELECT} WHERE id = ? ORDER BY seq LIMIT 1`, params: ["a-3"] },
  {
    name: "removeTaggerFor (DELETE)",
    a: `DELETE FROM tags WHERE target_type = 'event' AND target_id IN (SELECT value FROM json_each(?)) AND substr(author, 1, ${TAGGER_PREFIX_SQL.length}) = ?`,
    params: [someIds, TAGGER_PREFIX_SQL],
  },
  {
    name: "removeByPrefix targets",
    a: `SELECT target_id FROM tags WHERE substr(author, 1, length(?1)) = ?1 AND ${ANALYST_EVENT} ORDER BY seq`,
    params: [TAGGER_AUTHOR],
    timed: true,
  },
  {
    name: "removeByPrefix (DELETE)",
    a: "DELETE FROM tags WHERE substr(author, 1, length(?1)) = ?1",
    params: [TAGGER_AUTHOR],
  },
  {
    name: "relink (DELETE dup)",
    a: "DELETE FROM tags WHERE target_type='event' AND target_id=? AND EXISTS (SELECT 1 FROM tags t WHERE t.target_type='event' AND t.target_id=? AND t.label=tags.label AND t.author=tags.author)",
    params: ["st-1", "st-2"],
  },
  {
    name: "relink (UPDATE)",
    a: "UPDATE tags SET target_id=? WHERE target_type='event' AND target_id=?",
    params: ["st-1", "st-2"],
  },
];

// ── Seeding ───────────────────────────────────────────────────────────────────────────────────────
function insertTaggerTags(db: DatabaseSync, from: number, count: number): number {
  const start = performance.now();
  db.exec("BEGIN");
  const tag = db.prepare(
    "INSERT INTO tags(id, target_type, target_id, label, author, created_at) VALUES (?, ?, ?, ?, ?, ?)",
  );
  for (let i = from; i < from + count; i += 1) {
    tag.run(
      `t-${i}`,
      "event",
      `st-${(i * 7919) % TAGGED_ROWS}`,
      TAGGER_LABELS[i % TAGGER_LABELS.length],
      TAGGER_AUTHOR,
      new Date(BASE_MS).toISOString(),
    );
  }
  db.exec("COMMIT");
  return performance.now() - start;
}

function seedTags(db: DatabaseSync): void {
  insertTaggerTags(db, 0, TAGGER_TAGS);
  db.exec("BEGIN");
  const tag = db.prepare(
    "INSERT INTO tags(id, target_type, target_id, label, author, created_at) VALUES (?, ?, ?, ?, ?, ?)",
  );
  for (let i = 0; i < ANALYST_TAGS; i += 1) {
    const target = i % 5 === 0 ? ["ioc", `i${i}`] : ["event", `st-${(i * 911) % TAGGED_ROWS}`];
    tag.run(
      `a-${i}`,
      target[0],
      target[1],
      ANALYST_LABELS[i % ANALYST_LABELS.length],
      "analyst",
      new Date(BASE_MS).toISOString(),
    );
  }
  db.prepare("INSERT OR IGNORE INTO storage_meta(key, value) VALUES('tags_migrated', '1')").run();
  db.exec("COMMIT");
}

function openCase(path: string): DatabaseSync {
  const db = new DatabaseSync(path);
  db.exec(
    "PRAGMA busy_timeout=10000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;",
  );
  return db;
}

function seed(path: string, superRows: number): void {
  const start = performance.now();
  const db = openCase(path);
  db.exec(beforeSchema() + "PRAGMA user_version=1;");
  db.exec("BEGIN");
  const row = db.prepare(
    "INSERT INTO entities(kind, entity_id, ordinal, timestamp, timestamp_ms, host, source, severity, payload) " +
      "VALUES ('superTimeline', ?, ?, ?, ?, ?, ?, 'Info', ?)",
  );
  for (let i = 0; i < superRows; i += 1) {
    const iso = new Date(rowMs(i)).toISOString();
    const id = `st-${i}`;
    row.run(
      id,
      i,
      iso,
      rowMs(i),
      `HOST-${i % 50}`,
      `Synthetic.Source${i % 12}`,
      JSON.stringify({ id, timestamp: iso, description: `Synthetic row ${i}` }),
    );
  }
  db.exec("COMMIT");
  seedTags(db);
  db.exec("PRAGMA wal_checkpoint(TRUNCATE)");
  db.close();
  console.log(
    `seeded ${superRows} super rows, ${TAGGER_TAGS} tagger + ${ANALYST_TAGS} analyst tags in ${ms(performance.now() - start)}`,
  );
}

// ── Measuring ─────────────────────────────────────────────────────────────────────────────────────
const ms = (n: number): string => `${n < 10 ? n.toFixed(2) : n.toFixed(0)} ms`;
const median = (xs: number[]): number => [...xs].sort((x, y) => x - y)[Math.floor(xs.length / 2)];
const planOf = (db: DatabaseSync, sql: string, params: Param[]): string =>
  db
    .prepare(`EXPLAIN QUERY PLAN ${sql}`)
    .all(...params)
    .map((r) => String((r as { detail: string }).detail))
    .join(" | ");

function comparePlans(a: DatabaseSync, b: DatabaseSync): void {
  console.log("\n== query plans, A (master) vs B (this branch) ==");
  for (const s of STATEMENTS) {
    const pa = planOf(a, s.a, s.params);
    const pb = planOf(b, s.b ?? s.a, s.params);
    console.log(`${s.name}${pa === pb ? "  (unchanged)" : ""}\n  A: ${pa}`);
    if (pa !== pb) console.log(`  B: ${pb}`);
  }
}

function timeOnce(db: DatabaseSync, sql: string, params: Param[]): number {
  const start = performance.now();
  db.prepare(sql).all(...params);
  return performance.now() - start;
}

function compareReads(a: DatabaseSync, b: DatabaseSync): void {
  console.log(`\n== reads, ${ROUNDS} alternating rounds (median / min) ==`);
  for (const s of STATEMENTS.filter((x) => x.timed)) {
    const ta: number[] = [];
    const tb: number[] = [];
    timeOnce(a, s.a, s.params); // warm both page caches the same way
    timeOnce(b, s.b ?? s.a, s.params);
    for (let r = 0; r < ROUNDS; r += 1) {
      if (r % 2 === 0) {
        ta.push(timeOnce(a, s.a, s.params));
        tb.push(timeOnce(b, s.b ?? s.a, s.params));
      } else {
        tb.push(timeOnce(b, s.b ?? s.a, s.params));
        ta.push(timeOnce(a, s.a, s.params));
      }
    }
    console.log(
      `${s.name.padEnd(36)} A ${ms(median(ta)).padStart(9)} / ${ms(Math.min(...ta)).padStart(9)}   B ${ms(median(tb)).padStart(9)} / ${ms(Math.min(...tb)).padStart(9)}`,
    );
  }
}

// Indexes the issue suggested and this branch measured but does not ship: each costs every tagger
// insert, and the reads they would serve are answered without them (see the PR for the numbers).
const CANDIDATES = [
  "CREATE INDEX IF NOT EXISTS tags_label_idx ON tags(target_type, label, target_id)",
  `CREATE INDEX IF NOT EXISTS tags_tagger_idx ON tags(target_type, substr(author, 1, ${TAGGER_PREFIX_SQL.length}), seq)`,
];
const indexName = (sql: string): string => /INDEX IF NOT EXISTS (\w+)/.exec(sql)?.[1] ?? sql;

// Bulk tagger inserts on a tags-only database per index set, same starting size every batch.
function compareInserts(dir: string): void {
  console.log(
    `\n== bulk tagger insert of ${INSERT_BATCH} onto ${TAGGER_TAGS} (median of ${INSERT_ROUNDS}, same start size) ==`,
  );
  const base = join(dir, "tags-only.sqlite");
  const db = openCase(base);
  db.exec(beforeSchema());
  seedTags(db);
  db.exec("PRAGMA wal_checkpoint(TRUNCATE)");
  db.close();
  const shipped = TAGS_READ_INDEX_SQL.split(";").filter(Boolean);
  const configs: Array<[string, string[]]> = [
    ["master (no new index)", []],
    [`+ ${shipped.map(indexName).join(" + ")} (shipped)`, shipped],
    ...CANDIDATES.map((sql): [string, string[]] => [`+ ${indexName(sql)} (candidate, not shipped)`, [sql]]),
  ];

  const dbs = configs.map(([, sqls], i) => {
    const path = join(dir, `insert-${i}.sqlite`);
    copyFileSync(base, path);
    const conn = openCase(path);
    for (const sql of sqls) conn.exec(sql);
    conn.exec("PRAGMA wal_checkpoint(TRUNCATE)");
    return conn;
  });
  const samples = configs.map(() => [] as number[]);
  for (let r = 0; r < INSERT_ROUNDS; r += 1) {
    for (let k = 0; k < dbs.length; k += 1) {
      const i = (k + r) % dbs.length;
      const top = Number((dbs[i].prepare("SELECT max(seq) AS s FROM tags").get() as { s: number }).s);
      samples[i].push(insertTaggerTags(dbs[i], TAGGER_TAGS + 1_000_000 * (r + 1), INSERT_BATCH));
      dbs[i].prepare("DELETE FROM tags WHERE seq > ?").run(top);
      dbs[i].exec("PRAGMA wal_checkpoint(TRUNCATE)");
    }
  }
  configs.forEach(([name], i) =>
    console.log(
      `${name.padEnd(24)} ${ms(median(samples[i])).padStart(9)}  (${((median(samples[i]) * 1000) / INSERT_BATCH).toFixed(1)} µs/tag)`,
    ),
  );
  for (const conn of dbs) conn.close();
}

const hasIndexes = (path: string): boolean => {
  const db = new DatabaseSync(path, { readOnly: true });
  try {
    const n = db
      .prepare("SELECT count(*) AS n FROM sqlite_master WHERE type='index' AND name='tags_analyst_idx'")
      .get() as { n: number };
    return Number(n.n) === 1;
  } finally {
    db.close();
  }
};

// Through the real worker pool: the analyst list (GET /tags) and a super-timeline page with its
// facets, on a case whose database predates the indexes; then the first write, which builds them.
async function endToEnd(dir: string, seedPath: string): Promise<void> {
  const { CaseStore } = await import("../src/storage/caseStore.js");
  const { TagsStore } = await import("../src/analysis/tags.js");
  const { INVESTIGATION_DB_FILENAME } = await import("../src/analysis/stateStore.js");
  const { caseSqliteWorker } = await import("../src/analysis/caseSqliteWorker.js");
  const cases = new CaseStore(join(dir, "cases"));
  await cases.createCase({ caseId: "c1", name: "bench", investigator: "i", aiProvider: null });
  const dbPath = join(cases.stateDir("c1"), INVESTIGATION_DB_FILENAME);
  for (const suffix of ["", "-wal", "-shm"]) rmSync(dbPath + suffix, { force: true });
  copyFileSync(seedPath, dbPath);
  const tags = new TagsStore(cases);
  const superQuery = () =>
    caseSqliteWorker.request({
      op: "querySuper",
      dbPath,
      query: { labelsFromTags: true, tagsPath: join(cases.stateDir("c1"), "tags.json"), limit: 500 },
    });
  const timeAll = async (): Promise<string> => {
    const out: string[] = [];
    for (const [name, run] of [
      ["GET /tags (loadAnalyst)", () => tags.loadAnalyst("c1")],
      ["tagger page (offset 100k)", () => tags.taggerPage("c1", 100_000, 500)],
      ["super page + facets (control)", () => superQuery()],
    ] as const) {
      await run();
      const xs: number[] = [];
      for (let r = 0; r < 5; r += 1) {
        const start = performance.now();
        await run();
        xs.push(performance.now() - start);
      }
      out.push(`  ${name.padEnd(34)} median ${ms(median(xs))}`);
    }
    return out.join("\n");
  };
  console.log("\n== end to end through the worker pool ==");
  console.log(
    `this branch's SQL before the index is built (reads only, index built: ${hasIndexes(dbPath)})\n${await timeAll()}`,
  );
  console.log(`after reads alone, index built: ${hasIndexes(dbPath)}`);
  const start = performance.now();
  await tags.add("c1", { targetType: "event", targetId: "st-5", author: "analyst", label: "starred" });
  console.log(
    `first write (an analyst star) took ${ms(performance.now() - start)}; index built: ${hasIndexes(dbPath)}`,
  );
  const second = performance.now();
  await tags.add("c1", { targetType: "event", targetId: "st-6", author: "analyst", label: "starred" });
  console.log(`a later write took ${ms(performance.now() - second)}`);
  console.log(`after\n${await timeAll()}`);
}

async function main(): Promise<void> {
  const dir = mkdtempSync(join(tmpdir(), "dfir-tag-index-bench-"));
  try {
    const seedPath = seedArg ?? join(dir, "seed.sqlite");
    if (!existsSync(seedPath)) seed(seedPath, SUPER_ROWS);
    const aPath = join(dir, "a.sqlite");
    const bPath = join(dir, "b.sqlite");
    copyFileSync(seedPath, aPath);
    copyFileSync(seedPath, bPath);
    const a = openCase(aPath);
    const b = openCase(bPath);
    const mibBefore = statSync(bPath).size / 1048576;
    const buildStart = performance.now();
    b.exec(CASE_SQLITE_SCHEMA_SQL); // what the first writer open of an existing case runs
    const buildMs = performance.now() - buildStart;
    b.exec("PRAGMA wal_checkpoint(TRUNCATE)");
    const reopenStart = performance.now();
    b.exec(CASE_SQLITE_SCHEMA_SQL); // every later open: IF NOT EXISTS no-ops
    console.log(
      `one-time index build: ${ms(buildMs)}; later opens: ${ms(performance.now() - reopenStart)}; database ${mibBefore.toFixed(1)} -> ${(statSync(bPath).size / 1048576).toFixed(1)} MiB`,
    );
    if (RUN_READS) {
      comparePlans(a, b);
      compareReads(a, b);
    }
    a.close();
    b.close();
    compareInserts(dir);
    if (RUN_E2E) await endToEnd(dir, seedPath);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  process.exit(0);
}

void main();
