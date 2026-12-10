// #3504: GET /tags runs after every star or tag. Its analyst list reads a small partial index instead of
// scanning the tags table, and its tagger version (with the tagger page's total) is answered without a
// per-row walk of the tagger's 200k rows. Cases never get ANALYZE statistics, so a plan on a four-row
// case is the plan on a 200k one.
import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { TagsStore } from "../../src/analysis/tags.js";
import { INVESTIGATION_DB_FILENAME } from "../../src/analysis/stateStore.js";
import { loadDatabaseSync } from "../../src/analysis/sqliteRuntime.js";
import {
  TAGGER_EVENT_SQL,
  TAGGER_PREFIX_SQL,
  TAGS_READ_INDEX_SQL,
} from "../../src/analysis/caseSqliteSchema.js";
import { TAGS_WORKER_SOURCE } from "../../src/analysis/caseSqliteWorkerTags.js";

// The worker's statements (caseSqliteWorkerTags.ts), built from the same constant it splices in.
const TAGGER_COUNT = `(SELECT count(*) FROM tags) - (SELECT count(*) FROM tags WHERE NOT (${TAGGER_EVENT_SQL}))`;
const ANALYST_LIST = `SELECT id FROM tags WHERE NOT (${TAGGER_EVENT_SQL}) ORDER BY seq`;
const TAGGER_VERSION = `SELECT ${TAGGER_COUNT} AS n, coalesce((SELECT seq FROM tags NOT INDEXED WHERE ${TAGGER_EVENT_SQL} ORDER BY seq DESC LIMIT 1), 0) AS s`;
const TAGGER_PAGE = `SELECT id FROM tags NOT INDEXED WHERE ${TAGGER_EVENT_SQL} ORDER BY seq LIMIT 10 OFFSET 0`;
const TAGGER = `${TAGGER_PREFIX_SQL}rules`;

type Db = InstanceType<ReturnType<typeof loadDatabaseSync>>;

async function taggedStore(): Promise<{ store: TagsStore; dbPath: string }> {
  const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-tag-index-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const store = new TagsStore(cases);
  await store.addMany("c1", [
    { targetType: "event", targetId: "e1", author: TAGGER, label: "rule-a" },
    { targetType: "event", targetId: "e2", author: TAGGER, label: "rule-b" },
    // a tagger-authored tag on an IOC is not a tagger EVENT tag: the analyst list keeps it
    { targetType: "ioc", targetId: "i1", author: TAGGER, label: "rule-c" },
  ]);
  await store.add("c1", { targetType: "event", targetId: "e1", author: "analyst", label: "starred" });
  return { store, dbPath: join(cases.stateDir("c1"), INVESTIGATION_DB_FILENAME) };
}

function withDb<T>(dbPath: string, fn: (db: Db) => T): T {
  const db = new (loadDatabaseSync())(dbPath);
  try {
    return fn(db);
  } finally {
    db.close();
  }
}

const plan = (dbPath: string, sql: string): string =>
  withDb(dbPath, (db) =>
    db
      .prepare(`EXPLAIN QUERY PLAN ${sql}`)
      .all()
      .map((r) => String((r as { detail: unknown }).detail))
      .join(" | "),
  );

const hasAnalystIndex = (dbPath: string): boolean =>
  withDb(
    dbPath,
    (db) =>
      !!db.prepare("SELECT 1 AS x FROM sqlite_master WHERE type='index' AND name='tags_analyst_idx'").get(),
  );

// What master computed, straight from the rows: the tagger version and the tagger page's total.
const naiveVersion = (dbPath: string): string =>
  withDb(dbPath, (db) => {
    const row = db
      .prepare(`SELECT count(*) AS n, coalesce(max(seq), 0) AS s FROM tags WHERE ${TAGGER_EVENT_SQL}`)
      .get() as {
      n: number;
      s: number;
    };
    return `${row.n}:${row.s}`;
  });

describe("tag read indexes (#3504)", () => {
  it("the worker splices in the schema's own tagger-event text and the index-friendly reads", () => {
    expect(TAGS_READ_INDEX_SQL).toContain(`WHERE NOT (${TAGGER_EVENT_SQL})`);
    expect(TAGS_WORKER_SOURCE).toContain(`const TAG_TAGGER_EVENT_SQL = ${JSON.stringify(TAGGER_EVENT_SQL)};`);
    expect(TAGS_WORKER_SOURCE).toContain(`" WHERE NOT (" + TAG_TAGGER_EVENT_SQL + ") ORDER BY seq"`);
    expect(TAGS_WORKER_SOURCE).toContain(
      `"(SELECT count(*) FROM tags) - (SELECT count(*) FROM tags WHERE NOT (" + TAG_TAGGER_EVENT_SQL + "))"`,
    );
    expect(TAGS_WORKER_SOURCE).toContain(`coalesce((SELECT seq FROM tags NOT INDEXED WHERE " +`);
    expect(TAGS_WORKER_SOURCE).toContain(
      `" NOT INDEXED WHERE " + TAG_TAGGER_EVENT_SQL + " ORDER BY seq LIMIT ? OFFSET ?"`,
    );
  });

  it("the analyst tag list reads the analyst index in list order", async () => {
    const p = plan((await taggedStore()).dbPath, ANALYST_LIST);
    expect(p).toMatch(/INDEX tags_analyst_idx/);
    expect(p).not.toMatch(/TEMP B-TREE/);
  });

  it("the tagger version counts from the analyst index and reads the newest tagger row by rowid", async () => {
    const p = plan((await taggedStore()).dbPath, TAGGER_VERSION);
    expect(p).toMatch(/SCAN tags USING (COVERING )?INDEX tags_analyst_idx/);
    expect(p).not.toMatch(/tags_target_idx/);
    expect(p).not.toMatch(/TEMP B-TREE/);
  });

  it("the tagger page walks the table in list order, with no sort", async () => {
    const p = plan((await taggedStore()).dbPath, TAGGER_PAGE);
    expect(p).toMatch(/^SCAN tags$/);
  });

  it("the tagger version and total are master's, through adds and removals", async () => {
    const { store, dbPath } = await taggedStore();
    const check = async (): Promise<void> => {
      const expected = naiveVersion(dbPath);
      expect((await store.loadAnalyst("c1")).taggerVersion).toBe(expected);
      expect((await store.taggerPage("c1", 0, 1)).total).toBe(Number(expected.split(":")[0]));
    };
    await check();
    await store.addMany("c1", [{ targetType: "event", targetId: "e3", author: TAGGER, label: "rule-a" }]);
    await check();
    await store.add("c1", { targetType: "event", targetId: "e3", author: "analyst", label: "starred" });
    await check(); // an analyst tag after the newest tagger tag leaves the version alone
    await store.removeTaggerTagsFor("c1", ["e3"]);
    await check();
    await store.removeByAuthorPrefix("c1", TAGGER_PREFIX_SQL);
    await check();
    expect((await store.loadAnalyst("c1")).taggerVersion).toBe("0:0");
  });

  it("a case from before the index reads the same tags, and its first write builds it", async () => {
    const { store, dbPath } = await taggedStore();
    const expected = {
      analyst: await store.loadAnalyst("c1"),
      page: await store.taggerPage("c1", 0, 10),
      named: await store.taggerTagsFor("c1", ["e2", "e1"]),
    };
    expect(expected.analyst.tags.map((t) => t.label)).toEqual(["rule-c", "starred"]);
    withDb(dbPath, (db) => db.exec("DROP INDEX tags_analyst_idx"));
    // reads alone never build it (readers run no DDL), and nothing names it, so they still answer
    expect(await store.loadAnalyst("c1")).toEqual(expected.analyst);
    expect(await store.taggerPage("c1", 0, 10)).toEqual(expected.page);
    expect(await store.taggerTagsFor("c1", ["e2", "e1"])).toEqual(expected.named);
    expect(hasAnalystIndex(dbPath)).toBe(false);
    expect(await store.removeTaggerTagsFor("c1", ["nobody"])).toBe(0); // a writer op: opens through the schema
    expect(hasAnalystIndex(dbPath)).toBe(true);
    expect(await store.loadAnalyst("c1")).toEqual(expected.analyst);
  });
});
