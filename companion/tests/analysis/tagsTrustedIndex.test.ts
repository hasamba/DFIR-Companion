// #3520: the trusted-activity list (re-read after every star or tag on a marked case) reads the
// tagger's `tagger:trusted-activity:*` tags by author range. Without the rewrite SQLite walked every
// event tag through tags_target_idx and sorted the survivors; now the read uses a partial index that
// holds only the trusted tags, and any other tagger prefix reads the table in seq order. Cases never get
// ANALYZE statistics, so a plan on a small case is the plan on a 200k one.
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
  TAGS_TRUSTED_INDEX_SQL,
  TRUSTED_EVENT_SQL,
  TRUSTED_PREFIX_SQL,
} from "../../src/analysis/caseSqliteSchema.js";
import { TAGS_WORKER_SOURCE } from "../../src/analysis/caseSqliteWorkerTags.js";
import { TRUSTED_AUTHOR_PREFIX } from "../../src/analysis/trustedSourceMarks.js";

type Db = InstanceType<ReturnType<typeof loadDatabaseSync>>;

const OURS = `${TRUSTED_PREFIX_SQL}ours:203.0.113.10`;
const RESPONDER = `${TRUSTED_PREFIX_SQL}responder:198.51.100.7`;
const RULES = `${TAGGER_PREFIX_SQL}rules`;
const nextPrefix = (p: string): string =>
  p.slice(0, -1) + String.fromCharCode(p.charCodeAt(p.length - 1) + 1);

// The worker's statement (caseSqliteWorkerTags.ts), built from the same constants it splices in.
const BY_AUTHOR = `+target_type = 'event' AND author >= ? AND author < ? AND substr(author, 1, ${TAGGER_PREFIX_SQL.length}) = '${TAGGER_PREFIX_SQL}'`;
const TRUSTED_READ = `SELECT id FROM tags WHERE ${BY_AUTHOR} AND ${TRUSTED_EVENT_SQL} ORDER BY seq`;
const OTHER_READ = `SELECT id FROM tags WHERE ${BY_AUTHOR} ORDER BY seq`;
// What master ran (#3505), for result equivalence.
const MASTER_READ = `SELECT id FROM tags WHERE author >= ? AND author < ? AND ${TAGGER_EVENT_SQL} ORDER BY seq`;

async function taggedStore(): Promise<{ store: TagsStore; dbPath: string }> {
  const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-tag-trusted-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const store = new TagsStore(cases);
  await store.addMany("c1", [
    { targetType: "event", targetId: "e1", author: RULES, label: "rule-a" },
    { targetType: "event", targetId: "e2", author: OURS, label: "trusted-activity" },
    { targetType: "event", targetId: "e3", author: RULES, label: "rule-b" },
    // a trusted author on an IOC is not an event tag: never in the list
    { targetType: "ioc", targetId: "i1", author: OURS, label: "trusted-activity" },
    // a case variant sorts outside the range and fails the literal prefix
    {
      targetType: "event",
      targetId: "e4",
      author: "Tagger:Trusted-Activity:ours:x",
      label: "trusted-activity",
    },
    { targetType: "event", targetId: "e5", author: RESPONDER, label: "trusted-activity" },
    { targetType: "event", targetId: "e6", author: `${TAGGER_PREFIX_SQL}trusted-activityX`, label: "near" },
  ]);
  await store.add("c1", { targetType: "event", targetId: "e7", author: "analyst", label: "starred" });
  await store.addMany("c1", [
    { targetType: "event", targetId: "e8", author: OURS, label: "trusted-activity" },
  ]);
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

const plan = (dbPath: string, sql: string, prefix: string): string =>
  withDb(dbPath, (db) =>
    db
      .prepare(`EXPLAIN QUERY PLAN ${sql}`)
      .all(prefix, nextPrefix(prefix))
      .map((r) => String((r as { detail: unknown }).detail))
      .join(" | "),
  );

const masterIds = (dbPath: string, prefix: string): string[] =>
  withDb(dbPath, (db) =>
    db
      .prepare(MASTER_READ)
      .all(prefix, nextPrefix(prefix))
      .map((r) => String((r as { id: unknown }).id)),
  );

const hasTrustedIndex = (dbPath: string): boolean =>
  withDb(
    dbPath,
    (db) =>
      !!db.prepare("SELECT 1 AS x FROM sqlite_master WHERE type='index' AND name='tags_trusted_idx'").get(),
  );

describe("trusted-activity tag read (#3520)", () => {
  it("the schema's trusted prefix is the one the trusted marks write", () => {
    expect(TRUSTED_PREFIX_SQL).toBe(TRUSTED_AUTHOR_PREFIX);
    expect(TRUSTED_PREFIX_SQL.startsWith(TAGGER_PREFIX_SQL)).toBe(true);
    expect(TAGS_TRUSTED_INDEX_SQL).toContain(`WHERE ${TRUSTED_EVENT_SQL}`);
  });

  it("the worker splices in the schema's own trusted text and the index-friendly read", () => {
    expect(TAGS_WORKER_SOURCE).toContain(`const TAG_TRUSTED_PREFIX = ${JSON.stringify(TRUSTED_PREFIX_SQL)};`);
    expect(TAGS_WORKER_SOURCE).toContain(
      `const TAG_TRUSTED_EVENT_SQL = ${JSON.stringify(TRUSTED_EVENT_SQL)};`,
    );
    expect(TAGS_WORKER_SOURCE).toContain(
      `"+target_type = 'event' AND author >= ? AND author < ? AND substr(author, 1, " +`,
    );
    expect(TAGS_WORKER_SOURCE).toContain(
      `prefix.startsWith(TAG_TRUSTED_PREFIX) ? " AND " + TAG_TRUSTED_EVENT_SQL : ""`,
    );
  });

  it("the trusted read uses the trusted index in list order, not the event-tag index", async () => {
    const p = plan((await taggedStore()).dbPath, TRUSTED_READ, TRUSTED_PREFIX_SQL);
    expect(p).toMatch(/INDEX tags_trusted_idx/);
    expect(p).not.toMatch(/tags_target_idx/);
    expect(p).not.toMatch(/TEMP B-TREE/);
  });

  it("another tagger prefix reads the table in list order, with no sort", async () => {
    const p = plan((await taggedStore()).dbPath, OTHER_READ, RULES);
    expect(p).toMatch(/^SCAN tags$/);
  });

  it("answers exactly what master's read answered, in write order", async () => {
    const { store, dbPath } = await taggedStore();
    const ids = async (prefix: string): Promise<string[]> =>
      (await store.taggerTagsByAuthorPrefix("c1", prefix)).map((t) => t.id);
    const trusted = await store.taggerTagsByAuthorPrefix("c1", TRUSTED_PREFIX_SQL);
    expect(trusted.map((t) => t.targetId)).toEqual(["e2", "e5", "e8"]);
    for (const prefix of [TRUSTED_PREFIX_SQL, `${TRUSTED_PREFIX_SQL}ours:`, RULES, TAGGER_PREFIX_SQL])
      expect(await ids(prefix)).toEqual(masterIds(dbPath, prefix));
    expect(
      (await store.taggerTagsByAuthorPrefix("c1", `${TRUSTED_PREFIX_SQL}ours:`)).map((t) => t.targetId),
    ).toEqual(["e2", "e8"]);
  });

  it("a case from before the index reads the same tags, and its first write builds it", async () => {
    const { store, dbPath } = await taggedStore();
    const expected = await store.taggerTagsByAuthorPrefix("c1", TRUSTED_PREFIX_SQL);
    withDb(dbPath, (db) => db.exec("DROP INDEX tags_trusted_idx"));
    // reads alone never build it (readers run no DDL), and nothing names it, so they still answer
    expect(await store.taggerTagsByAuthorPrefix("c1", TRUSTED_PREFIX_SQL)).toEqual(expected);
    expect(plan(dbPath, TRUSTED_READ, TRUSTED_PREFIX_SQL)).toMatch(/^SCAN tags$/);
    expect(hasTrustedIndex(dbPath)).toBe(false);
    expect(await store.removeTaggerTagsFor("c1", ["nobody"])).toBe(0); // a writer op: opens through the schema
    expect(hasTrustedIndex(dbPath)).toBe(true);
    expect(await store.taggerTagsByAuthorPrefix("c1", TRUSTED_PREFIX_SQL)).toEqual(expected);
  });
});
