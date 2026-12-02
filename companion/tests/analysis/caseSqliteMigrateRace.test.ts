// #3186: the legacy JSON → SQLite migration checked existsSync(dbPath), built a temp database and
// renameSync'd it over dbPath. Two processes (the server and a maintenance script) migrating the same
// legacy case could both pass the check, and the second rename replaced the first one's database —
// along with what the first had saved in between. The temp database is now published with linkSync
// (create-if-absent); a migrator that loses takes the existing-database branch instead.
//
// A second CaseSqliteWorkerPool is a second writer, as a second process would be. Its preamble makes
// existsSync lie once for the database path, so it passes the check AFTER the first pool has published.
import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { existsSync, readdirSync } from "node:fs";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CASE_SQLITE_WORKER_SOURCE } from "../../src/analysis/caseSqliteWorker.js";
import { CaseSqliteWorkerPool } from "../../src/analysis/caseSqliteWorkerPool.js";
import { emptyState, type ForensicEvent, type InvestigationState } from "../../src/analysis/stateTypes.js";

const DB_NAME = "case.sqlite";

const LYING_EXISTS_PREAMBLE = String.raw`
const __fs = require("node:fs");
const __realExists = __fs.existsSync;
let __lied = false;
__fs.existsSync = function (path) {
  if (!__lied && String(path).endsWith("${DB_NAME}")) { __lied = true; return false; }
  return __realExists.apply(this, arguments);
};
`;

// A filesystem without hard links (FAT/exFAT): linkSync refuses with EPERM.
const NO_HARD_LINKS_PREAMBLE = String.raw`
require("node:fs").linkSync = function () {
  const error = new Error("operation not permitted, link");
  error.code = "EPERM";
  throw error;
};
`;

function event(id: string): ForensicEvent {
  return {
    id,
    timestamp: "2026-07-01T10:00:00.000Z",
    description: `logon on WS-A by alice ${id}`,
    severity: "Medium",
    sources: ["test"],
  } as ForensicEvent;
}

describe("legacy state migration publish (#3186)", () => {
  let dir: string;
  let dbPath: string;
  let jsonPath: string;
  const poolA = new CaseSqliteWorkerPool(CASE_SQLITE_WORKER_SOURCE);
  const poolB = new CaseSqliteWorkerPool(LYING_EXISTS_PREAMBLE + CASE_SQLITE_WORKER_SOURCE);
  const poolNoLinks = new CaseSqliteWorkerPool(NO_HARD_LINKS_PREAMBLE + CASE_SQLITE_WORKER_SOURCE);
  const migrate = (pool: CaseSqliteWorkerPool) =>
    pool.request<boolean>({ op: "migrateState", dbPath, jsonPath });
  const load = () => poolA.request<InvestigationState>({ op: "loadState", dbPath, excludedKinds: [] });
  const save = (s: InvestigationState) => poolA.request<void>({ op: "saveState", dbPath, state: s });
  const leftovers = () => readdirSync(dir).filter((f) => f.includes(".migrating-"));

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), "dfir-3186-"));
    dbPath = join(dir, DB_NAME);
    jsonPath = join(dir, "investigation.json");
    await writeFile(jsonPath, JSON.stringify({ ...emptyState("c1"), forensicTimeline: [event("legacy")] }));
  });

  afterEach(async () => {
    await rm(dir, { recursive: true, force: true });
  });

  it("a single migrator creates the database and leaves no temp file", async () => {
    expect(await migrate(poolA)).toBe(true);
    expect(existsSync(dbPath)).toBe(true);
    expect((await load()).forensicTimeline.map((e) => e.id)).toEqual(["legacy"]);
    expect(leftovers()).toEqual([]);
  });

  it("a second migrator that passed the exists check does not replace the first one's database", async () => {
    expect(await migrate(poolA)).toBe(true);
    const state = await load();
    await save({ ...state, forensicTimeline: [...state.forensicTimeline, event("saved-after-migrate")] });

    expect(await migrate(poolB)).toBe(true);

    const ids = (await load()).forensicTimeline.map((e) => e.id);
    expect(ids).toEqual(["legacy", "saved-after-migrate"]);
    expect(leftovers()).toEqual([]);
  });

  it("falls back to the rename where the filesystem has no hard links", async () => {
    expect(await migrate(poolNoLinks)).toBe(true);
    expect((await load()).forensicTimeline.map((e) => e.id)).toEqual(["legacy"]);
    expect(leftovers()).toEqual([]);
  });

  it("an absent legacy file is not a migration", async () => {
    await rm(jsonPath);
    expect(await migrate(poolA)).toBe(false);
    expect(existsSync(dbPath)).toBe(false);
  });
});
