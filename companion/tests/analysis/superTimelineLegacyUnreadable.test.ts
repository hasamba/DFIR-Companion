// #3185: the legacy super-timeline migration swallowed a read/parse failure of super-timeline.json (or its
// labels file), treated it as "no events" and marked itself done, with nothing in the log. It still
// degrades rather than breaking the case (the pre-SQLite store's own choice) and keeps the file, but now
// logs ONE warning naming the case, the file and a short reason — never the file's content.
import { describe, it, expect, beforeEach, afterEach, vi, type MockInstance } from "vitest";
import { existsSync } from "node:fs";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { INVESTIGATION_DB_FILENAME } from "../../src/analysis/stateStore.js";
import { loadDatabaseSync } from "../../src/analysis/sqliteRuntime.js";
import { getServerLogger } from "../../src/logging/serverLogger.js";
import type { Logger } from "../../src/logging/logger.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

const DatabaseSync = loadDatabaseSync();
const CASE = "c1";

function ev(id: string): ForensicEvent {
  return {
    id,
    timestamp: "2026-05-02T10:00:00Z",
    description: `secret-content ${id} on WS-A`,
    severity: "Info",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
  };
}

let root: string;
let cases: CaseStore;
let store: SuperTimelineStore;
let warn: MockInstance<Logger["warn"]>;

const stateFile = (name: string) => join(cases.stateDir(CASE), name);
const eventsFile = () => stateFile("super-timeline.json");
const labelsFile = () => stateFile("super-timeline-labels.json");

function migratedMarker(): boolean {
  const db = new DatabaseSync(stateFile(INVESTIGATION_DB_FILENAME));
  try {
    return !!db.prepare("SELECT 1 AS x FROM storage_meta WHERE key='super_migrated'").get();
  } finally {
    db.close();
  }
}

const superWarnings = (): string[] =>
  warn.mock.calls.map(([m]) => m).filter((m) => m.includes("[super-timeline]"));

beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), "dfir-3185-"));
  cases = new CaseStore(root);
  await cases.createCase({ caseId: CASE, name: "n", investigator: "alice", aiProvider: null });
  await rm(stateFile(INVESTIGATION_DB_FILENAME), { force: true });
  store = new SuperTimelineStore(cases, 100000);
  warn = vi.spyOn(getServerLogger(), "warn").mockImplementation(() => {});
});

afterEach(async () => {
  vi.restoreAllMocks();
  await rm(root, { recursive: true, force: true });
});

describe("legacy super-timeline file that cannot be migrated (#3185)", () => {
  it("a truncated events file: empty raw record, marker set, file kept, one warning without content", async () => {
    const full = JSON.stringify([ev("a"), ev("b")], null, 2);
    await writeFile(eventsFile(), full.slice(0, full.length / 2));

    expect((await store.query(CASE, {})).total).toBe(0);
    expect(migratedMarker()).toBe(true);
    expect(existsSync(eventsFile())).toBe(true);
    const hits = superWarnings();
    expect(hits).toHaveLength(1);
    expect(hits[0]).toContain(CASE);
    expect(hits[0]).toContain("super-timeline.json");
    expect(hits[0]).not.toContain("secret-content");
    expect(hits[0]).not.toContain("WS-A");

    await store.query(CASE, {});
    expect(superWarnings()).toHaveLength(1);
  });

  it("an events file that is not an array is reported as such", async () => {
    await writeFile(eventsFile(), JSON.stringify({ rows: [ev("a")] }));
    expect((await store.query(CASE, {})).total).toBe(0);
    expect(migratedMarker()).toBe(true);
    const hits = superWarnings();
    expect(hits).toHaveLength(1);
    expect(hits[0]).toContain("not an array");
  });

  it("an absent legacy file is a fresh case: no warning", async () => {
    expect((await store.query(CASE, {})).total).toBe(0);
    expect(migratedMarker()).toBe(true);
    expect(superWarnings()).toEqual([]);
  });

  it("a bad labels file with a valid events file: events migrate, labels skipped, one warning", async () => {
    await writeFile(eventsFile(), JSON.stringify([ev("a"), ev("b")]));
    await writeFile(labelsFile(), '{"a": ["x"');
    expect((await store.query(CASE, {})).total).toBe(2);
    const hits = superWarnings();
    expect(hits).toHaveLength(1);
    expect(hits[0]).toContain("super-timeline-labels.json");
    expect(existsSync(labelsFile())).toBe(true);
  });

  it("a valid legacy file migrates with no warning", async () => {
    await writeFile(eventsFile(), JSON.stringify([ev("a"), ev("b")]));
    expect((await store.query(CASE, {})).total).toBe(2);
    expect(superWarnings()).toEqual([]);
  });
});
