// #3470: a Hunt Workbench `host.name=` / `event.source=` finds every row the query itself matches —
// an event's second source, a host known only from the canonical target — through the case SQLite
// index (real stores, real worker), and a case indexed before the change is backfilled once.
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { SqliteHuntEventSource } from "../../src/analysis/huntQuerySource.js";
import { executeHuntQuery, type HuntEventSource } from "../../src/analysis/huntQueryExecutor.js";
import { parseHuntQuery } from "../../src/analysis/huntQueryParser.js";
import { caseSqliteWorker } from "../../src/analysis/caseSqliteWorker.js";
import { loadDatabaseSync } from "../../src/analysis/sqliteRuntime.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import type { HuntDataset } from "../../src/analysis/huntQueryTypes.js";

const CASE = "c1";

function event(p: Partial<ForensicEvent> & { id: string }): ForensicEvent {
  return {
    timestamp: "2026-01-01T00:00:00Z",
    description: "",
    severity: "Medium",
    sources: ["test"],
    ...p,
  } as ForensicEvent;
}

function canonicalTarget(kind: string, name: string): ForensicEvent["canonical"] {
  return { schemaVersion: "1.1.0", target: { kind, name } } as unknown as ForensicEvent["canonical"];
}

const EVENTS: ForensicEvent[] = [
  event({ id: "two-src", asset: "WS01", sources: ["SrcA", "SrcB"] }),
  event({ id: "dup-src", asset: "WS01", sources: ["SrcB", "SrcB"] }),
  event({ id: "artifact", asset: "WS02", artifactName: "Art.X", sources: ["SrcC"] }),
  event({ id: "canon-host", sources: ["SrcA"], canonical: canonicalTarget("host", "WS03") }),
  event({
    id: "asset-wins",
    asset: "WS04",
    sources: ["SrcA"],
    canonical: canonicalTarget("host", "WS03"),
  }),
  event({ id: "canon-acct", sources: ["SrcA"], canonical: canonicalTarget("account", "WS03") }),
  event({
    id: "ioc-text",
    asset: "WS01",
    sources: ["SrcA", "SrcB"],
    description: "iwr http://198.51.100.23/a.ps1",
  }),
  event({ id: "ioc-struct", asset: "WS01", sources: ["SrcB"], dstIp: "198.51.100.23" }),
  event({ id: "ioc-wrong-src", asset: "WS01", sources: ["SrcZ"], dstIp: "198.51.100.23" }),
];

let root: string;
let stateStore: StateStore;
let superStore: SuperTimelineStore;
let source: SqliteHuntEventSource;

beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), "dfir-3470-"));
  const cases = new CaseStore(root);
  await cases.createCase({ caseId: CASE, name: "n", investigator: "i", aiProvider: null });
  stateStore = new StateStore(cases);
  superStore = new SuperTimelineStore(cases);
  source = new SqliteHuntEventSource(stateStore, superStore);
  await stateStore.save({ ...emptyState(CASE), forensicTimeline: EVENTS });
  await superStore.append(
    CASE,
    EVENTS.map((e) => ({ ...e, id: `s-${e.id}` })),
  );
});

afterEach(async () => {
  vi.restoreAllMocks();
  await rm(root, { recursive: true, force: true });
});

async function hunt(dataset: HuntDataset, query: string, from: HuntEventSource = source): Promise<string[]> {
  const result = await executeHuntQuery({
    caseId: CASE,
    dataset,
    parsed: parseHuntQuery(query),
    source: from,
  });
  return result.events.map((e) => e.id.replace(/^s-/, ""));
}

// The same query with no index seeding: the source ignores the plan and returns every row, so only
// the evaluator decides. The indexed answer must be identical, in the same order.
const unseeded: HuntEventSource = {
  readPage: (request) => source.readPage({ ...request, plan: {} }),
};

function withDb<T>(fn: (db: InstanceType<ReturnType<typeof loadDatabaseSync>>) => T): T {
  const DatabaseSync = loadDatabaseSync();
  const db = new DatabaseSync(stateStore.databasePath(CASE));
  try {
    return fn(db);
  } finally {
    db.close();
  }
}

function dropHuntFieldIndex(): void {
  withDb((db) => {
    db.exec("DELETE FROM entity_values WHERE name IN ('huntHost', 'huntSource')");
    db.exec("DELETE FROM storage_meta WHERE key='event_hunt_fields_version'");
  });
}

const QUERIES = [
  'event.source = "SrcB"',
  'event.source = "SrcA"',
  'event.source = "Art.X"',
  'event.source = "SrcC"',
  'host.name = "WS03"',
  'host.name = "WS04"',
  'host.name = "WS01" AND event.source = "SrcB"',
  'ioc = "198.51.100.23" AND event.source = "SrcB"',
  'ioc = "198.51.100.23" AND host.name = "WS01"',
  'event.source = "SrcA" AND event.source = "SrcB"',
  'severity = "Medium" AND event.source = "SrcB"',
];

describe.each(["forensic", "super"] as const)("Hunt host.name= / event.source= (%s)", (dataset) => {
  it("finds an event by its second source", async () => {
    // The super-timeline folds rows with identical content, so assert the rows that are unique.
    expect(await hunt(dataset, 'event.source = "SrcB"')).toEqual(
      expect.arrayContaining(["two-src", "ioc-text"]),
    );
  });

  it("finds a host known only from the canonical target, but the asset wins when present", async () => {
    expect(await hunt(dataset, 'host.name = "WS03"')).toEqual(["canon-host"]);
    expect(await hunt(dataset, 'host.name = "WS04"')).toEqual(["asset-wins"]);
  });

  it("composes with ioc= over both index halves", async () => {
    const found = await hunt(dataset, 'ioc = "198.51.100.23" AND event.source = "SrcB"');
    expect(found).toContain("ioc-text");
    expect(found).not.toContain("ioc-wrong-src");
  });

  it.each(QUERIES)("matches the unseeded evaluator exactly: %s", async (query) => {
    expect(await hunt(dataset, query)).toEqual(await hunt(dataset, query, unseeded));
  });

  it("pages through a host/source match without repeats or gaps", async () => {
    const parsed = parseHuntQuery('event.source = "SrcB"');
    const seen: string[] = [];
    let cursor: string | undefined;
    do {
      const page = await executeHuntQuery({
        caseId: CASE,
        dataset,
        parsed,
        source,
        limit: 1,
        cursor,
        limits: { scanPageSize: 2 },
      });
      seen.push(...page.events.map((e) => e.id.replace(/^s-/, "")));
      cursor = page.nextCursor ?? undefined;
    } while (cursor);
    expect(seen).toEqual(await hunt(dataset, 'event.source = "SrcB"', unseeded));
  });
});

describe("hunt-field values follow the evaluator's edge cases", () => {
  it('an empty asset masks the canonical host, and host.name = "" is evaluated, not seeded', async () => {
    await stateStore.save({
      ...emptyState(CASE),
      forensicTimeline: [event({ id: "empty-asset", asset: "", canonical: canonicalTarget("host", "WS05") })],
    });
    expect(await hunt("forensic", 'host.name = "WS05"')).toEqual([]);
    expect(await hunt("forensic", 'host.name = ""')).toEqual(
      await hunt("forensic", 'host.name = ""', unseeded),
    );
  });

  it("an edit that drops a source drops the row from event.source=", async () => {
    const state = await stateStore.load(CASE);
    await stateStore.save({
      ...state,
      forensicTimeline: state.forensicTimeline.map((e) =>
        e.id === "two-src" ? { ...e, sources: ["SrcA"] } : e,
      ),
    });
    expect(await hunt("forensic", 'event.source = "SrcB"')).not.toContain("two-src");
    expect(await hunt("forensic", 'event.source = "SrcA"')).toContain("two-src");
  });

  it("a direct store read counts a secondary hunt filter on the entity rows", async () => {
    const page = await stateStore.queryForensicTimeline(CASE, {
      ioc: "198.51.100.23",
      huntSource: "SrcB",
      includeTotal: true,
    });
    expect(page.entities.map((e) => e.id)).toEqual(["ioc-struct"]);
    expect(page.total).toBe(1);
  });
});

describe("a case indexed before #3470", () => {
  it("backfills the hunt-field index once, then stays read-only", async () => {
    dropHuntFieldIndex();
    const ops: string[] = [];
    const original = caseSqliteWorker.request.bind(caseSqliteWorker);
    vi.spyOn(caseSqliteWorker, "request").mockImplementation((message) => {
      ops.push(String((message as { op?: unknown }).op));
      return original(message);
    });

    expect(await hunt("super", 'host.name = "WS03"')).toEqual(["canon-host"]);
    expect((await hunt("forensic", 'event.source = "SrcB"')).length).toBe(4);
    expect(ops.filter((op) => op === "ensureEventHuntFields")).toHaveLength(1);
    expect(ops).not.toContain("ensureEventIocText");

    ops.length = 0;
    expect(await hunt("forensic", 'host.name = "WS03"')).toEqual(["canon-host"]);
    expect(ops).not.toContain("ensureEventHuntFields");
  });

  it("a direct store read on a stale case builds only the stale index and answers", async () => {
    dropHuntFieldIndex();
    const ops: string[] = [];
    const original = caseSqliteWorker.request.bind(caseSqliteWorker);
    vi.spyOn(caseSqliteWorker, "request").mockImplementation((message) => {
      ops.push(String((message as { op?: unknown }).op));
      return original(message);
    });
    const page = await superStore.queryIndexed(CASE, { huntHost: "WS03" });
    expect(page.entities.map((e) => e.id)).toEqual(["s-canon-host"]);
    expect(ops).toContain("ensureEventHuntFields");
    expect(ops).not.toContain("ensureEventIocText");
  });
});
