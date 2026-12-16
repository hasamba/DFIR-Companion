// #3660: the whole-case load reads its forensic rows in pages, from one read transaction pinned to
// one reader thread. These pin that the paged read returns exactly what the single `loadState` reply
// did (every kind, row order, legacy rows, duplicate ids, the slim projection), that a save between
// pages cannot tear it, that the session is closed on every path, that a restore waits for it without
// deadlocking, that a lost reader thread starts the read over once and then answers busy, and that
// one caller leaving a shared case-open load does not cancel it for the others.
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CASE_SQLITE_WORKER_SOURCE, caseSqliteWorker } from "../../src/analysis/caseSqliteWorker.js";
import { CaseSqliteWorkerPool } from "../../src/analysis/caseSqliteWorkerPool.js";
import { loadDatabaseSync } from "../../src/analysis/sqliteRuntime.js";
import { upgradeForensicEvent } from "../../src/analysis/canonicalEvent.js";
import {
  StateLoadBusyError,
  loadStatePaged,
  type StateLoadPagingOptions,
} from "../../src/analysis/stateLoadPaged.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { StateFileCorruptError } from "../../src/storage/stateFileCorrupt.js";
import { caseOpenState } from "../../src/routes/caseOpenState.js";
import { emptyState, type ForensicEvent, type InvestigationState } from "../../src/analysis/stateTypes.js";

type State = Partial<InvestigationState> | null;

// A legacy row (no canonical envelope: the load upgrades it) or a current one with provenance blocks
// the slim projection drops.
function event(id: string, n: number, legacy = n % 3 === 0): ForensicEvent {
  const base = {
    id,
    timestamp: `2026-03-${String((n % 27) + 1).padStart(2, "0")}T10:00:00.000Z`,
    description: `synthetic row ${n} C:\\Temp\\tool${n}.exe`,
    severity: n % 2 ? "Medium" : "High",
    host: `WS-${n % 4}`,
    sources: ["synthetic"],
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
  } as ForensicEvent;
  if (legacy) return base;
  const upgraded = upgradeForensicEvent(base);
  return {
    ...upgraded,
    canonical: {
      ...upgraded.canonical!,
      fieldProvenance: { host: "parsed" },
      evidence: [{ kind: "row", ref: `r${n}` }],
    },
  } as unknown as ForensicEvent;
}

function caseState(rows: ForensicEvent[]): InvestigationState {
  const s = emptyState("c1");
  return {
    ...s,
    forensicTimeline: rows,
    iocs: [{ id: "ioc-1", type: "ip", value: "192.0.2.10", firstSeen: "2026-03-01T00:00:00Z" }],
    findings: [{ id: "f-1", title: "synthetic finding" }],
    timeline: [{ id: "t-1", timestamp: "2026-03-01T00:00:00Z", description: "synthetic" }],
    keyQuestions: [{ id: "q-1", question: "synthetic?" }],
  } as unknown as InvestigationState;
}

// Duplicate event ids are kept as rows of their own (no dedupe by id).
function rowsOf(count: number): ForensicEvent[] {
  const rows = Array.from({ length: count }, (_, n) => event(`e${n}`, n));
  if (count > 4) rows.push(event("e1", 1001, false), event("e2", 1002, true));
  return rows;
}

let dir: string;
let dbPath: string;
let pool: CaseSqliteWorkerPool;

const save = (s: InvestigationState) => pool.request<void>({ op: "saveState", dbPath, state: s });
const single = (slimCanonical = false) =>
  pool.request<State>({ op: "loadState", dbPath, excludedKinds: [], slimCanonical });
// The single read as StateStore used it: every forensic row through upgradeForensicEvent.
async function oracle(slimCanonical = false): Promise<State> {
  const s = await single(slimCanonical);
  return s && { ...s, forensicTimeline: (s.forensicTimeline ?? []).map(upgradeForensicEvent) };
}
const paged = (opts: StateLoadPagingOptions = {}, slim = false) =>
  loadStatePaged(dbPath, [], slim, { pool, ...opts });
// Sessions open on every reader thread (each lane asked directly, so none is missed).
const sessionsOpen = async (): Promise<number> => {
  const lanes = (pool as unknown as { readers: { request<T>(m: Record<string, unknown>): Promise<T> }[] })
    .readers;
  const counts = await Promise.all(lanes.map((lane) => lane.request<number>({ op: "loadStateSessions" })));
  return counts.reduce((a, b) => a + b, 0);
};

function setPayload(rowOrdinal: number, payload: string): void {
  const DatabaseSync = loadDatabaseSync();
  const db = new DatabaseSync(dbPath);
  try {
    db.prepare("UPDATE entities SET payload=? WHERE kind='forensicTimeline' AND ordinal=?").run(
      payload,
      rowOrdinal,
    );
  } finally {
    db.close();
  }
}

type Lane = { worker: { terminate(): Promise<number> } | null };
const readerLanes = () => (pool as unknown as { readers: Lane[] }).readers;
async function killReaders(): Promise<void> {
  await Promise.all(readerLanes().flatMap((lane) => (lane.worker ? [lane.worker.terminate()] : [])));
}

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "dfir-3660-load-"));
  dbPath = join(dir, "investigation.sqlite");
  pool = new CaseSqliteWorkerPool(CASE_SQLITE_WORKER_SOURCE);
});
afterEach(async () => {
  await rm(dir, { recursive: true, force: true });
});

describe("paged whole-case load equals the single read (#3660)", () => {
  it("every kind, the row order, legacy rows and duplicate ids", async () => {
    await save(caseState(rowsOf(23)));
    const expected = await oracle();
    expect(expected!.forensicTimeline).toHaveLength(25);
    expect(expected!.forensicTimeline!.filter((e) => e.id === "e1")).toHaveLength(2);
    const pages: number[] = [];
    const got = await paged({ pageRows: 4, afterPage: (n) => void pages.push(n) });
    expect(JSON.stringify(got)).toBe(JSON.stringify(expected));
    expect(pages).toEqual([1, 2, 3, 4, 5, 6]); // 25 rows, 4 a page: the 7th page is the last
    expect(await sessionsOpen()).toBe(0);
  });

  it("the slim projection, as the single read's", async () => {
    await save(caseState(rowsOf(9)));
    expect(JSON.stringify(await single(true))).not.toContain('"host":"parsed"'); // the slim projection ran
    const expected = await oracle(true);
    expect(JSON.stringify(await paged({ pageRows: 2 }, true))).toBe(JSON.stringify(expected));
  });

  it("an exact multiple of the page size ends on an empty last page", async () => {
    await save(caseState(Array.from({ length: 6 }, (_, n) => event(`e${n}`, n))));
    const pages: number[] = [];
    const got = await paged({ pageRows: 3, afterPage: (n) => void pages.push(n) });
    expect(JSON.stringify(got)).toBe(JSON.stringify(await oracle()));
    expect(pages).toEqual([1, 2]);
  });

  it("one row larger than the page's text budget comes alone", async () => {
    const rows = Array.from({ length: 5 }, (_, n) => event(`e${n}`, n));
    rows[2] = { ...rows[2], description: "x".repeat(5000) };
    await save(caseState(rows));
    const got = await paged({ pageRows: 10, pageChars: 2000 });
    expect(JSON.stringify(got)).toBe(JSON.stringify(await oracle()));
    const sizes = await pool.withReadSession(dbPath, async (s) => {
      const opened = await s.request<{ session: number }>({ op: "loadStateOpen", excludedKinds: [] });
      const out: number[][] = [];
      for (;;) {
        const page = await s.request<{ payloads: string[]; done: boolean }>({
          op: "loadStatePage",
          session: opened.session,
          maxRows: 10,
          maxChars: 2000,
        });
        out.push(page.payloads.map((p) => p.length));
        if (page.done) return out;
      }
    });
    const big = sizes.findIndex((page) => page.some((len) => len > 5000));
    expect(sizes[big]).toHaveLength(1); // the oversized row comes alone
    expect(sizes.flat()).toHaveLength(5);
    expect(await sessionsOpen()).toBe(0);
  });

  it("an empty case: no database, and a saved state with no forensic rows", async () => {
    expect(await paged()).toBeNull();
    await save(caseState([]));
    const got = await paged();
    expect(got!.forensicTimeline).toEqual([]);
    expect(JSON.stringify(got)).toBe(JSON.stringify(await oracle()));
    expect(await sessionsOpen()).toBe(0);
  });
});

describe("paged load consistency (#3660)", () => {
  it("a save between pages (reorder, delete, insert) is not seen; the next load sees it", async () => {
    const rows = Array.from({ length: 12 }, (_, n) => event(`e${n}`, n));
    await save(caseState(rows));
    const before = await oracle();
    const changed = caseState([event("new", 99), ...rows.slice(6).reverse(), rows[0]]);
    let saved = false;
    const got = await paged({
      pageRows: 3,
      afterPage: async (n) => {
        if (n !== 1) return;
        await save(changed); // the writer is not blocked by the open read
        saved = true;
      },
    });
    expect(saved).toBe(true);
    expect(JSON.stringify(got)).toBe(JSON.stringify(before));
    const after = await paged({ pageRows: 3 });
    expect(after!.forensicTimeline!.map((e) => e.id)).toEqual(changed.forensicTimeline.map((e) => e.id));
  });

  it("a restore submitted mid-load waits for the load, and neither deadlocks", async () => {
    await save(caseState(rowsOf(10)));
    const backup = join(dir, "backup.sqlite");
    await pool.request({ op: "backupDatabase", dbPath, targetPath: backup });
    await save(caseState(rowsOf(3)));
    const expected = await oracle();
    const order: string[] = [];
    let restore: Promise<unknown> | undefined;
    const got = await paged({
      pageRows: 2,
      afterPage: (n) => {
        if (n !== 1) return;
        restore = pool
          .request({ op: "restoreDatabase", sourcePath: backup, targetPath: dbPath })
          .then(() => order.push("restore"));
      },
    }).then((s) => {
      order.push("load");
      return s;
    });
    await restore;
    expect(order).toEqual(["load", "restore"]);
    expect(JSON.stringify(got)).toBe(JSON.stringify(expected));
    expect((await paged())!.forensicTimeline).toHaveLength(12); // the restored file
  });
});

describe("paged load session lifetime (#3660)", () => {
  it("a row that fails to parse rejects and closes the session; StateStore maps it to corruption", async () => {
    await save(caseState(rowsOf(8)));
    setPayload(5, "{id:'bad'}");
    await expect(paged({ pageRows: 2 })).rejects.toThrow(SyntaxError);
    expect(await sessionsOpen()).toBe(0);
  });

  it("an abort between pages rejects and closes the session", async () => {
    await save(caseState(rowsOf(8)));
    const controller = new AbortController();
    await expect(
      paged({ pageRows: 2, signal: controller.signal, afterPage: () => controller.abort() }),
    ).rejects.toMatchObject({ name: "AbortError" });
    expect(await sessionsOpen()).toBe(0);
  });

  it("a page asked of a closed session answers session-lost", async () => {
    await save(caseState(rowsOf(4)));
    await expect(
      pool.withReadSession(dbPath, (s) => s.request({ op: "loadStatePage", session: 999, maxRows: 2 })),
    ).rejects.toMatchObject({ code: "DFIR_SQLITE_SESSION_LOST" });
  });

  it("a session never runs a write", async () => {
    await expect(
      pool.withReadSession(dbPath, (s) => s.request({ op: "saveState", state: emptyState("c1") })),
    ).rejects.toThrow(/cannot run saveState/);
  });

  it("a reader thread lost mid-load: the read starts over once and returns the same state", async () => {
    await save(caseState(rowsOf(10)));
    const expected = await oracle();
    let kills = 0;
    const got = await paged({
      pageRows: 3,
      afterPage: async (n) => {
        if (n === 1 && kills++ === 0) await killReaders();
      },
    });
    expect(kills).toBe(2); // the second attempt reached page 1 too
    expect(JSON.stringify(got)).toBe(JSON.stringify(expected));
    expect(await sessionsOpen()).toBe(0);
  });

  it("an overview reply that cannot be cloned rejects and leaves no session open", async () => {
    await save(caseState(rowsOf(4)));
    const DatabaseSync = loadDatabaseSync();
    const db = new DatabaseSync(dbPath);
    try {
      const deep = "[".repeat(50_000) + "]".repeat(50_000); // JSON.parse takes it; structured clone does not
      db.prepare("UPDATE storage_meta SET value=? WHERE key='investigation'").run(
        `{"caseId":"c1","deep":${deep}}`,
      );
    } finally {
      db.close();
    }
    await expect(paged({ pageRows: 2 })).rejects.toThrow();
    expect(await sessionsOpen()).toBe(0);
  });

  it("a reader lost while the file is initialised never opens a session on its replacement", async () => {
    await save(caseState(rowsOf(6)));
    const expected = await oracle();
    const DatabaseSync = loadDatabaseSync();
    const db = new DatabaseSync(dbPath);
    try {
      db.exec("PRAGMA journal_mode=DELETE"); // readers answer NEEDS_INIT until the writer converts it
    } finally {
      db.close();
    }
    const internals = pool as unknown as { ensureDatabase(key: string): Promise<boolean> };
    const ensure = internals.ensureDatabase.bind(pool);
    let killed = 0;
    internals.ensureDatabase = async (key) => {
      if (killed++ === 0) await killReaders();
      return ensure(key);
    };
    const got = await paged({ pageRows: 2 });
    expect(killed).toBe(1);
    expect(JSON.stringify(got)).toBe(JSON.stringify(expected));
    expect(await sessionsOpen()).toBe(0);
  });

  it("lost twice in a row: busy", async () => {
    await save(caseState(rowsOf(10)));
    await expect(paged({ pageRows: 3, afterPage: () => killReaders() })).rejects.toBeInstanceOf(
      StateLoadBusyError,
    );
    expect(await sessionsOpen()).toBe(0);
  });
});

describe("StateStore.load through the paged read (#3660)", () => {
  let root: string;
  let stateStore: StateStore;
  let cases: CaseStore;

  beforeEach(async () => {
    root = await mkdtemp(join(tmpdir(), "dfir-3660-store-"));
    cases = new CaseStore(root);
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    stateStore = new StateStore(cases);
  });
  afterEach(async () => {
    vi.restoreAllMocks();
    await rm(root, { recursive: true, force: true });
  });

  const storeDb = () => stateStore.databasePath("c1");

  it("returns what the single read returned, upgraded, and the overview is unchanged", async () => {
    await caseSqliteWorker.request({ op: "saveState", dbPath: storeDb(), state: caseState(rowsOf(30)) });
    const raw = await caseSqliteWorker.request<InvestigationState>({
      op: "loadState",
      dbPath: storeDb(),
      excludedKinds: [],
    });
    const loaded = await stateStore.load("c1");
    expect(JSON.stringify(loaded.forensicTimeline)).toBe(
      JSON.stringify(raw.forensicTimeline.map(upgradeForensicEvent)),
    );
    expect(loaded.forensicTimeline).toHaveLength(32);
    const { forensicTimeline: _f, ...rest } = loaded;
    const { forensicTimeline: _o, ...overview } = await stateStore.loadOverview("c1");
    expect(rest).toEqual(overview);
  });

  it("a damaged row is a StateFileCorruptError, as before", async () => {
    await stateStore.save({ ...emptyState("c1"), forensicTimeline: rowsOf(3) });
    dbPath = storeDb();
    setPayload(1, "{id:'bad'}");
    await expect(stateStore.load("c1")).rejects.toBeInstanceOf(StateFileCorruptError);
  });

  it("one caller leaving the shared case-open load does not cancel it for the other (#1447)", async () => {
    await stateStore.save({ ...emptyState("c1"), forensicTimeline: rowsOf(10) });
    const gate = { release: () => {} };
    const held = new Promise<void>((r) => (gate.release = r));
    let pagesAsked = 0;
    const original = caseSqliteWorker.withReadSession.bind(caseSqliteWorker);
    vi.spyOn(caseSqliteWorker, "withReadSession").mockImplementation((path, body) =>
      original(path, (session) =>
        body({
          request: async <T>(message: Record<string, unknown>): Promise<T> => {
            if (message.op === "loadStatePage" && pagesAsked++ === 0) await held;
            return session.request<T>(message);
          },
        }),
      ),
    );
    const reader = caseOpenState(cases, stateStore);
    const leaving = new AbortController();
    const first = reader.load("c1", { signal: leaving.signal });
    const second = reader.load("c1", { signal: new AbortController().signal });
    while (pagesAsked === 0) await new Promise((r) => setTimeout(r, 2));
    leaving.abort();
    await expect(first).rejects.toMatchObject({ name: "AbortError" });
    gate.release();
    const state = await second;
    expect(state.forensicTimeline).toHaveLength(12);
  });
});
