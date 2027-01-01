// #3660 (PR A): the provenance badge's Low+ rows come in pulled pages, so the main thread never
// receives the whole graded set as one reply (a 9-30 s freeze while a large case opened).
//
// The proof is equivalence: on real temp case databases, the paged read must feed the severity-rank
// index exactly what the old single read did — every forensic and super row graded Low or higher,
// in one global row_id order, with the fields the index reads, no dedupe by event id — so the badge
// is unchanged.
// The old single read is rebuilt HERE, as direct SQL over the same file: production keeps no
// unbounded path to compare against. Then the guards: a write between pages restarts the whole read
// (overview included), restarts are bounded and end in a busy outcome, never in one big read, and an
// abort stops the pages.
import { describe, it, expect, beforeAll, afterEach, vi } from "vitest";
import { mkdtemp, rename } from "node:fs/promises";
import { existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { caseSqliteWorker } from "../../src/analysis/caseSqliteWorker.js";
import { loadDatabaseSync } from "../../src/analysis/sqliteRuntime.js";
import { upgradeForensicEvent } from "../../src/analysis/canonicalEvent.js";
import { classifyIocProvenance, createIocSeverityRankIndex } from "../../src/analysis/iocProvenance.js";
import {
  DETECTION_SEVERITIES,
  IOC_GRADED_RESTARTS,
  IocGradedReadBusyError,
  buildGradedProvenance,
  streamIocGradedRows,
  type IocGradedRow,
} from "../../src/analysis/iocProvenanceGraded.js";
import { emptyState, type ForensicEvent, type IOC } from "../../src/analysis/stateTypes.js";

const T = (n: number): string => `2026-06-01T00:${String(n % 60).padStart(2, "0")}:00Z`;
const IP = "10.20.30.40";
const SHA = "EF".repeat(32);
const DOMAIN = "paging.example";
const IOCS: IOC[] = [
  { id: "i-ip", type: "ip", value: IP, firstSeen: T(0) },
  { id: "i-sha", type: "hash", value: SHA, firstSeen: T(0) },
  { id: "i-dom", type: "domain", value: DOMAIN, firstSeen: T(0) },
  { id: "i-none", type: "domain", value: "absent.example", firstSeen: T(0) },
];

const row = (
  id: string,
  severity: ForensicEvent["severity"],
  description: string,
  extra: Partial<ForensicEvent> = {},
): ForensicEvent => ({
  id,
  timestamp: T(Number(id.replace(/\D/g, "")) || 0),
  severity,
  description,
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  ...extra,
});

let cases: CaseStore;
let stateStore: StateStore;
let superStore: SuperTimelineStore;

beforeAll(async () => {
  cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-ioc-paging-")));
  stateStore = new StateStore(cases);
  superStore = new SuperTimelineStore(cases, 100_000);
});

afterEach(() => vi.restoreAllMocks());

async function makeCase(
  caseId: string,
  forensic: ForensicEvent[],
  superRows: ForensicEvent[][],
): Promise<string> {
  await cases.createCase({ caseId, name: "n", investigator: "i", aiProvider: null });
  await stateStore.save({ ...emptyState(caseId), iocs: IOCS, forensicTimeline: forensic });
  for (const batch of superRows) await superStore.append(caseId, batch);
  return stateStore.databasePath(caseId);
}

/** The old single read, rebuilt from SQL: the reference the pages must match. */
function referenceRows(dbPath: string): ForensicEvent[] {
  const Database = loadDatabaseSync();
  const db = new Database(dbPath, { readOnly: true });
  try {
    const rows = db
      .prepare(
        "SELECT payload FROM entities WHERE kind IN ('forensicTimeline','superTimeline') " +
          "AND severity IN (SELECT value FROM json_each(?)) ORDER BY row_id",
      )
      .all(JSON.stringify(DETECTION_SEVERITIES)) as { payload: string }[];
    return rows.map((r) => upgradeForensicEvent(JSON.parse(r.payload) as ForensicEvent));
  } finally {
    db.close();
  }
}

async function pagedRows(dbPath: string, pageRows: number, pageChars?: number): Promise<IocGradedRow[][]> {
  const pages: IocGradedRow[][] = [];
  const outcome = await streamIocGradedRows(dbPath, (events) => pages.push([...events]), {
    pageRows,
    pageChars,
  });
  expect(outcome).toBe("done");
  return pages;
}

/** What the index reads of a row, whole or slim. */
const read = (rows: readonly IocGradedRow[]): IocGradedRow[] =>
  rows.map(({ id, severity, description, sha256, md5, srcIp, dstIp, path }) => ({
    ...{ id, severity, description, sha256, md5, srcIp, dstIp, path },
  }));

function rankOf(events: readonly IocGradedRow[]): Record<string, number> {
  const index = createIocSeverityRankIndex(IOCS);
  index.add(events);
  return index.finish();
}

// Forensic rows saved first, then super appends: both kinds interleave by row_id across saves.
async function interleavedCase(caseId: string): Promise<string> {
  const dbPath = await makeCase(
    caseId,
    [
      row("f1", "High", `beacon to ${IP}`),
      row("f2", "Info", `info names ${DOMAIN}`),
      row("f3", "Low", "nothing here", { sha256: SHA, srcIp: IP, path: 'C:\\Demo\\ünï "x".exe' }),
    ],
    [[row("s4", "Medium", `super names ${DOMAIN}`), row("s5", "Info", `info super ${IP}`)]],
  );
  // A second forensic save appends after the super rows, then more super rows: kinds interleave.
  const state = await stateStore.load(caseId);
  await stateStore.save({
    ...state,
    forensicTimeline: [
      ...state.forensicTimeline,
      row("f6", "Critical", `late ${IP}`),
      row("f7", "Info", "x"),
    ],
  });
  // The same event id twice in super: both copies are rows, both must arrive (no dedupe by id).
  await superStore.append(caseId, [row("s8", "Low", `dup ${SHA}`)]);
  await superStore.append(caseId, [row("s8", "High", `dup again ${SHA} other text`)]);
  return dbPath;
}

describe("the graded rows arrive in pages equal to the old single read (#3660)", () => {
  it("both kinds interleaved by row_id, Info excluded, duplicate ids kept, at every page size", async () => {
    const dbPath = await interleavedCase("c-mix");
    const reference = referenceRows(dbPath);
    expect(reference.length).toBeGreaterThanOrEqual(5);
    expect(reference.some((e) => e.severity === "Info")).toBe(false);
    for (const size of [1, 2, 3, reference.length, reference.length + 5]) {
      const pages = await pagedRows(dbPath, size);
      expect(read(pages.flat())).toEqual(read(reference));
      expect(pages.every((p) => p.length <= size)).toBe(true);
      expect(rankOf(pages.flat())).toEqual(rankOf(reference));
    }
  });

  it("a row with an older or no envelope comes whole and upgraded; a current row comes slim", async () => {
    const dbPath = await interleavedCase("c-legacy");
    const db = new (loadDatabaseSync())(dbPath);
    db.exec("UPDATE entities SET payload=json_remove(payload,'$.canonical') WHERE entity_id='f1'");
    db.exec(
      "UPDATE entities SET payload=json_set(payload,'$.canonical.schemaVersion','1.0.0') WHERE entity_id='s4'",
    );
    db.close();
    const rows = (await pagedRows(dbPath, 2)).flat();
    const byId = (list: readonly { id: string }[], id: string): unknown => list.find((e) => e.id === id);
    const reference = referenceRows(dbPath);
    for (const id of ["f1", "s4"]) expect(byId(rows, id)).toEqual(byId(reference, id));
    expect(byId(rows, "f3")).not.toHaveProperty("canonical");
    expect(rankOf(rows)).toEqual(rankOf(reference));
  });

  it("an exact multiple of the page size ends cleanly", async () => {
    const dbPath = await makeCase(
      "c-exact",
      [row("f1", "High", `a ${IP}`), row("f2", "Low", "b"), row("f3", "Medium", "c"), row("f4", "Low", "d")],
      [],
    );
    const reference = referenceRows(dbPath);
    expect(reference).toHaveLength(4);
    const pages = await pagedRows(dbPath, 2);
    expect(read(pages.flat())).toEqual(read(reference));
    expect(pages.filter((p) => p.length > 0).length).toBe(2);
  });

  it("a page is cut by size too, and one oversized row comes alone", async () => {
    const big = "y".repeat(50_000);
    const dbPath = await makeCase(
      "c-big",
      [row("f1", "High", `small ${IP}`), row("f2", "Low", `${big} ${DOMAIN}`), row("f3", "Medium", "small")],
      [],
    );
    const reference = referenceRows(dbPath);
    const pages = await pagedRows(dbPath, 100, 10_000);
    expect(read(pages.flat())).toEqual(read(reference));
    const bigPage = pages.find((p) => p.some((e) => e.id === "f2"));
    expect(bigPage).toHaveLength(1);
    expect(pages.length).toBeGreaterThanOrEqual(3);
  });

  it("an empty case, and a case with no Low+ row, read nothing", async () => {
    const empty = await makeCase("c-empty", [], []);
    expect((await pagedRows(empty, 2)).flat()).toEqual([]);
    const infoOnly = await makeCase("c-info", [row("f1", "Info", IP)], [[row("s1", "Info", IP)]]);
    expect((await pagedRows(infoOnly, 2)).flat()).toEqual([]);
  });

  it("a database file that does not exist reads nothing", async () => {
    expect((await pagedRows(join(tmpdir(), "dfir-no-such-case.sqlite"), 2)).flat()).toEqual([]);
  });
});

describe("the badge built from the pages (#3660)", () => {
  it("equals the classification over the old single read", async () => {
    const dbPath = await interleavedCase("c-badge");
    const expected = classifyIocProvenance(IOCS, rankOf(referenceRows(dbPath)));
    const got = await buildGradedProvenance(() => stateStore.loadOverview("c-badge"), dbPath, {
      pageRows: 2,
    });
    expect(got).toEqual(expected);
    expect(got["i-none"]).toBeDefined();
  });

  it("a case with no IOC asks for no page", async () => {
    const dbPath = await makeCase("c-noioc", [row("f1", "High", IP)], []);
    await stateStore.save({ ...(await stateStore.load("c-noioc")), iocs: [] });
    const spy = vi.spyOn(caseSqliteWorker, "request");
    expect(await buildGradedProvenance(() => stateStore.loadOverview("c-noioc"), dbPath)).toEqual({});
    expect(
      spy.mock.calls.filter(([m]) => (m as { op?: string }).op === "iocProvenanceGradedPage"),
    ).toHaveLength(0);
  });

  it("a clean read of a settled case does not restart", async () => {
    const dbPath = await interleavedCase("c-clean");
    const loads = vi.fn(() => stateStore.loadOverview("c-clean"));
    await buildGradedProvenance(loads, dbPath, { pageRows: 1 });
    expect(loads).toHaveBeenCalledTimes(1);
  });
});

/** Every graded-page request from now on; `onPage(n)` runs before page n (1-based) is posted. */
function onGradedPage(onPage: (n: number) => Promise<void>): { pages: () => number } {
  const original = caseSqliteWorker.request.bind(caseSqliteWorker);
  let n = 0;
  vi.spyOn(caseSqliteWorker, "request").mockImplementation(async (message: Record<string, unknown>) => {
    if (message.op === "iocProvenanceGradedPage") await onPage(++n);
    return original(message);
  });
  return { pages: () => n };
}

describe("a write between pages (#3660)", () => {
  it("restarts the whole read, overview included, and the answer reflects one revision", async () => {
    const dbPath = await makeCase(
      "c-race",
      [row("f1", "Info", `only info ${DOMAIN}`), row("f2", "Low", "x")],
      [],
    );
    const loads = vi.fn(() => stateStore.loadOverview("c-race"));
    let wrote = false;
    onGradedPage(async (n) => {
      if (n !== 2 || wrote) return;
      wrote = true; // between page 1 and page 2: a graded super row naming the domain lands
      await superStore.append("c-race", [row("s9", "High", `now graded ${DOMAIN}`)]);
    });
    const got = await buildGradedProvenance(loads, dbPath, { pageRows: 1 });
    expect(wrote).toBe(true);
    expect(loads).toHaveBeenCalledTimes(2);
    expect(got["i-dom"]).toBe("detection");
    expect(got).toEqual(classifyIocProvenance(IOCS, rankOf(referenceRows(dbPath))));
  });

  it("gives up after the bounded restarts with a busy error, never one big read", async () => {
    const dbPath = await makeCase(
      "c-storm",
      [row("f1", "Low", "a"), row("f2", "Low", "b"), row("f3", "Low", "c")],
      [],
    );
    const loads = vi.fn(() => stateStore.loadOverview("c-storm"));
    let seq = 0;
    const spy = onGradedPage(async (n) => {
      if (n % 2 === 0) await superStore.append("c-storm", [row(`s${++seq}`, "Info", "noise")]);
    });
    await expect(buildGradedProvenance(loads, dbPath, { pageRows: 1 })).rejects.toBeInstanceOf(
      IocGradedReadBusyError,
    );
    expect(loads).toHaveBeenCalledTimes(IOC_GRADED_RESTARTS + 1);
    const ops = vi.mocked(caseSqliteWorker.request).mock.calls.map(([m]) => (m as { op?: string }).op);
    expect(ops).not.toContain("iocProvenanceGradedRows");
    expect(spy.pages()).toBe(2 * (IOC_GRADED_RESTARTS + 1));
  });
});

describe("a case file moved away between pages (#3660)", () => {
  // A restored or moved case folder is a rename the pool never counts as a write. Without a check the
  // next page found no file, answered "done", and an IOC whose only Low+ row was still unread came
  // back as telemetry. Here the file is moved away after page 1 and is back before the restart.
  it("restarts from the overview instead of ending early, and the late row still counts", async () => {
    const dbPath = await makeCase(
      "c-moved",
      [row("f1", "Low", "first page"), row("f2", "Info", "x"), row("f3", "High", `only graded ${DOMAIN}`)],
      [],
    );
    const aside = `${dbPath}.aside`;
    let movedAway = false;
    const loads = vi.fn(async () => {
      if (movedAway && !existsSync(dbPath)) await rename(aside, dbPath);
      return stateStore.loadOverview("c-moved");
    });
    onGradedPage(async (n) => {
      if (n !== 2 || movedAway) return;
      movedAway = true;
      await rename(dbPath, aside);
    });
    const got = await buildGradedProvenance(loads, dbPath, { pageRows: 1 });
    expect(movedAway).toBe(true);
    expect(loads).toHaveBeenCalledTimes(2);
    expect(got["i-dom"]).toBe("detection");
  });
});

describe("abort (#3660)", () => {
  it("an aborted read asks for no further page", async () => {
    const dbPath = await makeCase(
      "c-abort",
      [row("f1", "Low", "a"), row("f2", "Low", "b"), row("f3", "Low", "c")],
      [],
    );
    const controller = new AbortController();
    const spy = onGradedPage(async () => undefined);
    const seen: IocGradedRow[] = [];
    const run = streamIocGradedRows(
      dbPath,
      (events) => {
        seen.push(...events);
        controller.abort();
      },
      { pageRows: 1, signal: controller.signal },
    );
    await expect(run).rejects.toThrow();
    expect(seen).toHaveLength(1);
    expect(spy.pages()).toBe(1);
  });
});
