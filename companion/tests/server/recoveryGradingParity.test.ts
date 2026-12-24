// #4080 — the start-up re-grade, the failed-settle recovery and the next import's sweep flag, grade
// and summarise rows the same way an uninterrupted import does. The same synthetic rows go once
// through the live settle and once through each recovery path.
import { describe, it, expect, onTestFinished } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { captureImportBaseline, releaseImportBaseline } from "../../src/analysis/importBaseline.js";
import { registerHuntSettle } from "../../src/analysis/huntSettleHook.js";
import { parseSiemExport } from "../../src/analysis/siemImport.js";
import { settleForensicImport } from "../../src/routes/importSettle.js";
import {
  gradeStampedRows,
  recoverImportRows,
  recoveryDepsFromSettle,
} from "../../src/routes/importRowRecovery.js";
import { setSweepBudget } from "../../src/routes/importRegrade.js";
import { regradePendingRows } from "../../src/composition/ungradedRecovery.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

const STORED = "0009_rows.json";
const HOST = "LAB-PC01";

const ev = (id: string, timestamp: string, extra: Partial<ForensicEvent> = {}): ForensicEvent => ({
  id,
  timestamp,
  description: `row ${id}`,
  severity: "Medium",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [STORED],
  asset: HOST,
  ...extra,
});

// Look-alike account (#1971).
const win = (eid: number, data: Record<string, string>) => ({
  _index: "win",
  _type: "winevtx",
  _source: {
    "@timestamp": "2026-08-26T13:50:08.000Z",
    log_name: "Security",
    computer_name: HOST,
    event_id: eid,
    event_data: data,
  },
});
const ACCOUNT_ROWS = parseSiemExport(
  JSON.stringify({
    data: [
      win(4624, { TargetUserName: "svc-backup", TargetDomainName: "CORP", LogonType: "3" }),
      win(4720, {
        TargetUserName: "svc-backupl",
        TargetDomainName: "CORP",
        SubjectUserName: "operator",
        SubjectDomainName: "CORP",
      }),
    ],
  }),
).events.map((e, i) => ev(`acct${i}`, e.timestamp, { ...e, id: `acct${i}`, sourceScreenshots: [STORED] }));

// Deletion handle (#3920).
const handleRow = (id: string, type: string, at: string, mask?: string): ForensicEvent =>
  ev(id, at, {
    description: `${type} ${id}`,
    severity: type === "access" ? "Low" : "Info",
    canonical: {
      event: { category: "file", type },
      process: { pid: 420 },
      authentication: { sessionId: "0x5a3c1" },
      file: { access: { rights: [], classes: [], handleId: "0x2c4", ...(mask ? { mask } : {}) } },
    } as unknown as ForensicEvent["canonical"],
  });
const HANDLE_ROWS = [
  handleRow("open", "handle-request", "2026-06-01T09:10:00.000Z"),
  handleRow("del-access", "access", "2026-06-01T09:10:00.100Z", "0x10000"),
  handleRow("deleted", "object-deleted", "2026-06-01T09:10:00.200Z"),
];

async function harness() {
  const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-recoverygrade-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(cases);
  const superTimelineStore = new SuperTimelineStore(cases);
  const huntSaw: string[] = [];
  registerHuntSettle(stateStore, async (_caseId, added) => {
    huntSaw.push(...added.map((e) => e.id));
    return 0;
  });
  const demoteForensic = async (id: string): Promise<ForensicEvent[]> => {
    const state = await stateStore.load(id);
    const gone = state.forensicTimeline.filter((e) => e.severity === "Info" && !e.promotedAt);
    await stateStore.save({
      ...state,
      forensicTimeline: state.forensicTimeline.filter((e) => !gone.includes(e)),
    });
    return gone;
  };
  const settleDeps = { stateStore, superTimelineStore, autoTagImported: async () => {}, demoteForensic };
  const deps = recoveryDepsFromSettle(settleDeps);
  const merge = async (rows: ForensicEvent[]): Promise<void> => {
    const state = await stateStore.load("c1");
    await stateStore.save({ ...state, forensicTimeline: [...state.forensicTimeline, ...rows] });
  };
  const run = async (rows: ForensicEvent[]): Promise<void> => {
    const baseline = await captureImportBaseline(stateStore, "c1");
    try {
      await merge(rows);
      await settleForensicImport(settleDeps, "c1", baseline);
    } finally {
      await releaseImportBaseline(stateStore, baseline);
    }
  };
  // Everything a grading step writes on a row; when and by which batch it arrived differ by design.
  const graded = async () =>
    (await stateStore.load("c1")).forensicTimeline
      .map(({ importedAt: _at, importBatchId: _batch, ...e }) => e)
      .sort((a, b) => a.id.localeCompare(b.id));
  return { stateStore, superTimelineStore, deps, merge, run, graded, huntSaw };
}

type Harness = Awaited<ReturnType<typeof harness>>;

/** The server stops after the importer's merge: the rows carry the grade mark and nothing else ran. */
async function interrupted(h: Harness, rows: ForensicEvent[]): Promise<void> {
  const baseline = await captureImportBaseline(h.stateStore, "c1", { markGrade: true });
  await h.merge(rows);
  await releaseImportBaseline(h.stateStore, baseline);
}

const PATHS: Record<string, (h: Harness, rows: ForensicEvent[]) => Promise<void>> = {
  "the start-up re-grade": async (h, rows) => {
    await interrupted(h, rows);
    await regradePendingRows(h.deps, "c1");
  },
  "the failed-settle recovery": async (h, rows) => {
    await h.merge(rows);
    const target = { caseId: "c1", storedNames: [STORED], tag: "import", cause: "x" };
    expect((await recoverImportRows(h.deps, target)).error).toBeUndefined();
  },
  "the next import's sweep": async (h, rows) => {
    await interrupted(h, rows);
    await h.run([ev("later", "2026-12-01T00:00:00Z", { sourceScreenshots: ["0010_next.json"] })]);
  },
};

describe.each(Object.entries(PATHS))("%s grades like an uninterrupted import (#4080)", (_name, recover) => {
  const both = async (rows: ForensicEvent[]) => {
    const live = await harness();
    await live.run(rows);
    const recovered = await harness();
    await recover(recovered, rows);
    const graded = (await recovered.graded()).filter((e) => e.id !== "later");
    const saw = recovered.huntSaw.filter((id) => id !== "later").sort();
    return { graded, saw, live: await live.graded(), liveSaw: live.huntSaw.sort() };
  };

  it("flags a look-alike account", async () => {
    const r = await both(ACCOUNT_ROWS);
    expect(r.graded.some((e) => e.description.includes("[look-alike"))).toBe(true);
    expect(r.graded).toEqual(r.live);
  });

  it("keeps a deletion's handle rows", async () => {
    const r = await both(HANDLE_ROWS);
    expect(r.graded.map((e) => e.id)).toEqual(["del-access", "deleted", "open"]);
    expect(r.graded).toEqual(r.live);
  });

  it("hands the rows to the hunt summary", async () => {
    const r = await both(HANDLE_ROWS);
    expect(r.liveSaw).toEqual(["del-access", "deleted", "open"]);
    expect(r.saw).toEqual(r.liveSaw);
  });
});

describe.each(Object.entries(PATHS))("%s restates the super-timeline copies (#4086)", (_name, recover) => {
  it("puts the look-alike note on the copy and keeps the copy's severity", async () => {
    const h = await harness();
    await recover(h, ACCOUNT_ROWS);
    const noted = (await h.graded()).find((e) => e.description.includes("[look-alike"))!;
    const copy = (await h.superTimelineStore.get("c1", noted.id))!;
    expect(copy.description).toBe(noted.description);
    expect(copy.severity).toBe(ACCOUNT_ROWS.find((e) => e.id === noted.id)!.severity);
  });
});

describe("a start-up re-grade and the older rows the interrupted merge noted (#4086)", () => {
  it("restates their copies too", async () => {
    const h = await harness();
    const older = ev("older", "2026-05-01T00:00:00Z", { sourceScreenshots: ["0001_old.json"] });
    await h.run([older]);
    await interrupted(h, [ev("fresh", "2026-05-02T00:00:00Z")]);
    const state = await h.stateStore.load("c1");
    const description = `${older.description} [confirmed exfiltration: preceded by archive staging]`;
    await h.stateStore.save({
      ...state,
      forensicTimeline: state.forensicTimeline.map((e) => (e.id === "older" ? { ...e, description } : e)),
    });
    await regradePendingRows(h.deps, "c1");
    expect((await h.superTimelineStore.get("c1", "older"))!.description).toBe(description);
  });
});

// The sweep grades at most LEFTOVER_BUDGET rows per import: a deletion can stand on both sides of it.
describe.each([
  ["the handle open before the limit", ["open"], ["del-access", "deleted"]],
  ["the access before the limit", ["del-access"], ["open", "deleted"]],
  ["the delete before the limit", ["deleted"], ["open", "del-access"]],
])("the sweep's row budget, %s (#4080)", (_name, inside, outside) => {
  it("keeps the deletion's rows together like a normal settle", async () => {
    setSweepBudget(4);
    onTestFinished(() => setSweepBudget());
    const h = await harness();
    const pick = (ids: string[]) => HANDLE_ROWS.filter((r) => ids.includes(r.id));
    const filler = Array.from({ length: 4 - inside.length }, (_, i) =>
      ev(`fill${i}`, "2026-05-01T00:00:00Z"),
    );
    await interrupted(h, [...pick(inside), ...filler, ...pick(outside)]);
    const next = (n: number) =>
      ev(`later${n}`, `2026-12-0${n}T00:00:00Z`, { sourceScreenshots: ["0010_next.json"] });
    await h.run([next(1)]);
    await h.run([next(2)]);
    const kept = (await h.graded()).filter((e) => HANDLE_ROWS.some((r) => r.id === e.id));
    expect(kept.map((e) => `${e.id} ${e.severity}`)).toEqual(["del-access Low", "deleted Low", "open Low"]);
  });
});

describe("a promoted row beyond the sweep's budget (#4080)", () => {
  it("keeps its stored severity", async () => {
    setSweepBudget(1);
    onTestFinished(() => setSweepBudget());
    const h = await harness();
    const [, access, deleted] = HANDLE_ROWS;
    await interrupted(h, [access, { ...deleted, promotedAt: "2026-06-02T00:00:00.000Z" }]);
    await h.run([ev("later", "2026-12-01T00:00:00Z", { sourceScreenshots: ["0010_next.json"] })]);
    expect((await h.graded()).find((e) => e.id === "deleted")!.severity).toBe("Info");
  });
});

// A landed cloud page and an interrupted drop batch hand over every row carrying the file's name.
describe("rows that are not the import's own (#4080)", () => {
  it("leaves a promoted row and a corroborated older row out of the handle and hunt steps", async () => {
    const h = await harness();
    const [open, access, deleted] = HANDLE_ROWS;
    const rows = [
      { ...open, promotedAt: "2026-06-02T00:00:00.000Z" },
      access,
      { ...deleted, sourceScreenshots: ["0001_old.json", STORED] },
    ];
    await h.merge(rows);
    const ids = rows.map((e) => e.id);
    await gradeStampedRows(h.deps, "c1", ids, undefined, new Set([STORED]));
    expect(h.huntSaw).toEqual(["del-access"]);
    expect((await h.graded()).filter((e) => e.severity === "Low").map((e) => e.id)).toEqual(["del-access"]);
  });
});
