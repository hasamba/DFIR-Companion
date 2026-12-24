// #3778: a ledger-gated import commits its record ledger in a separate write AFTER the merge saved. A
// kill in that window left the rows in the case with no ledger entries, so importing the same file
// again (the drop folder does it on its own) saw every record as new and doubled the rows. The start-up
// sweep now removes the rows of such an import, tells the analyst, and the re-import adds them once.
// Synthetic: example.test host, RFC 5737 address.
import { AuthObservationStore } from "../../src/analysis/authObservationStore.js";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp, buildRuntimePipeline } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { CloudRecordStore } from "../../src/analysis/cloudRecordStore.js";
import { ImportUndoStore } from "../../src/analysis/importUndo.js";
import { ImportLock } from "../../src/analysis/importLock.js";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import { JobManager } from "../../src/analysis/jobManager.js";
import { JobLedgerStore } from "../../src/analysis/jobLedgerStore.js";
import { getServerLogger } from "../../src/logging/serverLogger.js";
import {
  ledgerBatchOfGroup,
  rollBackInterruptedImports,
} from "../../src/composition/interruptedLedgerRecovery.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import { allEvents, importLog, postLog, type LogLedgerApp } from "../helpers/logLedgerApp.js";
import { hayabusaExport } from "../helpers/siemLogFixtures.js";
import { pollFor } from "../helpers/poll.js";

const FILE = "hayabusa-results.jsonl";
const RECORDS = 20;

let root: string;
let warn: ReturnType<typeof vi.spyOn>;

beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), "dfir-interrupted-ledger-"));
  warn = vi.spyOn(getServerLogger(), "warn").mockImplementation(() => {});
});

afterEach(async () => {
  vi.restoreAllMocks();
  await rm(root, { recursive: true, force: true });
});

interface Booted extends LogLedgerApp {
  activity: ActivityLogStore;
  regrade: () => Promise<void>;
  jobManager: JobManager;
}

/** One server process over the shared cases root. */
async function boot(create = false): Promise<Booted> {
  const cases = new CaseStore(root);
  const stateStore = new StateStore(cases);
  const superTimelineStore = new SuperTimelineStore(cases);
  const activity = new ActivityLogStore(cases);
  const importLock = new ImportLock();
  const records = new CloudRecordStore(cases);
  const pipeline = buildRuntimePipeline({
    stateStore,
    store: cases,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const jobManager = new JobManager({ ledger: new JobLedgerStore(cases) });
  await jobManager.ready();
  const app = createApp(cases, {
    jobManager,
    pipeline,
    stateStore,
    superTimelineStore,
    cloudRecordStore: records,
    importUndoStore: new ImportUndoStore(cases),
    importLock,
    activityLogStore: activity,
    authObservationStore: new AuthObservationStore(cases),
  });
  if (create)
    await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const regrade = app.locals.regradeUngraded as () => Promise<void>;
  return { app, stateStore, superTimelineStore, records, importLock, activity, regrade, jobManager };
}

const never = <T>(): Promise<T> => new Promise<T>(() => {});

const hayabusaCount = async (h: LogLedgerApp) =>
  (await allEvents(h)).filter((e) => e.sources?.includes("Hayabusa")).reduce((n, e) => n + (e.count ?? 1), 0);

/**
 * An import on a process "killed" inside `killedIn` (the write never finishes) while its rows sit in
 * the case, still marked: "commit" is the reported window (merge saved, ledger not written);
 * "recordMembers" is after the ledger committed.
 */
async function crashedImport(killedIn: "commit" | "recordMembers"): Promise<void> {
  const kill = vi.spyOn(CloudRecordStore.prototype, killedIn).mockImplementation(never);
  const first = await boot(true);
  await postLog(first, hayabusaExport(0, RECORDS), FILE);
  await pollFor("the crashed import's ledger write", async () => (kill.mock.calls.length ? true : null));
  kill.mockRestore(); // the hung write stays hung: that process is gone
}

describe("start-up rollback of an import whose record ledger never committed (#3778)", () => {
  it("releases the sign-ins of an import that stopped before its merge (#4063)", async () => {
    await boot(true);
    const signIns = new AuthObservationStore(new CaseStore(root));
    const seen = {
      timestamp: "2026-06-10T10:00:00Z",
      account: "user-a@example.com",
      sourceIp: "203.0.113.7",
      hostOrTenant: "tenant-a",
      outcome: "failed" as const,
      locator: "record:0",
      importer: "m365",
      importBatch: "m1",
    };
    await signIns.append("c1", [seen], { batch: "signin:m1:dead", label: "gone.json", pending: true });
    await (await boot()).regrade();
    expect((await signIns.queryPage("c1", {})).observations).toEqual([]);
  });

  it("removes its rows, tells the analyst, and the same file imported again is counted once", async () => {
    await crashedImport("commit");

    const restarted = await boot();
    await restarted.regrade();
    expect(await hayabusaCount(restarted)).toBe(0);
    expect(warn.mock.calls.some(([m]: unknown[]) => /interrupted by a restart/.test(String(m)))).toBe(true);
    const lines = await restarted.activity.load("c1", { category: "import" });
    expect(lines.some((l) => /interrupted by a restart/.test(l.detail) && l.detail.includes(FILE))).toBe(
      true,
    );

    // The same records under a new name: the note poll must not match the crashed import's note.
    await importLog(restarted, hayabusaExport(0, RECORDS), `re-${FILE}`);
    expect(await hayabusaCount(restarted)).toBe(RECORDS); // not 2 × RECORDS

    const again = await importLog(restarted, hayabusaExport(0, RECORDS), `again-${FILE}`);
    expect(again).toContain(`${RECORDS} duplicate record(s) skipped`); // the ledger holds them now
    expect(await hayabusaCount(restarted)).toBe(RECORDS);
  });

  it("removes the rows of an import whose ledger committed but whose record relation never did (#3803)", async () => {
    // A ledger above 5,000 identities commits chunk by chunk, each in its own transaction, and the
    // record relation is written after the last one: no member row means the ledger may be partial.
    await crashedImport("recordMembers");

    const restarted = await boot();
    await restarted.regrade();
    expect(await hayabusaCount(restarted)).toBe(0);
    expect(warn.mock.calls.some(([m]: unknown[]) => /interrupted by a restart/.test(String(m)))).toBe(true);

    // The crashed import's ledger rows were forgotten with its rows: the re-import adds them once.
    await importLog(restarted, hayabusaExport(0, RECORDS), `again-${FILE}`);
    expect(await hayabusaCount(restarted)).toBe(RECORDS); // not 0, not 2 × RECORDS
  });

  it("counts a resumed import's rows once when the same export is imported again (#4091)", async () => {
    await crashedImport("recordMembers");

    const restarted = await boot();
    await restarted.regrade();
    const [job] = restarted.jobManager.list("c1");
    expect((await request(restarted.app).post(`/api/jobs/${job.id}/resume`)).status).toBe(202);
    await pollFor("the resumed import", async () =>
      restarted.jobManager.get(job.id)?.status === "succeeded" ? true : null,
    );
    expect(await hayabusaCount(restarted)).toBe(RECORDS);

    await importLog(restarted, hayabusaExport(0, RECORDS), `again-${FILE}`);
    expect(await hayabusaCount(restarted)).toBe(RECORDS); // not 2 × RECORDS
  });

  it("holds an import that arrives while the start-up rollback has not reached its case (#3803)", async () => {
    await crashedImport("commit");

    const restarted = await boot();
    let listed!: () => void;
    const gate = new Promise<void>((resolve) => (listed = resolve));
    const list = CaseStore.prototype.listCases;
    vi.spyOn(CaseStore.prototype, "listCases").mockImplementation(async function (this: CaseStore) {
      await gate;
      return list.call(this);
    });
    const regrade = restarted.regrade();
    // The re-import (a drop-folder sweep, a button) arrives before the rollback reached the case. Its
    // leftover sweep would stamp the crashed rows, so the rollback would keep them: every row twice.
    const reimport = importLog(restarted, hayabusaExport(0, RECORDS), `re-${FILE}`);
    await new Promise((r) => setTimeout(r, 100));
    listed();
    await regrade;
    await reimport;
    expect(await hayabusaCount(restarted)).toBe(RECORDS); // not 2 × RECORDS
  });

  it("keeps the rows when the ledger cannot be read (fails closed)", async () => {
    await crashedImport("commit");

    const restarted = await boot();
    vi.spyOn(CloudRecordStore.prototype, "committedBatches").mockRejectedValue(new Error("SQLITE_BUSY"));
    await restarted.regrade();
    expect(await hayabusaCount(restarted)).toBe(RECORDS);
  });
});

describe("ledgerBatchOfGroup (#3778)", () => {
  const hex = "0123456789abcdef01234567";
  it.each([
    [`log-hayabusa.7:${hex}`, "7"],
    [`log-chainsaw.7:${hex}`, "7"],
    [`log-wz12:${hex}`, "wz12"],
    [`7:${hex}`, "7"], // a cloud importer's group
  ])("%s → batch %s", (group, batch) => {
    expect(ledgerBatchOfGroup(group)).toBe(batch);
  });

  it.each([undefined, "", "log-7", `log-7:${hex.slice(1)}`, `log-7:${hex.toUpperCase()}`])(
    "%s is not a ledger group",
    (group) => {
      expect(ledgerBatchOfGroup(group)).toBeUndefined();
    },
  );
});

describe("rollBackInterruptedImports: only the rows of an import whose ledger never committed (#3778)", () => {
  const hex = "0123456789abcdef01234567";
  const row = (id: string, extra: Partial<ForensicEvent>): ForensicEvent => ({
    id,
    timestamp: "2026-03-01T10:00:00Z",
    description: `row ${id}`,
    severity: "Low",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: ["0005_hayabusa.jsonl"],
    gradePending: true,
    ...extra,
  });

  it("keeps folded, committed, stamped, streamed, ungrouped, held and unmarked rows", async () => {
    const cases = new CaseStore(root);
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    const stateStore = new StateStore(cases);
    const records = new CloudRecordStore(cases);
    await records.commit(
      "c1",
      [{ key: "k6", payloadHash: "h6", hashIdentified: false }],
      ["new"],
      "6",
      "0006_x.jsonl",
    );
    await records.recordMembers("c1", [{ group: `log-6:${hex}`, ref: "k6", payloadHash: "h6" }]);
    // #3803: a ledger that committed its first chunk and never wrote its record relation.
    await records.commit(
      "c1",
      [{ key: "k8", payloadHash: "h8", hashIdentified: false }],
      ["new"],
      "8",
      "0008_y.jsonl",
    );
    // A streamed cloud import commits under "<idPrefix>.<random>" (cloudStreamImport.ts).
    await records.commit(
      "c1",
      [{ key: "k9", payloadHash: "h9", hashIdentified: false }],
      ["new"],
      "9.abcd1234",
      "0009_ct.json",
    );
    const lostGroup = { group: `log-hayabusa.5:${hex}`, count: 1, refs: [] };
    const state = await stateStore.load("c1");
    await stateStore.save({
      ...state,
      forensicTimeline: [
        row("lost", { sourceRecords: lostGroup }),
        row("folded", {
          sourceRecords: lostGroup,
          sourceScreenshots: ["0002_chainsaw.json", "0005_hayabusa.jsonl"],
        }),
        row("committed", { sourceRecords: { group: `log-6:${hex}`, count: 1, refs: [] } }),
        row("partial", {
          sourceRecords: { group: `log-8:${hex}`, count: 1, refs: [] },
          sourceScreenshots: ["0008_y.jsonl"],
        }),
        row("ungrouped", {}),
        row("held", { sourceRecords: lostGroup, gradePending: "held" }),
        row("stamped", { sourceRecords: lostGroup, importBatchId: "b-settled" }),
        row("streamed", {
          sourceRecords: { group: `9:${hex}`, count: 1, refs: [] },
          sourceScreenshots: ["0009_ct.json"],
        }),
        row("unmarked", {
          sourceRecords: { group: `log-7:${hex}`, count: 1, refs: [] },
          gradePending: undefined,
        }),
      ],
    });

    const lost = await rollBackInterruptedImports({ stateStore, cloudRecordStore: records }, "c1");
    expect(lost).toEqual([
      { batch: "5", label: "0005_hayabusa.jsonl", rows: 1 },
      { batch: "8", label: "0008_y.jsonl", rows: 1 },
    ]);
    // The partial ledger is forgotten, so importing the file again sees its record as new (#3803).
    const again = await records.classify("c1", [{ key: "k8", payloadHash: "h8", hashIdentified: false }]);
    expect(again.verdicts).toEqual(["new"]);
    const kept = await records.classify("c1", [{ key: "k6", payloadHash: "h6", hashIdentified: false }]);
    expect(kept.verdicts).toEqual(["duplicate"]);
    expect((await stateStore.load("c1")).forensicTimeline.map((e) => e.id).sort()).toEqual([
      "committed",
      "folded",
      "held",
      "stamped",
      "streamed",
      "ungrouped",
      "unmarked",
    ]);
  });

  it("does nothing without a record store", async () => {
    const cases = new CaseStore(root);
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    const stateStore = new StateStore(cases);
    const state = await stateStore.load("c1");
    const group = { group: `log-5:${hex}`, count: 1, refs: [] };
    await stateStore.save({ ...state, forensicTimeline: [row("lost", { sourceRecords: group })] });
    expect(await rollBackInterruptedImports({ stateStore }, "c1")).toEqual([]);
    expect((await stateStore.load("c1")).forensicTimeline).toHaveLength(1);
  });
});
