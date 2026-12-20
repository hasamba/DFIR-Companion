import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { beforeEach, describe, expect, it } from "vitest";
import { ActivityLogStore, type NewActivityEntry } from "../../../src/analysis/activityLog.js";
import { WatsonChatStore } from "../../../src/analysis/ai/watson/chatStore.js";
import {
  noteTelegramDecision,
  restoreDecisionRecords,
  telegramDecisionText,
} from "../../../src/analysis/ai/watson/decisionRestore.js";
import { applyWatsonProposal, type WriterDeps } from "../../../src/analysis/ai/watson/proposals.js";
import type { WatsonNextStepProposal, WatsonProposal } from "../../../src/analysis/ai/watson/types.js";
import { StateLock } from "../../../src/analysis/stateLock.js";
import { StateStore } from "../../../src/analysis/stateStore.js";
import { emptyState, type NextStep } from "../../../src/analysis/stateTypes.js";
import { ReportMetaStore } from "../../../src/reports/reportMeta.js";
import { CaseStore } from "../../../src/storage/caseStore.js";

// #3945: deciding a proposal saves its status, then writes its activity record in a separate step
// (and, from Telegram, a chat note after that). A hard stop between them left the decision with no
// record. The decision now saves a marker with its status; startup writes what the stop lost, once.

const CASE = "c1";
const TURN = "t1";
const NEXT_BOOT = "next-process";

let cases: CaseStore;
let chatStore: WatsonChatStore;
let log: ActivityLogStore;
let killActivity: boolean;
let deps: WriterDeps;

beforeEach(async () => {
  cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-watson-record-")));
  await cases.createCase({ caseId: CASE, name: "n", investigator: "i", aiProvider: null });
  chatStore = new WatsonChatStore(cases);
  log = new ActivityLogStore(cases);
  killActivity = false;
  // The "hard stop": the activity write never happens (the process died before it).
  const activity = {
    add: (caseId: string, e: NewActivityEntry) => {
      if (killActivity) return Promise.reject(new Error("process stopped"));
      return log.add(caseId, e);
    },
    load: (caseId: string) => log.load(caseId),
  } as unknown as ActivityLogStore;
  const stateStore = new StateStore(cases);
  await stateStore.save(emptyState(CASE));
  deps = {
    stateStore,
    stateLock: new StateLock(),
    chatStore,
    activity,
    cases,
    reportText: new ReportMetaStore(cases),
    markConclusionsOutOfDate: async () => {},
  };
});

const step = (n: number): NextStep => ({
  id: `ns-watson-${n}`,
  priority: "high",
  action: `Pull Security.evtx 4624 on WS-FAKE0${n}`,
  rationale: "Confirms the logon",
  pointer: `WS-FAKE0${n}`,
  author: "watson",
});

const proposal = (n: number): WatsonNextStepProposal => ({
  id: `wp-${n}`,
  turnId: TURN,
  kind: "next_step_new",
  targetId: step(n).id,
  after: step(n),
  status: "pending",
});

async function seed(proposals: WatsonProposal[]): Promise<void> {
  const turns = [
    {
      id: TURN,
      at: "2026-03-01T09:00:00Z",
      role: "watson" as const,
      text: "t",
      proposalIds: proposals.map((p) => p.id),
    },
  ];
  await chatStore.update(CASE, (c) => ({ ...c, turns, proposals }));
}

const restore = (boot = NEXT_BOOT) => restoreDecisionRecords({ chatStore, activity: log }, CASE, boot);
const rows = async (action: string) => (await log.load(CASE)).filter((e) => e.action === action);
const stored = async (id: string) => (await chatStore.load(CASE)).proposals.find((p) => p.id === id);

/** Decide, with the activity write lost to a stop. The status is saved, no record. */
async function decideThenStop(id: string, action: "apply" | "reject" | "undo", telegram = false) {
  killActivity = true;
  await applyWatsonProposal(deps, CASE, id, action, "ana", {
    ...(telegram ? { telegramNote: true, detailSuffix: " (Telegram user 1, chat 2)" } : {}),
  }).catch(() => undefined);
  killActivity = false;
}

describe("a decision's activity record lost to a hard stop (#3945)", () => {
  it("Apply from the dashboard: the restart writes exactly one record, marked restored", async () => {
    await seed([proposal(1)]);
    await decideThenStop("wp-1", "apply");
    expect((await stored("wp-1"))?.status).toBe("applied");
    expect(await rows("watson.apply")).toHaveLength(0);

    expect(await restore()).toEqual({ records: 1, notes: 0 });
    const [row] = await rows("watson.apply");
    expect(row?.actor).toBe("ana");
    expect(row?.targetId).toBe("ns-watson-1");
    expect(row?.detail).toMatch(/^Applied Watson's next step: Pull Security\.evtx 4624 on WS-FAKE01/);
    expect(row?.detail).toMatch(/restored after a restart/);
    expect((await stored("wp-1"))?.pendingRecord).toBeUndefined();

    // A second restart adds nothing.
    expect(await restore("third-process")).toEqual({ records: 0, notes: 0 });
    expect(await rows("watson.apply")).toHaveLength(1);
  });

  it("Reject from the dashboard: the restart writes exactly one record", async () => {
    await seed([proposal(1)]);
    await decideThenStop("wp-1", "reject");
    expect((await stored("wp-1"))?.status).toBe("rejected");
    expect(await restore()).toEqual({ records: 1, notes: 0 });
    expect(await rows("watson.reject")).toHaveLength(1);
    expect(await restore("third-process")).toEqual({ records: 0, notes: 0 });
    expect(await rows("watson.reject")).toHaveLength(1);
  });

  it("Undo has the same split and is restored the same way", async () => {
    await seed([proposal(1)]);
    await applyWatsonProposal(deps, CASE, "wp-1", "apply", "ana");
    await decideThenStop("wp-1", "undo");
    expect((await stored("wp-1"))?.status).toBe("undone");
    expect(await restore()).toEqual({ records: 1, notes: 0 });
    expect(await rows("watson.apply")).toHaveLength(1);
    expect(await rows("watson.undo")).toHaveLength(1);
  });

  it("a decision whose record was written leaves nothing to restore", async () => {
    await seed([proposal(1), proposal(2)]);
    await applyWatsonProposal(deps, CASE, "wp-1", "apply", "ana");
    await applyWatsonProposal(deps, CASE, "wp-2", "reject", "ana");
    expect((await stored("wp-1"))?.pendingRecord).toBeUndefined();
    expect(await restore()).toEqual({ records: 0, notes: 0 });
    expect(await rows("watson.apply")).toHaveLength(1);
    expect(await rows("watson.reject")).toHaveLength(1);
  });

  it("a stop after the record but before the marker is cleared: no second record", async () => {
    await seed([proposal(1)]);
    // The marker survives, but the record is already in the log.
    await chatStore.update(CASE, (c) => ({
      ...c,
      proposals: c.proposals.map((p) => ({
        ...p,
        status: "applied" as const,
        pendingRecord: {
          action: "apply" as const,
          detail: "Applied Watson's next step: Pull Security.evtx 4624 on WS-FAKE01",
          targetType: "next_step",
          targetId: "ns-watson-1",
          actor: "ana",
          at: "2026-03-01T09:30:00.000Z",
          boot: "old-process",
        },
      })),
    }));
    await log.add(CASE, {
      actor: "ana",
      category: "ai",
      action: "watson.apply",
      detail: "Applied Watson's next step: Pull Security.evtx 4624 on WS-FAKE01",
      targetType: "next_step",
      targetId: "ns-watson-1",
    });
    expect(await restore()).toEqual({ records: 0, notes: 0 });
    expect(await rows("watson.apply")).toHaveLength(1);
    expect((await stored("wp-1"))?.pendingRecord).toBeUndefined();
  });

  it("a decision this process is still making is left alone (no double record)", async () => {
    await seed([proposal(1)]);
    await decideThenStop("wp-1", "apply");
    // Same process (its own boot): the live path still owns the record.
    expect(await restore((await stored("wp-1"))?.pendingRecord?.boot)).toEqual({ records: 0, notes: 0 });
    expect(await rows("watson.apply")).toHaveLength(0);
  });

  it("several decisions lost in one case are each restored once", async () => {
    await seed([proposal(1), proposal(2), proposal(3)]);
    await decideThenStop("wp-1", "apply");
    await decideThenStop("wp-2", "reject");
    await applyWatsonProposal(deps, CASE, "wp-3", "apply", "ana");
    expect(await restore()).toEqual({ records: 2, notes: 0 });
    expect(await rows("watson.apply")).toHaveLength(2);
    expect(await rows("watson.reject")).toHaveLength(1);
  });
});

describe("a Telegram decision's chat note lost to a hard stop (#3945)", () => {
  const notes = async () => (await chatStore.load(CASE)).turns.filter((t) => t.role === "system");

  it("record and note both lost: the restart writes one of each", async () => {
    await seed([proposal(1)]);
    await decideThenStop("wp-1", "reject", true);
    expect(await restore()).toEqual({ records: 1, notes: 1 });
    const [row] = await rows("watson.reject");
    expect(row?.detail).toMatch(/\(Telegram user 1, chat 2\)/);
    const [note] = await notes();
    expect(note?.text).toBe(telegramDecisionText("reject", (await stored("wp-1")) as WatsonProposal));
    expect(note?.actor).toBe("ana");
    expect(await restore("third-process")).toEqual({ records: 0, notes: 0 });
    expect(await notes()).toHaveLength(1);
  });

  it("record written, note lost: only the note is written", async () => {
    await seed([proposal(1)]);
    await applyWatsonProposal(deps, CASE, "wp-1", "apply", "ana", { telegramNote: true });
    expect(await rows("watson.apply")).toHaveLength(1);
    expect(await restore()).toEqual({ records: 0, notes: 1 });
    expect(await notes()).toHaveLength(1);
    expect(await rows("watson.apply")).toHaveLength(1);
  });

  it("note written by the live path: nothing is added", async () => {
    await seed([proposal(1)]);
    const { chat } = await applyWatsonProposal(deps, CASE, "wp-1", "apply", "ana", { telegramNote: true });
    const decided = chat.proposals.find((p) => p.id === "wp-1") as WatsonProposal;
    await noteTelegramDecision(chatStore, CASE, "apply", decided, "ana");
    expect((await stored("wp-1"))?.pendingNote).toBeUndefined();
    expect(await restore()).toEqual({ records: 0, notes: 0 });
    expect(await notes()).toHaveLength(1);
  });

  it("a dashboard decision never gets a Telegram note", async () => {
    await seed([proposal(1)]);
    await decideThenStop("wp-1", "apply");
    await restore();
    expect(await notes()).toHaveLength(0);
  });
});
