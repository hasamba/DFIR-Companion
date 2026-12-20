import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { beforeEach, describe, expect, it } from "vitest";
import type { ActivityLogStore, NewActivityEntry } from "../../../src/analysis/activityLog.js";
import { WatsonChatStore } from "../../../src/analysis/ai/watson/chatStore.js";
import {
  applyWatsonProposal,
  WatsonProposalConflict,
  WatsonProposalStateError,
  type WriterDeps,
} from "../../../src/analysis/ai/watson/proposals.js";
import type {
  WatsonFindingReviewProposal,
  WatsonNextStepProposal,
  WatsonProposal,
  WatsonQuestionProposal,
  WatsonReportTextProposal,
} from "../../../src/analysis/ai/watson/types.js";
import { findingReviewWriter } from "../../../src/analysis/ai/watson/writers/findingReviewWriter.js";
import { nextStepWriter } from "../../../src/analysis/ai/watson/writers/nextStepWriter.js";
import { questionWriter } from "../../../src/analysis/ai/watson/writers/questionWriter.js";
import { reportTextWriter } from "../../../src/analysis/ai/watson/writers/reportTextWriter.js";
import { StateLock } from "../../../src/analysis/stateLock.js";
import { StateStore } from "../../../src/analysis/stateStore.js";
import {
  emptyState,
  type Finding,
  type InvestigationQuestion,
  type InvestigationState,
  type NextStep,
} from "../../../src/analysis/stateTypes.js";
import { ReportMetaStore } from "../../../src/reports/reportMeta.js";
import { CaseStore } from "../../../src/storage/caseStore.js";

// #3939: a Watson apply writes the case, then marks the proposal applied in a separate write. A hard
// stop between the two leaves the change in the case and the proposal pending. Applying it again
// completes it (marked applied, one activity row) when the case holds exactly what this proposal
// wrote; a different change in its place is still refused.

const CASE = "c1";
const TURN = "t1";

let cases: CaseStore;
let stateStore: StateStore;
let chatStore: WatsonChatStore;
let entries: NewActivityEntry[];
let outOfDate: number;
let deps: WriterDeps;

beforeEach(async () => {
  cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-watson-stop-")));
  await cases.createCase({ caseId: CASE, name: "n", investigator: "i", aiProvider: null });
  stateStore = new StateStore(cases);
  chatStore = new WatsonChatStore(cases);
  entries = [];
  outOfDate = 0;
  const activity = {
    add: async (_c: string, e: NewActivityEntry) => {
      entries.push(e);
      return { ...e, id: "a", at: "t", actor: e.actor ?? "x" };
    },
  } as unknown as ActivityLogStore;
  deps = {
    stateStore,
    stateLock: new StateLock(),
    chatStore,
    activity,
    cases,
    reportText: new ReportMetaStore(cases),
    markConclusionsOutOfDate: async () => {
      outOfDate++;
    },
  };
});

async function seed(state: Partial<InvestigationState>, proposals: WatsonProposal[]): Promise<void> {
  await stateStore.save({ ...emptyState(CASE), ...state });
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

const statusOf = async (id: string) =>
  (await chatStore.load(CASE)).proposals.find((p) => p.id === id)?.status;

/** Re-apply after the stop: applied once, one activity row; undo works; a third apply is refused. */
async function expectCompletes(id: string): Promise<void> {
  await applyWatsonProposal(deps, CASE, id, "apply", "ana");
  expect(await statusOf(id)).toBe("applied");
  expect(entries.filter((e) => e.action === "watson.apply")).toHaveLength(1);
  await expect(applyWatsonProposal(deps, CASE, id, "apply", "ana")).rejects.toBeInstanceOf(
    WatsonProposalStateError,
  );
  await applyWatsonProposal(deps, CASE, id, "undo", "ana");
  expect(await statusOf(id)).toBe("undone");
}

/** A different change in the proposal's place: refused, still pending, no activity, case untouched. */
async function expectRefused(id: string): Promise<void> {
  const before = await stateStore.load(CASE);
  await expect(applyWatsonProposal(deps, CASE, id, "apply", "ana")).rejects.toBeInstanceOf(
    WatsonProposalConflict,
  );
  expect(await statusOf(id)).toBe("pending");
  expect(entries).toEqual([]);
  expect(await stateStore.load(CASE)).toEqual(before);
}

describe("next step: re-apply after a stop between the write and the mark", () => {
  const step: NextStep = {
    id: "ns-watson-1",
    priority: "high",
    action: "Pull Security.evtx 4624 on WS-FAKE01",
    rationale: "Confirms the logon",
    pointer: "WS-FAKE01",
    author: "watson",
  };
  const p: WatsonNextStepProposal = {
    id: "wp-ns",
    turnId: TURN,
    kind: "next_step_new",
    targetId: step.id,
    after: step,
    status: "pending",
  };

  it("completes the proposal when its exact step is already in the case", async () => {
    await seed({}, [p]);
    await nextStepWriter.apply(deps, CASE, p); // the case write landed; the chat mark did not
    outOfDate = 0;
    await expectCompletes(p.id);
    expect(outOfDate).toBeGreaterThan(0);
    const steps = (await stateStore.load(CASE)).nextSteps;
    expect(steps.filter((s) => s.id === step.id)).toHaveLength(0); // the undo removed it
  });

  it("leaves the step in the case exactly once after completing", async () => {
    await seed({}, [p]);
    await nextStepWriter.apply(deps, CASE, p);
    await applyWatsonProposal(deps, CASE, p.id, "apply", "ana");
    expect((await stateStore.load(CASE)).nextSteps.filter((s) => s.id === step.id)).toHaveLength(1);
  });

  it("still refuses when a different step holds that id", async () => {
    await seed({ nextSteps: [{ ...step, action: "Something else entirely" }] }, [p]);
    await expectRefused(p.id);
  });

  it("still refuses when the step there is not Watson's", async () => {
    const { author: _a, ...analysts } = step;
    await seed({ nextSteps: [analysts] }, [p]);
    await expectRefused(p.id);
  });
});

describe("key question: re-apply after a stop between the write and the mark", () => {
  const original: InvestigationQuestion = {
    id: "q1",
    question: "What was the initial access vector?",
    status: "unknown",
    answer: "",
    pointer: "collect the mail logs",
  };
  const answered: InvestigationQuestion = {
    ...original,
    status: "answered",
    answer: "A phishing mail from mailer.example.com",
    pointer: "row 12 of the pasted mail log",
  };
  const update: WatsonQuestionProposal = {
    id: "wp-qu",
    turnId: TURN,
    kind: "question_update",
    questionId: "q1",
    before: original,
    after: answered,
    status: "pending",
  };
  const fresh: WatsonQuestionProposal = {
    id: "wp-qn",
    turnId: TURN,
    kind: "question_new",
    questionId: "wq-1",
    after: {
      id: "wq-1",
      question: "Did they reach the file server?",
      status: "unknown",
      answer: "",
      pointer: "p",
    },
    status: "pending",
  };

  it("completes a question update whose answer is already written", async () => {
    await seed({ keyQuestions: [original] }, [update]);
    await questionWriter.apply(deps, CASE, update);
    await expectCompletes(update.id);
    expect((await stateStore.load(CASE)).keyQuestions).toEqual([original]);
  });

  it("completes an update of a question Watson added earlier", async () => {
    const added = { ...fresh, status: "applied" as const };
    const own: InvestigationQuestion = { ...fresh.after, pinned: true, author: "watson" };
    const change: WatsonQuestionProposal = {
      ...fresh,
      id: "wp-qn-2",
      kind: "question_update",
      before: own,
      after: { ...own, status: "answered", answer: "Yes, over SMB", pointer: "row 4" },
    };
    await seed({ keyQuestions: [own] }, [added, change]);
    await questionWriter.apply(deps, CASE, change);
    await expectCompletes(change.id);
    expect((await stateStore.load(CASE)).keyQuestions).toEqual([own]);
  });

  it("completes a new question already in the case", async () => {
    await seed({}, [fresh]);
    await questionWriter.apply(deps, CASE, fresh);
    await expectCompletes(fresh.id);
    expect((await stateStore.load(CASE)).keyQuestions).toEqual([]);
  });

  it("still refuses when the question holds a different answer", async () => {
    await seed({ keyQuestions: [{ ...answered, answer: "Via VPN", author: "watson", pinned: true }] }, [
      update,
    ]);
    await expectRefused(update.id);
  });

  it("still refuses when the same answer is there but not Watson's", async () => {
    await seed({ keyQuestions: [answered] }, [update]);
    await expectRefused(update.id);
  });

  it("still refuses when another applied proposal wrote that same answer", async () => {
    const other: WatsonQuestionProposal = { ...update, id: "wp-qu-2", status: "applied" };
    await seed({ keyQuestions: [original] }, [other, update]);
    await questionWriter.apply(deps, CASE, other);
    await expectRefused(update.id);
  });
});

describe("report text: re-apply after a stop between the write and the mark", () => {
  const p: WatsonReportTextProposal = {
    id: "wp-r",
    turnId: TURN,
    kind: "report_text",
    targetId: "conclusions",
    field: "conclusions",
    before: "",
    after: "The phishing mail led to encoded PowerShell on WS-FAKE01.",
    status: "pending",
  };

  it("completes when the field holds this proposal's text and mark", async () => {
    await seed({}, [p]);
    await reportTextWriter.apply(deps, CASE, p);
    await expectCompletes(p.id);
    expect((await deps.reportText!.load(CASE)).conclusions).toBe("");
  });

  it("still refuses when the field holds the same text with another proposal's mark", async () => {
    await seed({}, [p]);
    await reportTextWriter.apply(deps, CASE, { ...p, id: "wp-other" });
    const before = await deps.reportText!.load(CASE);
    await expect(applyWatsonProposal(deps, CASE, p.id, "apply", "ana")).rejects.toBeInstanceOf(
      WatsonProposalConflict,
    );
    expect(await statusOf(p.id)).toBe("pending");
    expect(entries).toEqual([]);
    expect(await deps.reportText!.load(CASE)).toEqual(before);
  });
});

describe("finding review: re-apply after a stop between the write and the mark", () => {
  const f: Finding = {
    id: "f-model-1",
    severity: "Medium",
    title: "Defender exclusion added on WS-FAKE01",
    description: "A registry write added a Defender exclusion.",
    relatedIocs: [],
    sourceScreenshots: [],
    mitreTechniques: [],
    relatedEventIds: [],
    firstSeen: "2026-03-01T08:00:00Z",
    lastUpdated: "2026-03-01T08:00:00Z",
    status: "open",
  };
  const p: WatsonFindingReviewProposal = {
    id: "wp-rv",
    turnId: TURN,
    kind: "finding_review",
    targetId: f.id,
    action: "dismiss",
    why: "The writer is Defender's own engine.",
    eventIds: [],
    before: f,
    status: "pending",
  };

  it("completes when this proposal's verdict is already in the case", async () => {
    await seed({ findings: [f] }, [p]);
    await findingReviewWriter.apply(deps, CASE, p, "ana");
    await expectCompletes(p.id);
    const after = await stateStore.load(CASE);
    expect(after.watsonFindingVerdicts ?? []).toEqual([]);
    expect(after.findings[0]?.watsonReview).toBeUndefined();
  });

  it("completes on its verdict alone when a re-synthesis dropped the finding's mark", async () => {
    await seed({ findings: [f] }, [p]);
    await findingReviewWriter.apply(deps, CASE, p, "ana");
    const cur = await stateStore.loadOverview(CASE);
    await stateStore.saveOverview({ ...cur, findings: [{ ...f, id: "f-model-2" }] });
    await expectCompletes(p.id);
    expect((await stateStore.load(CASE)).watsonFindingVerdicts ?? []).toEqual([]);
  });

  it("still refuses when another proposal's verdict is on the finding", async () => {
    await seed({ findings: [f] }, [p]);
    await findingReviewWriter.apply(deps, CASE, { ...p, id: "wp-other" }, "ana");
    await expectRefused(p.id);
  });
});
