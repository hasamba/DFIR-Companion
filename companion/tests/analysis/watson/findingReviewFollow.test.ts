import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { beforeEach, describe, expect, it } from "vitest";
import { ActivityLogStore } from "../../../src/analysis/activityLog.js";
import { WatsonChatStore } from "../../../src/analysis/ai/watson/chatStore.js";
import { applyWatsonProposal, type WriterDeps } from "../../../src/analysis/ai/watson/proposals.js";
import type { WatsonFindingReviewProposal } from "../../../src/analysis/ai/watson/types.js";
import { followOf } from "../../../src/analysis/autoFindingFollow.js";
import { StateLock } from "../../../src/analysis/stateLock.js";
import { StateStore } from "../../../src/analysis/stateStore.js";
import {
  emptyState,
  type Finding,
  type ForensicEvent,
  type InvestigationState,
  type Severity,
} from "../../../src/analysis/stateTypes.js";
import { CaseStore } from "../../../src/storage/caseStore.js";

// #3832: a Watson dismissal or demotion of an AI finding, and its undo, move the open High auto
// findings that AI finding covers at once (the #3826 follow pass), without a new synthesis.
// Synthetic values only.

const CASE = "c1";
const AI = "f-model-1";

const ev = (id: string, links: string[]): ForensicEvent => ({
  id,
  timestamp: "2026-03-01T08:05:00Z",
  description: `Setup service wrote a value on WS-FAKE01 (${id})`,
  severity: "High",
  mitreTechniques: [],
  relatedFindingIds: links,
  sourceScreenshots: [],
});

const finding = (id: string, severity: Severity, over: Partial<Finding> = {}): Finding => ({
  id,
  severity,
  title: "Setup activity on WS-FAKE01",
  description: "Rows written during setup.",
  relatedIocs: [],
  sourceScreenshots: [],
  mitreTechniques: [],
  firstSeen: "2026-03-01T08:00:00Z",
  lastUpdated: "2026-03-01T08:00:00Z",
  status: "open",
  ...over,
});

const review = (before: Finding, over: Partial<WatsonFindingReviewProposal> = {}) =>
  ({
    id: "wp-r1",
    turnId: "wt-round",
    kind: "finding_review",
    targetId: before.id,
    action: "dismiss",
    why: "e1 shows the writer is the setup service.",
    eventIds: ["e1"],
    before,
    status: "pending",
    ...over,
  }) as WatsonFindingReviewProposal;

let cases: CaseStore;
let stateStore: StateStore;
let chatStore: WatsonChatStore;
let activity: ActivityLogStore;

const deps = (): WriterDeps => ({
  stateStore,
  stateLock: new StateLock(),
  chatStore,
  activity,
  markConclusionsOutOfDate: async () => {},
});

async function seed(p: WatsonFindingReviewProposal, ai: Finding): Promise<void> {
  const state: InvestigationState = {
    ...emptyState(CASE),
    // e1 and e2 are cited by the AI finding; e3 only by its own auto finding.
    forensicTimeline: [ev("e1", [AI, "f-auto-e1"]), ev("e2", [AI, "f-auto-e2"]), ev("e3", ["f-auto-e3"])],
    findings: [ai, finding("f-auto-e1", "High"), finding("f-auto-e2", "High"), finding("f-auto-e3", "High")],
  };
  await stateStore.save(state);
  const turns = [
    { id: p.turnId, at: "2026-03-01T09:00:00Z", role: "watson" as const, text: "t", proposalIds: [p.id] },
  ];
  await chatStore.update(CASE, (c) => ({ ...c, turns, proposals: [p] }));
}

const byId = (s: InvestigationState, id: string): Finding => s.findings.find((f) => f.id === id)!;

beforeEach(async () => {
  cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-watson-follow-")));
  await cases.createCase({ caseId: CASE, name: "n", investigator: "i", aiProvider: null });
  stateStore = new StateStore(cases);
  chatStore = new WatsonChatStore(cases);
  activity = new ActivityLogStore(cases);
});

describe("auto findings follow a Watson finding review", () => {
  it("a dismissal dismisses the covered auto findings with a note; undo restores them", async () => {
    const ai = finding(AI, "Medium");
    await seed(review(ai), ai);
    await applyWatsonProposal(deps(), CASE, "wp-r1", "apply", "Dana Analyst");
    let st = await stateStore.load(CASE);
    expect(byId(st, "f-auto-e1")).toMatchObject({ status: "dismissed" });
    expect(byId(st, "f-auto-e1").description).toContain(`Follows AI finding ${AI}`);
    expect(byId(st, "f-auto-e2").status).toBe("dismissed");
    // A row outside the AI finding's citations keeps its auto finding open.
    expect(byId(st, "f-auto-e3")).toMatchObject({ status: "open", severity: "High" });
    expect(followOf(byId(st, "f-auto-e3"))).toBeUndefined();
    // The stored forensic rows are untouched.
    expect(st.forensicTimeline.map((e) => e.id)).toEqual(["e1", "e2", "e3"]);
    expect(st.forensicTimeline[0].relatedFindingIds).toEqual([AI, "f-auto-e1"]);

    await applyWatsonProposal(deps(), CASE, "wp-r1", "undo", "Dana Analyst");
    st = await stateStore.load(CASE);
    expect(byId(st, "f-auto-e1")).toMatchObject({ status: "open", severity: "High" });
    expect(byId(st, "f-auto-e1").description).toBe("Rows written during setup.");
    expect(byId(st, "f-auto-e2").status).toBe("open");
    expect(st.forensicTimeline).toHaveLength(3);
  });

  it("a live, unlinked row the AI finding cites is not read as a dead alias of a linked row", async () => {
    // e9 is a live forensic row with no finding links. A stale alias points e9 at e3. The AI finding
    // cites e9 directly, so it does NOT cover e3, and e3's auto finding must stay open and High.
    const ai = finding(AI, "Medium", { relatedEventIds: ["e9"] });
    const p = review(ai);
    const state: InvestigationState = {
      ...emptyState(CASE),
      forensicTimeline: [
        ev("e1", [AI, "f-auto-e1"]),
        ev("e2", [AI, "f-auto-e2"]),
        ev("e3", ["f-auto-e3"]),
        ev("e9", []),
      ],
      findings: [
        ai,
        finding("f-auto-e1", "High"),
        finding("f-auto-e2", "High"),
        finding("f-auto-e3", "High"),
      ],
      eventAliases: { e9: "e3" },
    };
    await stateStore.save(state);
    const turns = [
      { id: p.turnId, at: "2026-03-01T09:00:00Z", role: "watson" as const, text: "t", proposalIds: [p.id] },
    ];
    await chatStore.update(CASE, (c) => ({ ...c, turns, proposals: [p] }));
    await applyWatsonProposal(deps(), CASE, "wp-r1", "apply", "Dana Analyst");
    const st = await stateStore.load(CASE);
    expect(byId(st, "f-auto-e1").status).toBe("dismissed");
    expect(byId(st, "f-auto-e3")).toMatchObject({ status: "open", severity: "High" });
  });

  it("a demotion to Low lowers the covered auto findings; undo puts them back", async () => {
    const ai = finding(AI, "High");
    await seed(review(ai, { action: "demote", severity: "Low" }), ai);
    await applyWatsonProposal(deps(), CASE, "wp-r1", "apply", "Dana Analyst");
    let st = await stateStore.load(CASE);
    expect(byId(st, "f-auto-e1")).toMatchObject({ status: "open", severity: "Low" });
    expect(byId(st, "f-auto-e3").severity).toBe("High");
    await applyWatsonProposal(deps(), CASE, "wp-r1", "undo", "Dana Analyst");
    st = await stateStore.load(CASE);
    expect(byId(st, "f-auto-e1").severity).toBe("High");
    expect(followOf(byId(st, "f-auto-e1"))).toBeUndefined();
  });
});
