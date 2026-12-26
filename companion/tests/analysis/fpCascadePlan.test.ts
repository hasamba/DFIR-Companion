import { describe, it, expect } from "vitest";
import {
  fpIocIdsFor,
  planFalsePositiveCascade,
  prospectiveMarkers,
} from "../../src/analysis/fpCascadePlan.js";
import { markerId, type FalsePositiveMarker } from "../../src/analysis/falsePositive.js";
import { hypothesisSchema } from "../../src/analysis/hypothesis.js";
import { emptyState, type Finding, type InvestigationState } from "../../src/analysis/stateTypes.js";

const NOW = "2026-11-01T00:00:00.000Z";
const marker = (kind: FalsePositiveMarker["kind"], ref: string, note = ""): FalsePositiveMarker => ({
  id: markerId(kind, ref),
  kind,
  ref,
  reason: "duplicate",
  note,
  markedAt: NOW,
  markedBy: "ana",
});
const finding = (id: string, title: string, extra: Partial<Finding> = {}): Finding => ({
  id,
  title,
  description: "",
  severity: "High",
  relatedIocs: [],
  sourceScreenshots: [],
  mitreTechniques: [],
  firstSeen: NOW,
  lastUpdated: NOW,
  status: "open",
  ...extra,
});
const hyp = (id: string, extra: Record<string, unknown> = {}) =>
  hypothesisSchema.parse({ id, title: id, createdAt: NOW, updatedAt: NOW, ...extra });

describe("fpCascadePlan helpers", () => {
  it("prospectiveMarkers keeps one marker per id, the newest winning", () => {
    const merged = prospectiveMarkers(
      [marker("ioc", "a", "old")],
      [marker("ioc", "A", "new"), marker("ioc", "b")],
    );
    expect(merged.map((m) => [m.ref, m.note])).toEqual([
      ["A", "new"],
      ["b", ""],
    ]);
  });

  it("fpIocIdsFor maps IOC-value markers to IOC ids, case-insensitively", () => {
    const iocs = [
      { id: "i1", value: "Evil.Example.com" },
      { id: "i2", value: "10.0.0.1" },
    ];
    expect([
      ...fpIocIdsFor(iocs, [marker("ioc", "evil.example.com "), marker("finding", "10.0.0.1")]),
    ]).toEqual(["i1"]);
  });
});

describe("planFalsePositiveCascade", () => {
  const state = (): InvestigationState => ({
    ...emptyState("c1"),
    findings: [
      finding("f1", "New one", { relatedIocs: ["i7"] }),
      finding("f2", "Rejected earlier", { relatedEventIds: ["e2"] }),
    ],
    keyQuestions: [
      {
        id: "w1",
        question: "Watson",
        status: "answered",
        answer: "w",
        pointer: "",
        author: "watson",
        relatedFindingIds: ["f1"],
        synthesisDisagrees: { status: "unknown", answer: "" },
      },
    ],
  });

  it("does not list a Watson answer whose recorded disagreement would not change", () => {
    const plan = planFalsePositiveCascade(state(), [marker("finding", "New one")]);
    expect(plan.affected.questions).toEqual([]);
  });

  it("scopes 'also review' to findings THIS selection rejects, labelled by basis", () => {
    const hypotheses = [hyp("hIoc", { relatedIocIds: ["i7"] }), hyp("hOld", { relatedEventIds: ["e2"] })];
    const prior = [marker("finding", "Rejected earlier")];
    const plan = planFalsePositiveCascade(
      state(),
      prospectiveMarkers(prior, [marker("finding", "New one")]),
      {
        hypotheses,
        priorMarkers: prior,
      },
    );
    expect(plan.affected.alsoReview).toEqual([
      { id: "hIoc", title: "hIoc", findingId: "f1", basis: "shared-ioc" },
    ]);
  });

  // #4170: the two rule titles share their wording; the second adds the host and time.
  it("does not reopen a question that rests on another automatic finding with the same wording", () => {
    const plain = "Remote command run on a virtual machine";
    const question = (id: string, findingId: string): InvestigationState["keyQuestions"][number] => ({
      id,
      question: id,
      status: "answered",
      answer: "a",
      pointer: "",
      relatedFindingIds: [findingId],
    });
    const s: InvestigationState = {
      ...emptyState("c1"),
      findings: [
        finding("f-auto-a", plain),
        finding("f-auto-b", `${plain} on vm-demo-01, from 2026-01-10 08:05`),
      ],
      keyQuestions: [question("qa", "f-auto-a"), question("qb", "f-auto-b")],
    };
    const plan = planFalsePositiveCascade(s, [marker("finding", plain)]);
    expect(plan.affected.questions.map((q) => q.id)).toEqual(["qa"]);
  });
});
