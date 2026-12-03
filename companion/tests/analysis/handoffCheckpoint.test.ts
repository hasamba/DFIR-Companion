// #3239: the "since handoff" diff between a published checkpoint's baseline and the case now.
import { describe, it, expect } from "vitest";
import {
  baselineFindings,
  baselineQuestions,
  diffSinceHandoff,
  pairRows,
  SINCE_HANDOFF_MAX,
  type HandoffBaseline,
} from "../../src/analysis/handoffCheckpoint.js";
import type { Finding, InvestigationQuestion } from "../../src/analysis/stateTypes.js";

const finding = (over: Partial<Finding>): Finding => ({
  id: "f1",
  title: "Beacon on WS-01",
  description: "periodic HTTPS to 203.0.113.5",
  severity: "High",
  status: "open",
  confidence: 70,
  relatedIocs: [],
  relatedEventIds: ["1e1", "1e2"],
  mitreTechniques: [],
  sourceScreenshots: [],
  firstSeen: "2026-01-01T00:00:00.000Z",
  lastUpdated: "2026-01-01T00:00:00.000Z",
  ...over,
});
const question = (over: Partial<InvestigationQuestion>): InvestigationQuestion => ({
  id: "q1",
  question: "What was the initial access vector?",
  status: "unknown",
  answer: "",
  pointer: "",
  ...over,
});

const base = (
  findings: Finding[],
  questions: InvestigationQuestion[] = [],
  workflow = [] as never[],
): HandoffBaseline => ({
  findings: baselineFindings({ findings }, workflow),
  questions: baselineQuestions({ keyQuestions: questions }),
  collections: [],
  lastImportedAt: "2026-01-01T00:00:00.000Z",
});
const now = (
  findings: Finding[],
  questions: InvestigationQuestion[] = [],
  workflow: { findingId: string; assignee: string; status: string | null }[] = [],
  lastImportedAt = "2026-01-01T00:00:00.000Z",
) => ({
  findings: baselineFindings({ findings }, workflow),
  questions: baselineQuestions({ keyQuestions: questions }),
  lastImportedAt,
});

describe("diffSinceHandoff", () => {
  it("is empty when nothing moved, even though a re-synthesis bumped lastUpdated and reordered evidence", () => {
    const b = base([finding({})]);
    const d = diffSinceHandoff(
      b,
      now([finding({ lastUpdated: "2026-02-01T00:00:00.000Z", relatedEventIds: ["1e2", "1e1"] })]),
    );
    expect(d).toEqual({ items: [], notShown: 0, total: 0 });
  });

  it("names a new finding, a gone finding, and a changed one with what changed", () => {
    const b = base([finding({}), finding({ id: "f2", title: "Old lead", severity: "Low" })]);
    const d = diffSinceHandoff(
      b,
      now([
        finding({ severity: "Critical", relatedEventIds: ["1e1", "1e2", "3e9"] }),
        finding({ id: "f3", title: "Kerberoasting from WS-07", severity: "High" }),
      ]),
    );
    const kinds = d.items.map((i) => i.kind);
    expect(kinds).toEqual(["finding-changed", "finding-new", "finding-gone"]);
    expect(d.items[0].detail).toContain("severity High → Critical");
    expect(d.items[0].detail).toContain("cited evidence changed");
    expect(d.items[2].title).toBe("Old lead");
  });

  it("pairs a finding the model re-issued under a new id by its title", () => {
    const d = diffSinceHandoff(base([finding({})]), now([finding({ id: "f9", status: "confirmed" })]));
    expect(d.items).toEqual([
      expect.objectContaining({ kind: "status-change", detail: "open → confirmed", findingId: "f9" }),
    ]);
  });

  it("never merges two different findings that share a title", () => {
    const b = base([finding({ id: "a" }), finding({ id: "b" })]);
    const d = diffSinceHandoff(b, now([finding({ id: "x" }), finding({ id: "y" })]));
    expect(d.items.filter((i) => i.kind === "finding-new")).toHaveLength(2);
    expect(d.items.filter((i) => i.kind === "finding-gone")).toHaveLength(2);
  });

  it("flags a status reversal and an owner change", () => {
    const b = base([finding({ status: "confirmed" })], [], [
      { findingId: "f1", assignee: "alice", status: "resolved" },
    ] as never[]);
    const d = diffSinceHandoff(
      b,
      now(
        [finding({ status: "dismissed" })],
        [],
        [{ findingId: "f1", assignee: "bob", status: "in_progress" }],
      ),
    );
    expect(d.items).toEqual([
      expect.objectContaining({ kind: "status-change", detail: "confirmed → dismissed", reversal: true }),
      expect.objectContaining({
        kind: "status-change",
        detail: "workflow resolved → in_progress",
        reversal: true,
      }),
      expect.objectContaining({ kind: "owner-change", detail: "alice → bob" }),
    ]);
  });

  it("names answered, unanswerable, reopened and new questions; unknown ↔ partial is not a change", () => {
    const b = base(
      [],
      [
        question({ id: "q1" }),
        question({ id: "q2", question: "Was data exfiltrated?" }),
        question({ id: "q3", question: "Which account ran it?", status: "answered" }),
        question({ id: "q4", question: "Is the DC clean?", status: "unanswerable" }),
        question({ id: "q5", question: "When did it start?", status: "unknown" }),
      ],
    );
    const d = diffSinceHandoff(
      b,
      now(
        [],
        [
          question({ id: "q1", status: "answered" }),
          question({ id: "q2", question: "Was data exfiltrated?", status: "unanswerable" }),
          question({ id: "q3", question: "Which account ran it?", status: "partial" }),
          question({ id: "q4", question: "Is the DC clean?", status: "answered" }),
          question({ id: "q5", question: "When did it start?", status: "partial" }),
          question({ id: "q6", question: "How did it spread?" }),
        ],
      ),
    );
    expect(d.items.map((i) => i.kind)).toEqual([
      "question-answered",
      "question-unanswerable",
      "question-reopened",
      "question-answered",
      "question-new",
    ]);
  });

  it("lists arrived collections and an import since the handoff", () => {
    const d = diffSinceHandoff(base([]), now([], [], [], "2026-01-02T00:00:00.000Z"), [
      {
        key: "dc01|security",
        host: "DC01",
        source: "Security.evtx",
        summary: "Collect Security.evtx from DC01",
        from: "nextStep",
        seenSeq: 3,
      },
    ]);
    expect(d.items.map((i) => i.kind)).toEqual(["collection-arrived", "import"]);
  });

  it("caps the list and counts the rest", () => {
    const many = Array.from({ length: SINCE_HANDOFF_MAX + 5 }, (_, i) =>
      finding({ id: `n${i}`, title: `New ${i}` }),
    );
    const d = diffSinceHandoff(base([]), now(many));
    expect(d.items).toHaveLength(SINCE_HANDOFF_MAX);
    expect(d.notShown).toBe(5);
    expect(d.total).toBe(SINCE_HANDOFF_MAX + 5);
  });
});

describe("pairRows", () => {
  it("pairs by id before any fallback, and a fallback only when unique on both sides", () => {
    const before = [
      { id: "1", k: "a" },
      { id: "2", k: "b" },
      { id: "3", k: "b" },
    ];
    const after = [
      { id: "1", k: "z" },
      { id: "9", k: "b" },
    ];
    const pairs = pairRows(before, after, [(r) => r.k]);
    expect(pairs.get(after[0])).toBe(before[0]);
    expect(pairs.has(after[1])).toBe(false); // "b" is ambiguous on the before side
  });
});
