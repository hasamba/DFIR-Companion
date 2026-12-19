// #3916: the re-answer block found the false-positive findings with a nested scan of the kept list,
// so building it grew with the square of the finding count and froze the server for over a minute
// on a 70,000-finding case. These tests pin the block's output and keep it linear.
import { describe, it, expect } from "vitest";
import { buildReanswerBlock } from "../../../src/analysis/ai/synthesisPromptBlocks.js";
import type { FalsePositiveMarker } from "../../../src/analysis/falsePositive.js";
import {
  emptyState,
  type Finding,
  type InvestigationQuestion,
  type InvestigationState,
} from "../../../src/analysis/stateTypes.js";

function finding(id: string, title: string): Finding {
  return {
    id,
    severity: "High",
    confidence: 50,
    title,
    description: "",
    relatedIocs: [],
    sourceScreenshots: [],
    mitreTechniques: [],
    firstSeen: "2026-01-01T00:00:00Z",
    lastUpdated: "2026-01-01T00:00:00Z",
    status: "open",
  };
}

function question(id: string, extra: Partial<InvestigationQuestion> = {}): InvestigationQuestion {
  return {
    id,
    question: `question ${id}`,
    status: "answered",
    answer: `answer ${id}`,
    pointer: "",
    ...extra,
  };
}

function fpMarker(ref: string): FalsePositiveMarker {
  return {
    id: `finding:${ref}`,
    kind: "finding",
    ref,
    reason: "other",
    note: "test",
    markedAt: "2026-01-01T00:00:00Z",
    markedBy: "anonymous",
  };
}

const stateWith = (findings: Finding[], keyQuestions: InvestigationQuestion[]): InvestigationState => ({
  ...emptyState("c"),
  findings,
  keyQuestions,
});

describe("buildReanswerBlock", () => {
  const findings = [
    finding("f-keep-1", "Lateral movement over SMB"),
    finding("f-fp-1", "Benign backup agent"),
    finding("f-keep-2", "Credential dump"),
    finding("f-fp-2", "Benign backup agent schedule"),
  ];
  const questions = [
    question("q-related", { relatedFindingIds: ["f-fp-1"] }),
    question("q-kept", { relatedFindingIds: ["f-keep-1"] }),
    question("q-prose", { pointer: "see f-fp-2 for the run" }),
    question("q-pinned", { pinned: true, relatedFindingIds: ["f-fp-1"] }),
    question("q-satisfied"),
    question("q-other"),
  ];

  it("lists the questions backed by a false-positive finding, in question order", () => {
    const block = buildReanswerBlock(
      stateWith(findings, questions),
      [fpMarker("benign backup agent")],
      new Set(["q-satisfied"]),
    );
    expect(block).toBe(
      `QUESTIONS TO RE-ANSWER (a finding backing this answer was just confirmed a FALSE POSITIVE — ` +
        `re-evaluate using ONLY the CURRENT findings/evidence, ignoring the rejected finding entirely; ` +
        `if nothing else supports it, set status "unknown", clear the answer, and set relatedFindingIds ` +
        `to []):\n` +
        `[q-related] question q-related (previously: "answer q-related")\n` +
        `[q-prose] question q-prose (previously: "answer q-prose")\n` +
        `[q-satisfied] question q-satisfied (previously: "answer q-satisfied")\n\n`,
    );
  });

  it("is empty when no finding is false positive and no collection was satisfied", () => {
    expect(buildReanswerBlock(stateWith(findings, questions), [], new Set())).toBe("");
  });

  it("stays linear in the number of findings", () => {
    const many = Array.from({ length: 50_000 }, (_, i) => finding(`f-${i}`, `rule ${i}`));
    const state = stateWith(many, [question("q1", { relatedFindingIds: ["f-1"] })]);
    const start = performance.now();
    const block = buildReanswerBlock(state, [], new Set());
    const elapsed = performance.now() - start;
    expect(block).toBe("");
    // The old nested scan took several seconds here; the linear one takes milliseconds.
    expect(elapsed).toBeLessThan(2000);
  });
});
