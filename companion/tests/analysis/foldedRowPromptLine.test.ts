import { describe, it, expect } from "vitest";
import { createTimelineSelection } from "../../src/analysis/ai/synthesisPromptEvents.js";
import { renderTaggedEventLine } from "../../src/analysis/ai/eventLine.js";
import { watsonTimelineBlock } from "../../src/analysis/ai/watson/watsonTimeline.js";
import { renderLookup } from "../../src/analysis/ai/watson/timelineLookup.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";

// #4149: a row folded at import keeps its count and last time, and every line the AI reads must say so.
// One such row read as a single early request, so the AI filed an evening of activity as the afternoon's.

const ev = (id: string, over: Partial<ForensicEvent> = {}): ForensicEvent => ({
  id,
  timestamp: "2026-03-01T15:00:00.000Z",
  description: "K8s list secrets in shop by dev@example.test from 192.0.2.10",
  severity: "High",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  ...over,
});
const FOLDED = ev("f1", { count: 30, endTimestamp: "2026-03-01T20:48:00.000Z" });
const SUFFIX = "⟨30 times, last at 2026-03-01T20:48:00.000Z⟩";
const suffixes = (text: string): number => text.split("times, last at").length - 1;

function synthesisLines(events: ForensicEvent[]): string[] {
  const t = createTimelineSelection({ ...emptyState("c1"), forensicTimeline: events }, events);
  return t.promptEvents.map((e) => t.renderEvent(e));
}
const watson = (events: ForensicEvent[], budget: number): string =>
  watsonTimelineBlock({ ...emptyState("c1"), forensicTimeline: events }, events, budget).text;
const burst = (over: Partial<ForensicEvent> = {}): ForensicEvent[] =>
  [0, 1, 2, 3].map((i) =>
    ev(`b${i}`, {
      timestamp: `2026-03-01T15:0${i}:00.000Z`,
      count: 30,
      endTimestamp: "2026-03-01T20:48:00.000Z",
      ...over,
    }),
  );

describe("the synthesis line of a folded row", () => {
  it("shows the count and the last time, and is not called rare", () => {
    const [line] = synthesisLines([FOLDED]);
    expect(line).toContain(SUFFIX);
    expect(line).not.toContain("rare: seen");
  });

  it("leaves a single record's line as it was", () => {
    const [line] = synthesisLines([ev("s1")]);
    expect(line).toContain("⟨rare: seen 1×⟩");
    expect(line).not.toContain("times");
  });

  it("a burst of folded rows has the burst suffix only", () => {
    const lines = synthesisLines(burst());
    expect(lines).toHaveLength(1);
    expect(lines[0]).toContain("grouped: 4× identical detection (120 records)");
    expect(suffixes(lines[0])).toBe(0);
  });
});

describe("the other AI lines of a folded row", () => {
  it("the second-opinion referee, Watson's timeline and Watson's lookup say it too", () => {
    expect(renderTaggedEventLine(FOLDED)).toContain(SUFFIX);
    expect(watson([FOLDED], 5000)).toContain(SUFFIX);
    expect(renderLookup([FOLDED]).text).toContain(SUFFIX);
  });

  it("a folded row cut down to Watson's budget keeps its count", () => {
    const text = watson([{ ...FOLDED, description: "z".repeat(5000) }], 500);
    expect(text.length).toBeLessThanOrEqual(500);
    expect(text).toContain(SUFFIX);
  });

  it("a burst cut down to Watson's budget states its size once", () => {
    const text = watson(burst({ description: "K8s list secrets " + "z".repeat(5000) }), 500);
    expect(text).toContain("grouped: 4×");
    expect(suffixes(text)).toBe(0);
  });
});
