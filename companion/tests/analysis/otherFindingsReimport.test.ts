// The note and the count through the real merge of an import, which upserts by id before it joins.
import { describe, expect, it } from "vitest";
import { deltaSchema } from "../../src/analysis/responseSchema.js";
import { mergeDelta } from "../../src/analysis/stateMerge.js";
import { emptyState, type ForensicEvent, type InvestigationState } from "../../src/analysis/stateTypes.js";

const row = (id: string, text: string, over: Partial<ForensicEvent> = {}): ForensicEvent => ({
  id,
  timestamp: "2026-05-26T12:00:00.000Z",
  description: text,
  severity: "Medium",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  asset: "ACME-WS01",
  sha256: "ab".repeat(32),
  ...over,
});

const KNOWN = "Filescan: Known hacktool on disk | Hash IOC match";
const SHOWN = "ProcessCheck: Malicious process found, with a much longer shown text | YARA rule Test_Rule";

/** The shown row is not the earliest: two other-worded rows and a same-worded repeat come first. */
const file = (prefix: string): ForensicEvent[] => [
  row(`${prefix}-kept`, SHOWN, { severity: "Critical", timestamp: "2026-05-26T14:00:00.000Z" }),
  row(`${prefix}-repeat`, SHOWN, { severity: "Critical", count: 2 }),
  row(`${prefix}-known`, KNOWN, { timestamp: "2026-05-26T13:00:00.000Z" }),
];

const importOf = (state: InvestigationState, events: ForensicEvent[], step: number) =>
  mergeDelta(
    state,
    deltaSchema.parse({
      findings: [],
      iocs: [],
      mitreTechniques: [],
      forensicEvents: events,
      threadsOpened: [],
      threadsClosed: [],
      timelineNote: "import",
      summary: "",
    }),
    { windowSequence: step, timestamp: `2026-05-27T0${step}:00:00.000Z`, sourceScreenshots: [] },
  );

const shape = (s: InvestigationState) =>
  s.forensicTimeline.map((e) => [e.description, e.count, e.timestamp, e.endTimestamp, e.severity]);

const first = () => importOf(emptyState("c"), file("m1"), 1);

describe("another finding's note, through an import's merge", () => {
  it("keeps one row with both texts and the repeats added up", () => {
    const [joined, ...rest] = first().forensicTimeline;
    expect(rest).toEqual([]);
    expect(joined.count).toBe(3);
    expect(joined.description).toContain("[also reported: Medium x1 — Filescan");
  });

  it("changes nothing when the same file comes again, under the same ids or new ones", () => {
    const once = first();
    expect(shape(importOf(once, file("m1"), 2))).toEqual(shape(once));
    expect(shape(importOf(once, file("m2"), 2))).toEqual(shape(once));
  });

  it("changes nothing when only the shown row is restated under its id", () => {
    const once = first();
    const kept = once.forensicTimeline[0].id;
    const restated = file("m1").filter((e) => e.id === kept);
    expect(restated).toHaveLength(1);
    expect(shape(importOf(once, restated, 2))).toEqual(shape(once));
  });

  it("adds a second file's finding once", () => {
    const other = () => [row("n", "Sigma: Renamed tool", { timestamp: "2026-05-26T15:00:00.000Z" })];
    const second = importOf(first(), other(), 2);
    expect(second.forensicTimeline[0].description.match(/\[also reported:/g)).toHaveLength(2);
    expect(shape(importOf(second, other(), 3))).toEqual(shape(second));
  });
});
