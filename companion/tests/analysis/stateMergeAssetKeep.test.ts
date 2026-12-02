import { describe, it, expect } from "vitest";
import { mergeDelta } from "../../src/analysis/stateMerge.js";
import { emptyState } from "../../src/analysis/stateTypes.js";
import type { AnalysisDelta } from "../../src/analysis/responseSchema.js";

// A merged row shows the FQDN of a bare + FQDN pair (#3202). A same-id re-import of the bare row
// must not put the bare name back over it, or the next import of the other domain's machine finds
// the row ambiguous again (#3245, folded-in regression probe of #3202).
const base: AnalysisDelta = {
  findings: [],
  iocs: [],
  mitreTechniques: [],
  threadsOpened: [],
  threadsClosed: [],
  timelineNote: "",
  summary: "",
};
const ctx = { windowSequence: 1, timestamp: "2026-05-28T10:00:00.000Z", sourceScreenshots: [] };
const HASH = "a".repeat(64);
type DeltaEvent = NonNullable<AnalysisDelta["forensicEvents"]>[number];
const row = (id: string, asset: string): DeltaEvent => ({
  id,
  timestamp: "2026-05-28T09:00:00.000Z",
  description: `tool.exe ran (${id})`,
  severity: "Medium",
  mitreTechniques: [],
  relatedFindingIds: [],
  sha256: HASH,
  asset,
});

describe("re-import keeps the FQDN a merged row shows (#3245 / #3202)", () => {
  it("a bare-name re-import of the same id does not overwrite the FQDN", () => {
    const first = mergeDelta(
      emptyState("c1"),
      { ...base, forensicEvents: [row("1e1", "ws01"), row("1e2", "ws01.east.example.test")] },
      ctx,
    );
    expect(first.forensicTimeline).toHaveLength(1);
    const merged = first.forensicTimeline[0];
    expect(merged.asset).toBe("ws01.east.example.test");
    const again = mergeDelta(first, { ...base, forensicEvents: [row(merged.id, "ws01")] }, ctx);
    expect(again.forensicTimeline.find((e) => e.id === merged.id)?.asset).toBe("ws01.east.example.test");
  });

  it("a re-import naming a different host still replaces the asset", () => {
    const first = mergeDelta(emptyState("c1"), { ...base, forensicEvents: [row("1e1", "ws01")] }, ctx);
    const again = mergeDelta(first, { ...base, forensicEvents: [row("1e1", "ws02")] }, ctx);
    expect(again.forensicTimeline[0].asset).toBe("ws02");
  });
});
