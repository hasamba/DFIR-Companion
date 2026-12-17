// #3760: a correlation group of DIFFERENT records (joined on path / description) keeps the collector
// mark only when every member carries it. The primary between two Info copies of one finding is
// whichever was read first, so inheriting its mark froze an unmarked copy at Info depending on row
// order. A same-record group still keeps the mark (#1477). Synthetic data.
import { describe, it, expect } from "vitest";
import { correlateEvents } from "../../src/analysis/correlate.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

const TOOL = "C:\\Program Files\\Velociraptor\\Tools\\tmp4711\\thor64.exe";

const row = (id: string, p: Partial<ForensicEvent> = {}): ForensicEvent => ({
  id,
  timestamp: "2026-06-03T09:43:07Z",
  description: "THOR Alert [Filescan]: Malicious file found — thor64.exe",
  severity: "Info",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  asset: "WS01",
  path: TOOL,
  sources: ["Velociraptor"],
  ...p,
});

describe("correlation keeps a collector mark only when every member carries it (#3760)", () => {
  it("a marked and an unmarked record lose the mark, in either order", () => {
    const marked = row("e1", { origin: "collector" });
    const plain = row("e2");
    for (const events of [
      [marked, plain],
      [plain, marked],
    ]) {
      const merged = correlateEvents(events);
      expect(merged).toHaveLength(1);
      expect(merged[0].origin).toBeUndefined();
    }
  });

  it("between equal rows, the unmarked record's text is the one shown", () => {
    const marked = row("e1", { origin: "collector", message: "collector copy" });
    const plain = row("e2", { message: "real copy" });
    for (const events of [
      [marked, plain],
      [plain, marked],
    ])
      expect(correlateEvents(events)[0].message).toBe("real copy");
  });

  it("two marked records keep it", () => {
    const merged = correlateEvents([row("e1", { origin: "collector" }), row("e2", { origin: "collector" })]);
    expect(merged).toHaveLength(1);
    expect(merged[0].origin).toBe("collector");
  });

  it("one record read by two parsers keeps the mark when either reading carries it", () => {
    const merged = correlateEvents([
      row("e1", { origin: "collector", sourceRecordId: "rec-1" }),
      row("e2", { sourceRecordId: "rec-1", severity: "High", sources: ["Chainsaw"] }),
    ]);
    expect(merged).toHaveLength(1);
    expect(merged[0].origin).toBe("collector");
    expect(merged[0].severity).toBe("Info");
  });
});
