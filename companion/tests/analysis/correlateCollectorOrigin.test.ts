// #3760: a merged correlation group takes its origin from the primary — the member whose text is
// shown, which is what the settle tagger reads. Between two otherwise equal Info copies of one finding
// the primary used to be whichever was read first, so a collector copy could hide a real copy behind
// its mark by row order alone. On a tie the unmarked copy now leads. A collector row that wins on its
// own merits keeps the mark (its text must not be raised), and a same-record group keeps it (#1477).
// Synthetic data.
import { describe, it, expect } from "vitest";
import { correlateEvents } from "../../src/analysis/correlate.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

const HASH = "ef".repeat(32);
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

describe("correlation picks the shown row, and so the mark, independent of row order (#3760)", () => {
  it("equal marked and unmarked records merge unmarked, in either order", () => {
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

  // #3764: it keeps the mark and its text, but no longer absorbs the listing — a different record the
  // settle tagger must be able to grade on its own text.
  it("a collector row that wins on its own merits keeps the mark, and the inventory row stays its own", () => {
    const marked = row("e1", {
      origin: "collector",
      description: `${row("x").description} [YARA HKTL]`,
      sha256: HASH,
    });
    const listing = row("e2", { description: "file listed — thor64.exe", sha256: HASH });
    for (const events of [
      [marked, listing],
      [listing, marked],
    ]) {
      const merged = correlateEvents(events);
      expect(merged).toHaveLength(2);
      const held = merged.find((e) => e.id === "e1");
      expect(held?.origin).toBe("collector");
      expect(held?.description).toContain("YARA HKTL");
      expect(merged.find((e) => e.id === "e2")?.origin).toBeUndefined();
    }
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
