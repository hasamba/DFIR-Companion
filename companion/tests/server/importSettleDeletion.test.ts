import { describe, it, expect } from "vitest";
import { settleForensicImport } from "../../src/routes/importSettle.js";
import { gradeDeletionHandles } from "../../src/routes/importSettleDeletion.js";
import { runUnlocked } from "../../src/routes/importSettleRows.js";
import { SCAN_PAGE_ROWS } from "../../src/analysis/forensicRows.js";
import type { ForensicEvent, InvestigationState } from "../../src/analysis/stateTypes.js";
import { memoryRowStore } from "../helpers/memoryRowStore.js";

// #3920: the settle step that raises the 4656 / 4660 tied to a DELETE 4663 — across pages of the
// added rows, after the tagger and before demote. Synthetic rows only.

const T0 = Date.parse("2026-06-01T09:10:00.000Z");

function row(id: string, type: string, offsetMs: number, mask?: string, handle = "0x2c4"): ForensicEvent {
  return {
    id,
    timestamp: new Date(T0 + offsetMs).toISOString(),
    description: `${type} ${id}`,
    severity: type === "access" ? "Low" : "Info",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    asset: "HOST-A.example.com",
    canonical: {
      event: { category: "file", type },
      process: { pid: 420 },
      authentication: { sessionId: "0x5a3c1" },
      file: { access: { rights: [], classes: [], handleId: handle, ...(mask ? { mask } : {}) } },
    },
  } as unknown as ForensicEvent;
}

const filler = (i: number): ForensicEvent => ({
  id: `f${i}`,
  timestamp: "2026-06-01T08:00:00.000Z",
  description: `filler ${i}`,
  severity: "Info",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
});

const state = (events: ForensicEvent[]): InvestigationState =>
  ({ caseId: "c1", forensicTimeline: events, iocs: [] }) as unknown as InvestigationState;

describe("gradeDeletionHandles (#3920)", () => {
  it("joins a pair whose rows land on different pages", async () => {
    // The 4656 is on the first page, the DELETE access and the 4660 on the third.
    const rows = [
      row("open", "handle-request", 0),
      ...Array.from({ length: 2 * SCAN_PAGE_ROWS }, (_, i) => filler(i)),
      row("del-access", "access", 100, "0x10000"),
      row("deleted", "object-deleted", 200),
    ];
    const store = memoryRowStore(state(rows));
    const ids = rows.map((e) => e.id);
    expect(await gradeDeletionHandles(store, runUnlocked, "c1", ids)).toBe(2);
    const byId = new Map((await store.load()).forensicTimeline.map((e) => [e.id, e.severity]));
    expect([byId.get("open"), byId.get("deleted"), byId.get("f0")]).toEqual(["Low", "Low", "Info"]);
  });

  it("writes nothing when the import holds no DELETE access", async () => {
    const store = memoryRowStore(
      state([row("open", "handle-request", 0), row("deleted", "object-deleted", 200)]),
    );
    expect(await gradeDeletionHandles(store, runUnlocked, "c1", ["open", "deleted"])).toBe(0);
    expect(store.writes).toEqual([]);
  });
});

describe("settleForensicImport keeps the deletion's handle rows (#3920)", () => {
  it("raises the pair after the tagger, then demote removes only the unpaired Info rows", async () => {
    const added = [
      row("open", "handle-request", 0),
      row("del-access", "access", 100, "0x10000"),
      row("deleted", "object-deleted", 200),
      row("lonely-open", "handle-request", 60_000, undefined, "0x3d8"),
    ];
    const store = memoryRowStore(state(added));
    await settleForensicImport(
      {
        stateStore: store,
        superTimelineStore: { append: async (_c: string, events: ForensicEvent[]) => events.length },
        autoTagImported: async () => undefined,
        demoteForensic: () => store.demoteInfo(),
      },
      "c1",
      state([]),
    );
    const kept = (await store.load()).forensicTimeline.map((e) => [e.id, e.severity]);
    expect(kept).toEqual([
      ["open", "Low"],
      ["del-access", "Low"],
      ["deleted", "Low"],
    ]);
  });
});
