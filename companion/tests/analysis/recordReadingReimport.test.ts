import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { correlateEvents } from "../../src/analysis/correlate.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { deltaSchema, type AnalysisDelta } from "../../src/analysis/responseSchema.js";
import { mergeDelta, type WindowContext } from "../../src/analysis/stateMerge.js";
import { mergeIntoCase } from "../../src/analysis/caseMerge.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// #3261: re-importing a reading that a merged row folded in (and no longer shows) must not add a
// duplicate row. The merged row remembers a short hash of each hidden reading's exact key.
const HOST = "ws-a.example.test";
const T = "2026-05-26T12:00:00.000Z";
const REC = "evtx:security:4711";

function ev(over: Partial<ForensicEvent> & { id: string }): ForensicEvent {
  return {
    timestamp: T,
    description: "event",
    severity: "Medium",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    asset: HOST,
    ...over,
  };
}

const hayabusa = ev({
  id: "h",
  description: "Hayabusa: logon by alice (EID 4624)",
  severity: "High",
  sources: ["Hayabusa"],
  sourceRecordId: REC,
});
const chainsaw = ev({
  id: "c",
  description: "Sigma - successful logon",
  sources: ["Chainsaw"],
  sourceRecordId: REC,
});

describe("a re-imported hidden reading folds onto the merged row (#3261)", () => {
  const merged = correlateEvents([hayabusa, chainsaw]);

  it("the merged row remembers the hidden reading as a short hash, never the text", () => {
    expect(merged).toHaveLength(1);
    expect(merged[0].id).toBe("h");
    expect(merged[0].recordReadingKeys).toHaveLength(1);
    expect(merged[0].recordReadingKeys![0]).toMatch(/^[0-9a-f]{16}$/);
  });

  it("re-importing the Chainsaw reading under a new id adds no row", () => {
    const out = correlateEvents([...merged, { ...chainsaw, id: "c2" }]);
    expect(out).toHaveLength(1);
    expect(out[0].id).toBe("h");
    expect(out[0].sources).toEqual(merged[0].sources);
    expect(out[0].recordReaders).toEqual(["Chainsaw", "Hayabusa"]);
    expect(out[0].recordReadingKeys).toEqual(merged[0].recordReadingKeys);
  });

  it("a different Chainsaw detection of the same record stays its own row", () => {
    const other = { ...chainsaw, id: "c3", description: "Sigma - logon from a rare workstation" };
    expect(correlateEvents([...merged, other])).toHaveLength(2);
  });

  it("re-importing the shown Hayabusa reading adds no row (regression guard)", () => {
    expect(correlateEvents([...merged, { ...hayabusa, id: "h2" }])).toHaveLength(1);
  });

  it("the same reading on another machine with the same short name stays apart", () => {
    const elsewhere = { ...chainsaw, id: "c4", asset: "ws-a.other.example.test" };
    expect(correlateEvents([...merged, elsewhere])).toHaveLength(2);
  });

  it("correlating twice changes nothing, and the keys stay stable and sorted", () => {
    const once = correlateEvents([...merged, { ...chainsaw, id: "c2" }]);
    expect(correlateEvents(once)).toEqual(once);
    const keys = once[0].recordReadingKeys!;
    expect([...keys].sort()).toEqual(keys);
  });

  it("an EDR-primary row (#3260) remembers both hidden readings", () => {
    const edr = ev({
      id: "x",
      description: "CrowdStrike: logon by alice",
      severity: "High",
      sources: ["CrowdStrike"],
      pid: 7,
    });
    const pair = correlateEvents([
      { ...hayabusa, pid: 7 },
      { ...chainsaw, pid: 7 },
    ]);
    const rows = correlateEvents([...pair, edr]);
    expect(rows).toHaveLength(1);
    expect(rows[0].id).toBe("x");
    expect(rows[0].recordReadingKeys).toHaveLength(2);
    expect(correlateEvents([...rows, { ...chainsaw, id: "c5", pid: undefined }])).toHaveLength(1);
  });

  it("a row with no hidden reading carries no keys", () => {
    expect(correlateEvents([hayabusa])[0].recordReadingKeys).toBeUndefined();
  });
});

// The same re-import through the incremental importer merge leaves what the full merge leaves (#1874).
describe("re-import of a hidden reading — incremental merge matches the full merge", () => {
  let root: string;
  let store: StateStore;
  let step = 0;

  beforeEach(async () => {
    root = await mkdtemp(join(tmpdir(), "dfir-hidden-reading-"));
    const cases = new CaseStore(root);
    for (const caseId of ["full", "inc"])
      await cases.createCase({ caseId, name: caseId, investigator: "i", aiProvider: null });
    store = new StateStore(cases);
    step = 0;
  });

  afterEach(async () => {
    await rm(root, { recursive: true, force: true });
  });

  function delta(events: ForensicEvent[]): AnalysisDelta {
    return deltaSchema.parse({
      findings: [],
      iocs: [],
      mitreTechniques: [],
      forensicEvents: events,
      threadsOpened: [],
      threadsClosed: [],
      timelineNote: `import of ${events.length} event(s)`,
      summary: "",
    });
  }

  async function importBoth(events: ForensicEvent[]): Promise<boolean> {
    step++;
    const ctx: WindowContext = {
      windowSequence: -1,
      timestamp: `2026-09-30T10:${String(step).padStart(2, "0")}:00.000Z`,
      sourceScreenshots: [`import-${step}.json`],
    };
    const d = delta(events);
    await store.save(mergeDelta(await store.load("full"), d, ctx));
    const out = await mergeIntoCase(store, "inc", d, ctx, (s) => mergeDelta(s, d, ctx));
    return !out.complete;
  }

  const filler = (prefix: string): ForensicEvent[] =>
    Array.from({ length: 30 }, (_, i) =>
      ev({
        id: `${prefix}${i}`,
        timestamp: `2026-05-${String(1 + (i % 25)).padStart(2, "0")}T08:${String(i).padStart(2, "0")}:00.000Z`,
        description: `Service installed ${prefix}-${i}`,
        sources: ["SIEM import"],
      }),
    );

  it("the re-imported Chainsaw reading folds onto the stored row on both paths", async () => {
    await importBoth([...filler("a"), hayabusa, chainsaw]);
    await importBoth(filler("b"));
    expect(await importBoth([{ ...chainsaw, id: "c2" }])).toBe(true); // the incremental path ran
    const full = await store.load("full");
    const inc = await store.load("inc");
    expect({ ...inc, caseId: "x" }).toEqual({ ...full, caseId: "x" });
    const readings = full.forensicTimeline.filter((e) => e.sourceRecordId === REC || e.id === "c2");
    expect(readings).toHaveLength(1);
  });

  it("an EDR-primary row (#3260) whose hidden Chainsaw reading shares no other key folds on both paths", async () => {
    // Hayabusa carries the pid, Chainsaw does not: Chainsaw joined on the record only, and the EDR
    // row shown on top keeps no record id, so the merged row and the re-import share no other key.
    const edr = ev({ id: "x", description: "CrowdStrike: logon by alice", severity: "High", pid: 7 });
    const edrRow = { ...edr, sources: ["CrowdStrike"] };
    expect(await importBoth([...filler("a"), { ...hayabusa, pid: 7 }, chainsaw, edrRow])).toBe(false);
    expect(await importBoth(filler("b"))).toBe(true);
    expect(await importBoth([{ ...chainsaw, id: "c2" }])).toBe(true); // the incremental path ran
    const full = await store.load("full");
    const inc = await store.load("inc");
    expect({ ...inc, caseId: "x" }).toEqual({ ...full, caseId: "x" });
    expect(full.forensicTimeline.filter((e) => ["x", "c2"].includes(e.id))).toHaveLength(1);
  });
});
