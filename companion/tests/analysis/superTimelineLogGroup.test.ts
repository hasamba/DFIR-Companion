import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { dedupeAppend } from "../../src/analysis/superTimeline.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import { projectByteRow, rowFingerprint } from "../../src/analysis/dataLeavingRows.js";
import type { ByteRow } from "../../src/analysis/dataLeavingTypes.js";

// #3294: two log-importer groups with the same time, text and host stand for different source records
// (the record ledger told them apart), so the raw record keeps both. A ledgered row still folds into a
// row stored before duplicate tracking (no group), so re-importing an old file does not double it.

const ev = (id: string, group?: string): ForensicEvent => ({
  id,
  timestamp: "2026-03-01T11:05:07.000Z",
  description: "syslog cron: session opened for user root",
  severity: "Info",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  asset: "host-a",
  sources: ["Syslog"],
  ...(group ? { sourceRecords: { group, count: 1, refs: [] } } : {}),
});
const G1 = "log-1:8a43474c6062d6ca9c3a725d";
const G2 = "log-2:8a43474c6062d6ca9c3a725d";

async function store(): Promise<SuperTimelineStore> {
  const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-superlog-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  return new SuperTimelineStore(cases);
}
const ids = async (s: SuperTimelineStore) => [...(await s.collect("c1", (e) => e.id))].sort();

describe("the super-timeline keys log-ledger groups apart (#3294)", () => {
  it("store: two groups with the same time, text and host are both kept", async () => {
    const s = await store();
    await s.append("c1", [ev("a", G1)]);
    await s.append("c1", [ev("b", G2)]);
    expect(await ids(s)).toEqual(["a", "b"]);
  });

  it("store: a ledgered row folds into a row stored without a group; two plain rows still dedup", async () => {
    const s = await store();
    await s.append("c1", [ev("old")]);
    await s.append("c1", [ev("new", G1)]);
    await s.append("c1", [ev("plain")]);
    expect(await ids(s)).toEqual(["old"]);
  });

  it("in-memory mirror agrees with the store", () => {
    expect(dedupeAppend([ev("a", G1)], [ev("b", G2)]).map((e) => e.id)).toEqual(["a", "b"]);
    expect(dedupeAppend([ev("old")], [ev("new", G1), ev("plain")]).map((e) => e.id)).toEqual(["old"]);
  });
});

describe("the super-timeline keys Hayabusa and Chainsaw groups apart (#3361)", () => {
  it("two Hayabusa imports' rows with the same time, text and host are both kept", async () => {
    const s = await store();
    await s.append("c1", [ev("a", "log-hayabusa.1:8a43474c6062d6ca9c3a725d")]);
    await s.append("c1", [ev("b", "log-hayabusa.2:8a43474c6062d6ca9c3a725d")]);
    expect(await ids(s)).toEqual(["a", "b"]);
  });
});

describe("Data Leaving keeps two log-ledger groups apart (#3294)", () => {
  const flow = (id: string, group?: string): ForensicEvent => ({
    ...ev(id, group),
    description: "Flow: 10.0.0.5 → 198.51.100.7:443 — 1 connection, sent 1.0 MB",
    transfer: { kind: "flow", sent: 1_000_000 },
  });
  const print = (e: ForensicEvent) => rowFingerprint(projectByteRow(e, false) as ByteRow);

  it("two flows that read the same but carry different groups have different fingerprints", () => {
    expect(print(flow("a", G1))).not.toBe(print(flow("b", G2)));
    expect(print(flow("a"))).toBe(print(flow("b")));
  });
});
