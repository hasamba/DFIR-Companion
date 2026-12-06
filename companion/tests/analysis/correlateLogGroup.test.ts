import { describe, it, expect } from "vitest";
import { correlateEvents } from "../../src/analysis/correlate.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// #3294: two log-importer groups from two imports stand for DIFFERENT source records (the record
// ledger told them apart). Same time, same text and same device must not fold one into the other —
// the later import's genuinely new record would be lost while the ledger marks it seen.

const ev = (id: string, group: string | undefined, count = 1): ForensicEvent => ({
  id,
  timestamp: "2026-03-01T11:05:07.000Z",
  description: "FortiGate ssl-web: Failed login for alice@example.test from 198.51.100.7 @ FGT-EDGE-01",
  severity: "Low",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  asset: "FGT-EDGE-01",
  sources: ["FortiGate"],
  ...(count > 1 ? { count } : {}),
  ...(group ? { sourceRecords: { group, count, refs: [] } } : {}),
});

describe("correlation keeps two log-ledger groups apart (#3294)", () => {
  it("does not merge two rows whose log-ledger groups differ, and leaves the existing row unchanged", () => {
    const existing = ev("1e1", "log-1:89b4e9d5c24b868bb2edf180", 2);
    const snapshot = structuredClone(existing);
    const out = correlateEvents([existing, ev("3e1", "log-3:89b4e9d5c24b868bb2edf180")]);
    expect(out.map((e) => [e.id, e.count ?? 1])).toEqual([
      ["1e1", 2],
      ["3e1", 1],
    ]);
    expect(out[0]).toEqual(snapshot);
  });

  it("still merges the exact duplicate of a row with no log-ledger group (any other importer)", () => {
    expect(correlateEvents([ev("a", undefined), ev("b", undefined)])).toHaveLength(1);
  });

  it("still merges a legacy row (no group) with a ledgered one, as before", () => {
    expect(correlateEvents([ev("a", undefined), ev("b", "log-2:89b4e9d5c24b868bb2edf180")])).toHaveLength(1);
  });

  it("a cloud group (not log-ledger) keeps the old behaviour", () => {
    expect(
      correlateEvents([ev("a", "m1:89b4e9d5c24b868bb2edf180"), ev("b", "m2:89b4e9d5c24b868bb2edf180")]),
    ).toHaveLength(1);
  });
});

// #3361: Hayabusa and Chainsaw groups name their parser. Two imports of ONE parser stay two rows; a
// Hayabusa row and a Chainsaw row of one Windows record still merge (#688).
describe("Hayabusa and Chainsaw groups (#3361)", () => {
  const win = (
    id: string,
    group: string,
    source: string,
    extra: Partial<ForensicEvent> = {},
  ): ForensicEvent => ({
    ...ev(id, group),
    description: `${source}: Failed Logon (EID 4625 Security) @ WS01.example.test`,
    asset: "WS01.example.test",
    sources: [source],
    ...extra,
  });

  it("two Hayabusa imports' rows that read the same stay two rows", () => {
    const out = correlateEvents([
      win("1e1", "log-hayabusa.1:89b4e9d5c24b868bb2edf180", "Hayabusa"),
      win("2e1", "log-hayabusa.2:89b4e9d5c24b868bb2edf180", "Hayabusa"),
    ]);
    expect(out).toHaveLength(2);
  });

  it("a Hayabusa row and a Chainsaw row of one Windows record still merge", () => {
    const record = { sourceRecordId: "evtx:security:7000" };
    const out = correlateEvents([
      win("1e1", "log-hayabusa.1:89b4e9d5c24b868bb2edf180", "Hayabusa", record),
      win("2e1", "log-chainsaw.2:89b4e9d5c24b868bb2edf180", "Chainsaw", record),
    ]);
    expect(out).toHaveLength(1);
    expect(out[0].sources).toEqual(expect.arrayContaining(["Hayabusa", "Chainsaw"]));
  });
});
