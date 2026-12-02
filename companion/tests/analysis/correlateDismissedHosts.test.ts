import { describe, it, expect } from "vitest";
import { correlateEvents, correlationGroups } from "../../src/analysis/correlate.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// #3248: once the analyst dismisses bare `ws01` vs `ws01.east.example.test` as two machines
// (Duplicate Hosts → Different hosts), correlation never joins the two spellings again.
const EAST = "ws01.east.example.test";
const BARE = "ws01";
const DISMISSED: ReadonlySet<string> = new Set(["ws01"]);
const T = "2026-05-26T12:00:00Z";
const T5H = "2026-05-26T17:00:00Z";
const SHA = "d".repeat(64);

function ev(over: Partial<ForensicEvent> & { id: string }): ForensicEvent {
  return {
    timestamp: T,
    description: "event",
    severity: "High",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    ...over,
  };
}

describe("a dismissed bare/FQDN pair stays apart (#3248)", () => {
  it("(a) the same hash on bare ws01 and ws01.east, 5 h apart: 2 rows with the dismissal, 1 without", () => {
    const a = ev({ id: "a", asset: BARE, sha256: SHA, sources: ["EDR"] });
    const b = ev({ id: "b", asset: EAST, sha256: SHA, sources: ["Velociraptor"], timestamp: T5H });
    expect(correlateEvents([a, b], { distinctBareHosts: DISMISSED })).toHaveLength(2);
    expect(correlateEvents([a, b])).toHaveLength(1);
  });

  it("(b) record id, exact duplicate and host+pid steps keep the pair apart", () => {
    const rec = [
      ev({ id: "r1", asset: BARE, sourceRecordId: "evtx:security:783", sources: ["Hayabusa"] }),
      ev({ id: "r2", asset: EAST, sourceRecordId: "evtx:security:783", sources: ["Chainsaw"] }),
    ];
    const exact = [
      ev({ id: "x1", asset: BARE, description: "same text", sources: ["X"] }),
      ev({ id: "x2", asset: EAST, description: "same text", sources: ["X"] }),
    ];
    const pid = [
      ev({ id: "p1", asset: BARE, pid: 4242, description: "proc A", sources: ["Sysmon"] }),
      ev({ id: "p2", asset: EAST, pid: 4242, description: "proc B", sources: ["CrowdStrike"] }),
    ];
    for (const pair of [rec, exact, pid]) {
      expect(correlateEvents(pair, { distinctBareHosts: DISMISSED })).toHaveLength(2);
      expect(correlateEvents(pair)).toHaveLength(1);
    }
  });

  it("(c) two bare ws01 duplicates still merge with each other, with an east row between them", () => {
    const b1 = ev({ id: "b1", asset: BARE, sha256: SHA, sources: ["EDR"] });
    const e = ev({ id: "e", asset: EAST, sha256: SHA, sources: ["Velociraptor"] });
    const b2 = ev({ id: "b2", asset: BARE, sha256: SHA, sources: ["THOR"] });
    for (const order of [
      [b1, e, b2],
      [e, b1, b2],
      [b1, b2, e],
    ]) {
      const out = correlateEvents(order, { distinctBareHosts: DISMISSED });
      expect(out).toHaveLength(2);
      expect(out.filter((x) => x.asset === BARE)).toHaveLength(1);
      expect(out.filter((x) => x.asset === EAST)).toHaveLength(1);
    }
  });

  it("(d) crossHostArtifacts ignores the set (clock-skew anchors unchanged)", () => {
    const a = ev({ id: "a", asset: BARE, sha256: SHA, sources: ["EDR"] });
    const b = ev({ id: "b", asset: EAST, sha256: SHA, sources: ["Velociraptor"] });
    const opts = { crossHostArtifacts: true, distinctBareHosts: DISMISSED };
    expect(correlationGroups([a, b], opts)).toEqual(correlationGroups([a, b], { crossHostArtifacts: true }));
  });

  it("(e) a second pass on the output is a no-op", () => {
    const rows = [
      ev({ id: "a", asset: BARE, sha256: SHA, sources: ["EDR"] }),
      ev({ id: "b", asset: EAST, sha256: SHA, sources: ["Velociraptor"] }),
      ev({ id: "c", asset: BARE, sha256: SHA, sources: ["THOR"] }),
    ];
    const once = correlateEvents(rows, { distinctBareHosts: DISMISSED });
    expect(correlateEvents(once, { distinctBareHosts: DISMISSED })).toEqual(once);
  });

  it("a merged row never shows the FQDN for a dismissed bare name", () => {
    const out = correlateEvents(
      [
        ev({ id: "a", asset: BARE, description: "longer EDR text wins primary here", sources: ["EDR"] }),
        ev({ id: "b", asset: BARE, description: "longer EDR text wins primary here", sources: ["EDR"] }),
      ],
      { distinctBareHosts: DISMISSED },
    );
    expect(out.map((e) => e.asset)).toEqual([BARE]);
  });
});
