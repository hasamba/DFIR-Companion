import { describe, it, expect } from "vitest";
import { correlateEvents, correlationGroups } from "../../src/analysis/correlate.js";
import { typedStart } from "../helpers/typedStart.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// #3202: two machines with the same short name in different domains are two machines. Every
// host-keyed step buckets on the short name (EDR `ws01` vs log `ws01.east.example.test`), and that
// bucket alone merged `ws01.east…` with `ws01.west…`, crediting one host's evidence to the other.
const EAST = "ws01.east.example.test";
const WEST = "ws01.west.example.test";
const BARE = "ws01";
const T = "2026-05-26T12:00:00Z";
const RECORD = "evtx:security:783";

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

function permutations<X>(xs: X[]): X[][] {
  if (xs.length <= 1) return [xs];
  return xs.flatMap((x, i) => permutations([...xs.slice(0, i), ...xs.slice(i + 1)]).map((p) => [x, ...p]));
}

const rowOf = (out: ForensicEvent[], asset: string): ForensicEvent[] => out.filter((e) => e.asset === asset);

describe("same short host, different domains, stay apart (#3202)", () => {
  const east = ev({
    id: "e",
    asset: EAST,
    description: "Hayabusa: logon",
    sources: ["Hayabusa"],
    sourceRecordId: RECORD,
  });
  const west = ev({
    id: "w",
    asset: WEST,
    description: "Sigma - logon",
    sources: ["Chainsaw"],
    sourceRecordId: RECORD,
  });

  it("keeps one record number read on two domains' ws01 as two rows, in either order", () => {
    for (const order of [
      [east, west],
      [west, east],
    ]) {
      const out = correlateEvents(order);
      expect(out).toHaveLength(2);
      expect(correlateEvents(out)).toHaveLength(2);
    }
  });

  it("keeps an exact duplicate (same time, same text) on the two FQDNs as two rows", () => {
    const a = ev({ id: "a", asset: EAST, description: "same text", sources: ["X"] });
    const b = ev({ id: "b", asset: WEST, description: "same text", sources: ["X"] });
    expect(correlateEvents([a, b])).toHaveLength(2);
  });

  it("keeps the same hash on the two FQDNs as two rows", () => {
    const sha = "d".repeat(64);
    const a = ev({ id: "a", asset: EAST, sha256: sha, sources: ["Velociraptor"] });
    const b = ev({ id: "b", asset: WEST, sha256: sha, sources: ["THOR"] });
    expect(correlateEvents([a, b])).toHaveLength(2);
  });

  it("keeps a host+pid pair on the two FQDNs as two rows", () => {
    const a = ev({ id: "a", asset: EAST, pid: 4242, description: "proc A", sources: ["Sysmon"] });
    const b = ev({ id: "b", asset: WEST, pid: 4242, description: "proc B", sources: ["CrowdStrike"] });
    expect(correlateEvents([a, b])).toHaveLength(2);
  });

  it("still merges a bare short name with the one FQDN it can be, and shows the FQDN", () => {
    const bare = ev({
      id: "b",
      asset: BARE,
      description: "EDR: logon seen, longer text wins primary",
      sources: ["EDR"],
      sourceRecordId: RECORD,
    });
    for (const order of [
      [bare, east],
      [east, bare],
    ]) {
      const out = correlateEvents(order);
      expect(out).toHaveLength(1);
      expect(out[0].asset).toBe(EAST);
    }
  });

  it("leaves a bare short name unresolved when two domains hold that name, in every order", () => {
    const bare = ev({
      id: "b",
      asset: BARE,
      description: "EDR: logon",
      sources: ["EDR"],
      sourceRecordId: RECORD,
    });
    for (const order of permutations([bare, east, west])) {
      const out = correlateEvents(order);
      expect(out).toHaveLength(3);
      expect(correlateEvents(out)).toHaveLength(3);
    }
  });

  it("never lets a bare row bridge the two domains (exact-dup on one side, record on the other)", () => {
    const eastDup = ev({ id: "e2", asset: EAST, description: "shared text", sources: ["X"] });
    const bare = ev({
      id: "b",
      asset: BARE,
      description: "shared text",
      sources: ["Hayabusa"],
      sourceRecordId: RECORD,
    });
    const westRec = ev({
      id: "w",
      asset: WEST,
      description: "Sigma - logon",
      sources: ["Chainsaw"],
      sourceRecordId: RECORD,
    });
    for (const order of permutations([eastDup, bare, westRec])) {
      const out = correlateEvents(order);
      // No row holds both an east and a west contributor.
      const merged = out.filter(
        (e) => (e.sources ?? []).includes("X") && (e.sources ?? []).includes("Chainsaw"),
      );
      expect(merged).toHaveLength(0);
      expect(correlateEvents(out)).toHaveLength(out.length);
    }
  });

  it("staged ingest: the merged bare+east row keeps the FQDN, so a later west row stays apart", () => {
    const bare = ev({
      id: "b",
      asset: BARE,
      description: "EDR: logon seen, longer text wins primary",
      sources: ["EDR"],
      sourceRecordId: RECORD,
    });
    const first = correlateEvents([bare, east]);
    expect(first).toHaveLength(1);
    expect(first[0].asset).toBe(EAST);
    const second = correlateEvents([...first, west]);
    expect(second).toHaveLength(2);
    expect(rowOf(second, WEST)).toHaveLength(1);
    expect(rowOf(second, WEST)[0].sources).toEqual(["Chainsaw"]);
    expect(correlateEvents(second)).toHaveLength(2);
  });

  it("staged re-import of the shown bare reading after west arrived does not add a row", () => {
    // Critical, so the bare reading's text is the one the merged row shows.
    const bare = ev({
      id: "b",
      asset: BARE,
      severity: "Critical",
      description: "EDR: logon",
      sources: ["EDR"],
      sourceRecordId: RECORD,
    });
    const first = correlateEvents([bare, east]);
    expect(first[0].description).toBe("EDR: logon");
    const second = correlateEvents([...first, west]);
    expect(second).toHaveLength(2);
    expect(correlateEvents([...second, { ...bare, id: "b-again" }])).toHaveLength(2);
  });

  it("does not let a refused cross-domain pair stall the command-line walk", () => {
    // Same chain signature, distinct pids: the host+pid step cannot pair them. The EDR row is no typed
    // start, so the command-line step may still join it (#4269).
    const sig = "ws01|parent.exe|cmd /c whoami";
    const eS = typedStart(
      ev({
        id: "eS",
        asset: EAST,
        pid: 100,
        chainSignature: sig,
        description: "Sysmon east",
        sources: ["Sysmon"],
        timestamp: "2026-05-26T12:00:00Z",
      }),
    );
    const wS = typedStart(
      ev({
        id: "wS",
        asset: WEST,
        pid: 200,
        chainSignature: sig,
        description: "Sysmon west",
        sources: ["Sysmon"],
        timestamp: "2026-05-26T12:00:01Z",
      }),
    );
    const eE = ev({
      id: "eE",
      asset: EAST,
      pid: 300,
      chainSignature: sig,
      description: "EDR east",
      sources: ["EDR"],
      timestamp: "2026-05-26T12:00:02Z",
    });
    const out = correlateEvents([eS, wS, eE]);
    expect(out).toHaveLength(2);
    const eastRow = rowOf(out, EAST);
    expect(eastRow).toHaveLength(1);
    expect([...(eastRow[0].sources ?? [])].sort()).toEqual(["EDR", "Sysmon"]);
    // Typed too, it is a third start under a third ID (#4269).
    expect(correlateEvents([eS, wS, typedStart(eE)])).toHaveLength(3);
  });

  it("clock skew still pairs one artifact across two FQDN hosts (crossHostArtifacts)", () => {
    const sha = "e".repeat(64);
    const a = ev({ id: "a", asset: EAST, sha256: sha, sources: ["Velociraptor"] });
    const b = ev({ id: "b", asset: "srv9.west.example.test", sha256: sha, sources: ["THOR"] });
    expect(correlationGroups([a, b], { crossHostArtifacts: true })).toHaveLength(1);
  });
});
