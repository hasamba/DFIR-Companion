import { describe, it, expect } from "vitest";
import { correlateEvents } from "../../src/analysis/correlate.js";
import { scoreIocs } from "../../src/analysis/iocRiskScore.js";
import { deriveIocIndependentTools, deriveIocSources } from "../../src/analysis/iocCorroboration.js";
import { rankConnectiveIocs } from "../../src/analysis/iocAnchors.js";
import { emptyState, type ForensicEvent, type IOC } from "../../src/analysis/stateTypes.js";

// #3244: one 4624 record read by Hayabusa and Chainsaw is one observation, so the IOC risk score
// must not add the cross-tool point or say "observed by 2 tools" for it.
const HOST = "ws-a.example.test";
const T = "2026-05-26T12:00:00Z";
const REC = "evtx:security:783";
const IP = "198.51.100.10";
const ip: IOC = { id: "i1", type: "ip", value: IP, firstSeen: "" };

function ev(over: Partial<ForensicEvent> & { id: string }): ForensicEvent {
  return {
    timestamp: T,
    description: `Logon from ${IP}`,
    severity: "High",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    asset: HOST,
    ...over,
  };
}

const h = ev({
  id: "h",
  description: `Hayabusa: logon (EID 4624) from ${IP}`,
  sources: ["Hayabusa"],
  sourceRecordId: REC,
});
const c = ev({
  id: "c",
  description: `Sigma - logon from ${IP}`,
  sources: ["Chainsaw"],
  sourceRecordId: REC,
});
const factorsOf = (events: ForensicEvent[], iocs: IOC[] = [ip]) =>
  scoreIocs(iocs, events, { hostNames: new Set() })[iocs[0].id];

describe("IOC risk: one record read twice is one observation (#3244)", () => {
  const baseline = factorsOf([h]);

  it("(a) the issue repro, merged through correlate: no cross-tool factor, same result as one reading", () => {
    const merged = correlateEvents([h, c]);
    expect(merged).toHaveLength(1);
    const r = factorsOf(merged);
    expect(r.factors.join(" | ")).not.toMatch(/observed by/);
    expect(r).toEqual(baseline);
    expect(deriveIocSources([ip], merged).i1).toEqual(["Chainsaw", "Hayabusa"]); // the names stay true
  });

  it("(b) the same two rows unmerged: no cross-tool factor", () => {
    expect(factorsOf([h, c]).factors.join(" | ")).not.toMatch(/observed by/);
  });

  it("(c) two different records from H and C: observed by 2 tools (+1)", () => {
    const r = factorsOf([h, { ...c, sourceRecordId: "evtx:security:784" }]);
    expect(r.factors).toContain("observed by 2 tools");
  });

  it("(d) an EDR merged with Hayabusa on host+pid, then Chainsaw on Hayabusa's record: 2 tools, both orders", () => {
    const hp = { ...h, severity: "Critical" as const, pid: 4242 };
    const cp = { ...c, pid: 4242 };
    const edr = ev({
      id: "x",
      description: `CrowdStrike: logon process from ${IP}`,
      sources: ["CrowdStrike"],
      pid: 4242,
    });
    for (const staged of [
      correlateEvents([...correlateEvents([hp, edr]), cp]),
      correlateEvents([...correlateEvents([hp, cp]), edr]),
    ]) {
      expect(factorsOf(staged).factors).toContain("observed by 2 tools");
    }
  });

  it("(e) a legacy merged H+C row with no lineage keeps today's count (the stated gap)", () => {
    const legacy = { ...h, sources: ["Hayabusa", "Chainsaw"] };
    expect(factorsOf([legacy]).factors).toContain("observed by 2 tools");
  });

  it("(f) a mentioned IOC on one record read twice: no 'referenced in events from 2 tools'", () => {
    const mentioned: IOC = { ...ip, provenance: "mentioned" };
    const r = factorsOf([h, c], [mentioned]);
    expect(r.factors.join(" | ")).not.toMatch(/referenced in events from/);
  });

  it("(g) sends the independent count to the dashboard: 1 for one record read twice (#3259)", () => {
    expect(factorsOf([h, c]).independentTools).toBe(1);
    expect(deriveIocSources([ip], [h, c]).i1).toEqual(["Chainsaw", "Hayabusa"]);
    expect(factorsOf([h, { ...c, sourceRecordId: "evtx:security:784" }]).independentTools).toBe(2);
  });

  it("(h) leaves the independent count out when no sourced event carries the IOC (unknown, #3259)", () => {
    expect(factorsOf([ev({ id: "n", description: "unrelated" })])).not.toHaveProperty("independentTools");
  });

  it("deriveIocIndependentTools counts per IOC, only for values some sourced event carries", () => {
    const other: IOC = { id: "i2", type: "ip", value: "198.51.100.99", firstSeen: "" };
    expect(deriveIocIndependentTools([ip, other], [h, c])).toEqual({ i1: 1 });
  });
});

describe("IOC anchors: one record read twice is not a cross-tool anchor (#3244)", () => {
  it("an IOC on one record, one host, read by two parsers is not connective by tools", () => {
    const s = emptyState("c1");
    s.iocs.push({ ...ip });
    s.forensicTimeline.push({ ...h, severity: "Medium" }, { ...c, severity: "Medium" });
    expect(rankConnectiveIocs(s).map((a) => a.value)).not.toContain(IP);
    // Two different records still are.
    s.forensicTimeline[1] = { ...s.forensicTimeline[1], sourceRecordId: "evtx:security:784" };
    expect(rankConnectiveIocs(s).map((a) => a.value)).toContain(IP);
  });
});
