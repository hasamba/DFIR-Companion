import { describe, it, expect } from "vitest";
import { correlateEvents } from "../../src/analysis/correlate.js";
import {
  corroborationLabel,
  groundAndScoreFindings,
  SINGLE_SOURCE_CONFIDENCE_CAP,
} from "../../src/analysis/findingGrounding.js";
import { independentToolCount } from "../../src/analysis/observationCount.js";
import { intelRetirementReview } from "../../src/analysis/intelRetirement.js";
import { emptyState, type Finding, type ForensicEvent } from "../../src/analysis/stateTypes.js";

// #3203: one record read by two parsers is one observation. Counting it as two-tool corroboration
// lifted a single-source finding over its 65 cap and labelled it "2 tools".
const HOST = "WS-A";
const T = "2026-05-26T12:00:00Z";
const REC = "evtx:security:5000";

function ev(over: Partial<ForensicEvent> & { id: string }): ForensicEvent {
  return {
    timestamp: T,
    description: "event",
    severity: "High",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    asset: HOST,
    ...over,
  };
}

const hayabusa = ev({
  id: "h",
  description: "Hayabusa: process creation (EID 4688)",
  sources: ["Hayabusa"],
  sourceRecordId: REC,
  pid: 4242,
});
const chainsaw = ev({
  id: "c",
  description: "Sigma - process creation",
  sources: ["Chainsaw"],
  sourceRecordId: REC,
  pid: 4242,
});
const edr = ev({
  id: "x",
  description: "CrowdStrike: process launched by alice",
  sources: ["CrowdStrike"],
  pid: 4242,
});

function ground(events: ForensicEvent[]): Finding {
  const finding: Finding = {
    id: "f1",
    severity: "High",
    title: "Suspicious process",
    description: "",
    relatedIocs: [],
    relatedEventIds: events.map((e) => e.id),
    sourceScreenshots: [],
    mitreTechniques: [],
    firstSeen: "",
    lastUpdated: "",
    status: "open",
    confidence: 90,
  };
  return groundAndScoreFindings({
    findings: [finding],
    scopedEvents: events,
    iocs: [],
    graphLinkedEventIds: new Set(),
  })[0];
}

describe("independentToolCount — union-find over tool names (#3203, #3244)", () => {
  it("one record read by two parsers, merged → 1 independent, 2 readings", () => {
    const merged = correlateEvents([
      { ...hayabusa, pid: undefined },
      { ...chainsaw, pid: undefined },
    ]);
    expect(merged).toHaveLength(1);
    expect(independentToolCount(merged)).toEqual({ independent: 1, readings: 2 });
  });

  it("the same two rows unmerged → 1", () => {
    expect(independentToolCount([hayabusa, chainsaw]).independent).toBe(1);
  });

  it("H on record A and C on record B → 2", () => {
    expect(
      independentToolCount([hayabusa, { ...chainsaw, sourceRecordId: "evtx:security:5001" }]).independent,
    ).toBe(2);
  });

  it("H on record A plus a merged H+C row on record B → 1", () => {
    const b = {
      ...hayabusa,
      id: "hb",
      sourceRecordId: "evtx:security:6000",
      sources: ["Hayabusa", "Chainsaw"],
      recordReaders: ["Chainsaw", "Hayabusa"],
    };
    expect(independentToolCount([hayabusa, b]).independent).toBe(1);
  });

  it("a Hayabusa row merged with an EDR row on host+pid, readers [Hayabusa] → 2", () => {
    const row = { ...hayabusa, sources: ["Hayabusa", "CrowdStrike"], recordReaders: ["Hayabusa"] };
    expect(independentToolCount([row]).independent).toBe(2);
  });

  it("the same record number years apart (log clear) is two records → 2", () => {
    expect(
      independentToolCount([hayabusa, { ...chainsaw, timestamp: "2024-01-02T03:04:05Z" }]).independent,
    ).toBe(2);
  });

  it("a legacy merged H+C row with no lineage keeps today's count → 2", () => {
    expect(independentToolCount([{ ...hayabusa, sources: ["Hayabusa", "Chainsaw"] }]).independent).toBe(2);
  });

  it("ignores a stale reader the row no longer names as a source", () => {
    expect(independentToolCount([{ ...hayabusa, recordReaders: ["Hayabusa", "Ghost"] }])).toEqual({
      independent: 1,
      readings: 1,
    });
  });
});

describe("correlate records which tools read the row's own record", () => {
  it("a record merge carries both parsers, and a second pass keeps them", () => {
    const once = correlateEvents([
      { ...hayabusa, pid: undefined },
      { ...chainsaw, pid: undefined },
    ]);
    expect(once[0].recordReaders).toEqual(["Chainsaw", "Hayabusa"]);
    expect(correlateEvents(once)[0].recordReaders).toEqual(["Chainsaw", "Hayabusa"]);
  });

  it("a host+pid merge with an EDR does not add the EDR to the readers", () => {
    // Critical, so the Hayabusa reading is the primary and the row keeps its record id.
    const crit = { ...hayabusa, severity: "Critical" as const };
    const out = correlateEvents([crit, edr]);
    expect(out).toHaveLength(1);
    expect(out[0].sourceRecordId).toBe(REC);
    expect([...(out[0].sources ?? [])].sort()).toEqual(["CrowdStrike", "Hayabusa"]);
    expect(out[0].recordReaders).toEqual(["Hayabusa"]);
    // Chainsaw then joins on the record: it becomes a reader, the EDR never does → 2 independent.
    const staged = correlateEvents([...out, chainsaw]);
    expect(staged).toHaveLength(1);
    expect(staged[0].recordReaders).toEqual(["Chainsaw", "Hayabusa"]);
    expect(independentToolCount(staged)).toEqual({ independent: 2, readings: 3 });
    expect(ground(staged).confidence).toBe(90);
  });

  it("an EDR primary keeps no record id, but the lineage of the Hayabusa member survives (#3260)", () => {
    const out = correlateEvents([hayabusa, edr]);
    expect(out).toHaveLength(1);
    expect(out[0].sourceRecordId).toBeUndefined();
    expect(out[0].recordReaders).toEqual(["Hayabusa"]);
    expect(out[0].recordReadersRecordId).toBe(REC);
    expect(independentToolCount(out).independent).toBe(2);
  });

  it("a member on another record is not a reader, and no stale list rides on the primary", () => {
    const stale = {
      ...hayabusa,
      sourceRecordId: undefined,
      recordReaders: ["Hayabusa", "Chainsaw"],
      severity: "Critical" as const,
    };
    const out = correlateEvents([stale, edr]);
    expect(out).toHaveLength(1);
    expect(out[0].recordReaders).toBeUndefined();
  });
});

describe("grounding: one record read twice is one observation (#3203)", () => {
  it("(a) one Hayabusa row → capped at 65", () => {
    expect(ground([hayabusa]).confidence).toBe(SINGLE_SOURCE_CONFIDENCE_CAP);
  });

  it("(b) Hayabusa + Chainsaw merged → 65, 2 tools named, 1 independent, label says 1 record", () => {
    const merged = correlateEvents([
      { ...hayabusa, pid: undefined },
      { ...chainsaw, pid: undefined },
    ]);
    const out = ground(merged);
    expect(out.confidence).toBe(SINGLE_SOURCE_CONFIDENCE_CAP);
    expect(out.corroboration).toMatchObject({ distinctTools: 2, independentTools: 1 });
    expect(corroborationLabel(out)).toContain("2 tools (1 record)");
    expect(corroborationLabel(out)).toContain("uncorroborated");
  });

  it("(c) the two rows unmerged, both cited → 65", () => {
    expect(ground([hayabusa, chainsaw]).confidence).toBe(SINGLE_SOURCE_CONFIDENCE_CAP);
  });

  it("(d) a Hayabusa 4688 + CrowdStrike host+pid merge stays genuinely corroborated → 90", () => {
    const out = ground(correlateEvents([hayabusa, edr]));
    expect(out.confidence).toBe(90);
    expect(out.corroboration?.independentTools).toBe(2);
  });

  it("(e) two different records from H and C → 90", () => {
    expect(ground([hayabusa, { ...chainsaw, sourceRecordId: "evtx:security:5001" }]).confidence).toBe(90);
  });

  it("(f) the same record number years apart (log clear) → 90", () => {
    expect(ground([hayabusa, { ...chainsaw, timestamp: "2024-01-02T03:04:05Z" }]).confidence).toBe(90);
  });

  it("(g) staged ingest: Hayabusa+EDR first, then Chainsaw on Hayabusa's record → 90, in both orders", () => {
    const a = correlateEvents([...correlateEvents([hayabusa, edr]), chainsaw]);
    expect(ground(a).confidence).toBe(90);
    const b = correlateEvents([...correlateEvents([hayabusa, chainsaw]), edr]);
    expect(ground(b).confidence).toBe(90);
  });

  it("(g) a legacy merged H+C row with no lineage keeps today's 90 (the stated gap)", () => {
    const legacy = { ...hayabusa, pid: undefined, sources: ["Hayabusa", "Chainsaw"] };
    expect(ground([legacy]).confidence).toBe(90);
  });

  it("a placeholder source is still counted as before — only a shared record lowers the count", () => {
    const thor = ev({ id: "t", sources: ["THOR"] });
    const unknown = ev({ id: "u", description: "older row", sources: ["unknown source"] });
    const out = ground([thor, unknown]);
    expect(out.corroboration).toMatchObject({ distinctTools: 2, independentTools: 2 });
    expect(out.confidence).toBe(90);
    expect(corroborationLabel(out)).not.toMatch(/record|independent/);
  });

  it("three tools, two of them one record: labelled '3 tools (2 independent)', not '2 records'", () => {
    const crit = { ...hayabusa, severity: "Critical" as const };
    const staged = correlateEvents([...correlateEvents([crit, edr]), chainsaw]);
    const out = ground(staged);
    expect(out.corroboration).toMatchObject({ distinctTools: 3, independentTools: 2 });
    expect(corroborationLabel(out)).toContain("3 tools (2 independent)");
  });

  it("a finding persisted before the field existed is labelled from its tool names", () => {
    const old: Finding = {
      ...ground([hayabusa]),
      corroboration: { distinctTools: 2, distinctHosts: 1, intelSources: 0, graphLinked: false },
    };
    expect(corroborationLabel(old)).toBe("2 tools / 1 host");
  });
});

describe("intel retirement: one record read twice does not stand on its own (#3203)", () => {
  it("a finding whose only other corroboration is one record read twice does not stand", () => {
    const T0 = "2026-06-01T00:00:00.000Z";
    const s = emptyState("c1");
    s.iocs.push({
      id: "i1",
      type: "ip",
      value: "198.51.100.10",
      firstSeen: T0,
      enrichments: [
        {
          source: "OpenCTI",
          verdict: "malicious",
          fetchedAt: T0,
          assertionId: "a1",
          status: "revoked",
          revoked: true,
        },
      ],
    });
    s.findings.push({
      id: "f1",
      severity: "High",
      title: "C2 beacon",
      description: "d",
      relatedIocs: ["i1"],
      sourceScreenshots: [],
      mitreTechniques: [],
      firstSeen: T0,
      lastUpdated: T0,
      status: "open",
      corroboration: {
        distinctTools: 2,
        independentTools: 1,
        distinctHosts: 1,
        intelSources: 1,
        graphLinked: false,
      },
    });
    const r = intelRetirementReview(s, "2026-06-02T00:00:00.000Z");
    expect(r.items).toHaveLength(1);
    expect(r.items[0].recommendation).toContain(
      "(2 tools (1 independent), 1 host) does not stand on its own",
    );
  });
});

describe("an EDR row that becomes primary keeps the record lineage (#3260)", () => {
  const FQ = "ws-a.example.test";
  const h = { ...hayabusa, asset: FQ };
  const c = { ...chainsaw, asset: FQ };
  const x = { ...edr, asset: FQ };

  function expectLineage(out: ForensicEvent[]): void {
    expect(out).toHaveLength(1);
    expect(out[0].id).toBe("x"); // the EDR text is shown
    expect(out[0].sourceRecordId).toBeUndefined(); // never borrowed
    expect(out[0].recordReaders).toEqual(["Chainsaw", "Hayabusa"]);
    expect(out[0].recordReadersRecordId).toBe(REC);
    expect(independentToolCount(out)).toEqual({ independent: 2, readings: 3 });
  }

  it("staged: Hayabusa+Chainsaw merged first, then the EDR → 2 independent, not 3", () => {
    expectLineage(correlateEvents([...correlateEvents([h, c]), x]));
  });

  it("the same three rows in one call → the same result", () => {
    expectLineage(correlateEvents([h, c, x]));
  });

  it("correlating the result again changes nothing", () => {
    const once = correlateEvents([...correlateEvents([h, c]), x]);
    expect(correlateEvents(once)).toEqual(once);
  });

  it("an EDR primary with no record-bearing member carries no lineage", () => {
    const other = { ...x, id: "x2", description: "CrowdStrike: child process", sources: ["Defender"] };
    const out = correlateEvents([x, other]);
    expect(out).toHaveLength(1);
    expect(out[0].recordReaders).toBeUndefined();
    expect(out[0].recordReadersRecordId).toBeUndefined();
  });

  it("the lineage survives a second merge with another EDR alert on the same pid", () => {
    const merged = correlateEvents([...correlateEvents([h, c]), x]);
    const alert = { ...x, id: "x2", description: "Defender: suspicious process", sources: ["Defender"] };
    const out = correlateEvents([...merged, alert]);
    expect(out).toHaveLength(1);
    expect(out[0].recordReaders).toEqual(["Chainsaw", "Hayabusa"]);
    expect(out[0].recordReadersRecordId).toBe(REC);
    expect(out[0].sourceRecordId).toBeUndefined();
    expect(independentToolCount(out).independent).toBe(3);
  });

  it("a third parser's reading of the record does not join through the record step", () => {
    const merged = correlateEvents([...correlateEvents([h, c]), x]);
    const third = ev({
      id: "e",
      description: "EvtxECmd: 4688 process created",
      sources: ["EvtxECmd"],
      sourceRecordId: REC,
      asset: FQ,
    }); // no pid: only the record id could join it
    const out = correlateEvents([...merged, third]);
    expect(out).toHaveLength(2);
    expect(out.find((e) => e.id === "e")?.sourceRecordId).toBe(REC);
  });

  it("a primary with its own record id keeps today's lineage and no borrowed field", () => {
    const crit = { ...h, severity: "Critical" as const };
    const out = correlateEvents([crit, c, x]);
    expect(out).toHaveLength(1);
    expect(out[0].sourceRecordId).toBe(REC);
    expect(out[0].recordReaders).toEqual(["Chainsaw", "Hayabusa"]);
    expect(out[0].recordReadersRecordId).toBeUndefined();
  });
});
