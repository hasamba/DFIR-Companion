import { describe, it, expect } from "vitest";
import { evtxRecordIdentity } from "../../src/analysis/evtxRecordId.js";
import { parseHayabusaTimeline } from "../../src/analysis/hayabusaImport.js";
import { parseChainsawReport } from "../../src/analysis/chainsawImport.js";
import { correlateEvents } from "../../src/analysis/correlate.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// The same physical Windows record, read by two different parsers (#688). An analyst who runs
// Hayabusa over Security.evtx and later runs Chainsaw over the SAME file must not end up with two
// timeline rows for one logon.
const CHANNEL = "Security";
const RECORD_ID = "884213";
const HOST = "WS-01";

function ev(over: Partial<ForensicEvent> & { id: string }): ForensicEvent {
  return {
    timestamp: "2026-05-26T12:00:00Z",
    description: "event",
    severity: "High",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    ...over,
  };
}

describe("evtxRecordIdentity", () => {
  it("mints a channel-scoped identity, lowercasing the channel", () => {
    expect(evtxRecordIdentity("Security", "884213")).toBe("evtx:security:884213");
    expect(evtxRecordIdentity("security", 884213)).toBe("evtx:security:884213");
  });

  it("refuses a half identity — both parts must be there", () => {
    expect(evtxRecordIdentity("", "884213")).toBeUndefined();
    expect(evtxRecordIdentity("Security", "")).toBeUndefined();
    expect(evtxRecordIdentity("Security", undefined)).toBeUndefined();
  });

  it("refuses a record id that is not a plain number, including a parser's placeholder zero", () => {
    expect(evtxRecordIdentity("Security", "abc")).toBeUndefined();
    expect(evtxRecordIdentity("Security", "12-34")).toBeUndefined();
    expect(evtxRecordIdentity("Security", "0")).toBeUndefined();
    expect(evtxRecordIdentity("Security", "000")).toBeUndefined();
  });

  it("keeps different channels on one host apart", () => {
    expect(evtxRecordIdentity("Security", "7")).not.toBe(evtxRecordIdentity("System", "7"));
  });
});

describe("the EVTX importers mint the record identity", () => {
  it("Hayabusa reads it from the RecordID column of a csv-timeline", () => {
    const csv = [
      "Timestamp,RuleTitle,Level,Computer,Channel,EventID,RecordID,Details",
      `2026-05-26 12:00:00.000 +00:00,Suspicious Logon,high,${HOST},${CHANNEL},4624,${RECORD_ID},TgtUser: bob`,
    ].join("\n");
    const parsed = parseHayabusaTimeline(csv);
    expect(parsed.events).toHaveLength(1);
    expect(parsed.events[0].sourceRecordId).toBe(`evtx:security:${RECORD_ID}`);
  });

  it("Chainsaw reads it from the raw Event.System block it embeds", () => {
    const hunt = JSON.stringify([
      {
        group: "Sigma",
        name: "Suspicious Logon",
        level: "high",
        timestamp: "2026-05-26T12:00:00Z",
        document: {
          data: {
            Event: {
              System: {
                EventID: 4624,
                Channel: CHANNEL,
                Computer: HOST,
                EventRecordID: RECORD_ID,
                TimeCreated: { SystemTime: "2026-05-26T12:00:00Z" },
              },
              EventData: { TargetUserName: "bob" },
            },
          },
        },
      },
    ]);
    const parsed = parseChainsawReport(hunt);
    expect(parsed.events).toHaveLength(1);
    expect(parsed.events[0].sourceRecordId).toBe(`evtx:security:${RECORD_ID}`);
  });

  it("does NOT claim a record identity for an aggregated group, which stands for many records", () => {
    const rows = [1, 2, 3].map(
      (n) =>
        `2026-05-26 12:00:0${n}.000 +00:00,Repeated Logon Failure,low,${HOST},${CHANNEL},4625,${90000 + n},TgtUser: bob`,
    );
    const csv = ["Timestamp,RuleTitle,Level,Computer,Channel,EventID,RecordID,Details", ...rows].join("\n");
    const parsed = parseHayabusaTimeline(csv, { aggregate: true });
    expect(parsed.events).toHaveLength(1);
    expect(parsed.events[0].count).toBe(3);
    expect(parsed.events[0].sourceRecordId).toBeUndefined();
  });
});

describe("correlateEvents folds one record read by two parsers into one row (#688)", () => {
  const identity = `evtx:security:${RECORD_ID}`;

  it("merges the Hayabusa row and the Chainsaw row, keeping both tools as sources", () => {
    const hayabusa = ev({
      id: "h1e1",
      description: "Hayabusa: Suspicious Logon (EID 4624 Security) — TgtUser=bob",
      severity: "High",
      asset: HOST,
      sources: ["Hayabusa"],
      sourceRecordId: identity,
      mitreTechniques: ["T1078"],
    });
    const chainsaw = ev({
      id: "c2e1",
      description: "Sigma - Suspicious Logon: Logon by bob",
      severity: "Medium",
      asset: HOST,
      sources: ["Chainsaw"],
      sourceRecordId: identity,
      mitreTechniques: ["T1021"],
    });
    const merged = correlateEvents([hayabusa, chainsaw]);
    expect(merged).toHaveLength(1);
    expect(merged[0].sources?.sort()).toEqual(["Chainsaw", "Hayabusa"]);
    // The more severe reading supplies the shown text; nothing is silently downgraded.
    expect(merged[0].severity).toBe("High");
    expect(merged[0].mitreTechniques.sort()).toEqual(["T1021", "T1078"]);
  });

  // #1477: the Velociraptor importer recognised this record as the case's own collector at work
  // (SYSTEM, engine-written script path under the Tools tree) and graded it Info with
  // origin:collector; Chainsaw read the SAME record and graded the AdjPriv text High. One physical
  // record is one observation, and the collector fact came from the record's own engine fields, so
  // the merged row keeps the Info and the origin whichever reading's text wins primary. Otherwise
  // the High reading became primary, the origin was dropped, and the row reached synthesis.
  it("keeps a collector-origin Info when another parser's High reading of the SAME record wins primary", () => {
    const velo = ev({
      id: "v1e1",
      description:
        "Velociraptor [Windows.Sigma.Base] Sigma: Potential WinAPI Calls — ScriptBlock: Add-Type AdjPriv",
      severity: "Info",
      origin: "collector",
      asset: HOST,
      sources: ["Velociraptor"],
      sourceRecordId: identity,
    });
    const chainsaw = ev({
      id: "c2e1",
      description:
        "[Windows.EventLogs.Chainsaw] Chainsaw/Sigma: Potential WinAPI Calls Via PowerShell Scripts - PowerShell Script block logged (EID 4104) - ScriptBlockText=Add-Type -MemberDefinition $signature -Name AdjPriv",
      severity: "High",
      asset: HOST,
      sources: ["Chainsaw"],
      sourceRecordId: identity,
      mitreTechniques: ["T1134.001"],
    });
    for (const order of [
      [velo, chainsaw],
      [chainsaw, velo],
    ]) {
      const merged = correlateEvents(order);
      expect(merged).toHaveLength(1);
      expect(merged[0].severity).toBe("Info");
      expect(merged[0].origin).toBe("collector");
      expect(merged[0].sources?.sort()).toEqual(["Chainsaw", "Velociraptor"]);
      expect(merged[0].mitreTechniques).toEqual(["T1134.001"]); // still described, just not graded
    }
  });

  // A group joined on anything OTHER than the record identity holds different records, and one
  // collector row says nothing about the others' grade.
  it("does NOT lower a High that merged with a collector row on a shared hash rather than the record", () => {
    const sha = "a".repeat(64);
    const collector = ev({
      id: "v1",
      description: "Velociraptor [Windows.Sigma.Base] Sigma: tool run — thor64-lite.exe",
      severity: "Info",
      origin: "collector",
      asset: HOST,
      sources: ["Velociraptor"],
      sha256: sha,
      timestamp: "2026-05-26T12:00:00Z",
    });
    const intruder = ev({
      id: "c1",
      description: "Sigma - Suspicious process: C:\\Users\\Public\\thor64-lite.exe",
      severity: "High",
      asset: HOST,
      sources: ["Chainsaw"],
      sha256: sha,
      timestamp: "2026-05-26T12:00:01Z",
    });
    const merged = correlateEvents([collector, intruder]);
    const high = merged.find((e) => e.severity === "High");
    expect(high).toBeDefined();
    expect(merged.every((e) => e.origin !== "collector" || e.severity === "Info")).toBe(true);
  });

  it("keeps the SAME record on two hosts as two events", () => {
    const a = ev({ id: "h1", asset: "WS-01", sources: ["Hayabusa"], sourceRecordId: identity });
    const b = ev({ id: "c1", asset: "WS-02", sources: ["Chainsaw"], sourceRecordId: identity });
    expect(correlateEvents([a, b])).toHaveLength(2);
  });

  it("keeps TWO detections from the SAME parser on one record as two events", () => {
    // Two Sigma rules can match one 4688. They are two findings, not a duplicate — merging them
    // would delete one outright.
    const first = ev({
      id: "h1",
      description: "Hayabusa: LOLBin Execution (EID 4688 Security)",
      asset: HOST,
      sources: ["Hayabusa"],
      sourceRecordId: identity,
    });
    const second = ev({
      id: "h2",
      description: "Hayabusa: Suspicious Parent Process (EID 4688 Security)",
      asset: HOST,
      sources: ["Hayabusa"],
      sourceRecordId: identity,
    });
    expect(correlateEvents([first, second])).toHaveLength(2);
  });

  it("merges only ONE row per parser, leaving that parser's second detection standing", () => {
    const hayaA = ev({
      id: "h1",
      description: "Hayabusa: LOLBin Execution",
      asset: HOST,
      sources: ["Hayabusa"],
      sourceRecordId: identity,
    });
    const hayaB = ev({
      id: "h2",
      description: "Hayabusa: Suspicious Parent Process",
      asset: HOST,
      sources: ["Hayabusa"],
      sourceRecordId: identity,
    });
    const chainsaw = ev({
      id: "c1",
      description: "Sigma - LOLBin: rundll32 launched",
      asset: HOST,
      sources: ["Chainsaw"],
      sourceRecordId: identity,
    });
    const merged = correlateEvents([hayaA, hayaB, chainsaw]);
    expect(merged).toHaveLength(2);
    const withBoth = merged.find((e) => (e.sources ?? []).includes("Chainsaw"))!;
    expect(withBoth.sources?.sort()).toEqual(["Chainsaw", "Hayabusa"]);
  });

  it("is idempotent — a second pass does not absorb the surviving same-parser detection", () => {
    // The merged row carries [Hayabusa, Chainsaw] and the leftover detection carries [Hayabusa].
    // Judged on whole source SETS those look like two different parsers, and the next state merge
    // would union them and delete a real finding. Overlap is what keeps the second pass a no-op.
    const evs = [
      ev({
        id: "h1",
        description: "Hayabusa: LOLBin",
        asset: HOST,
        sources: ["Hayabusa"],
        sourceRecordId: identity,
      }),
      ev({
        id: "h2",
        description: "Hayabusa: Suspicious parent",
        asset: HOST,
        sources: ["Hayabusa"],
        sourceRecordId: identity,
      }),
      ev({
        id: "c1",
        description: "Sigma - LOLBin",
        asset: HOST,
        sources: ["Chainsaw"],
        sourceRecordId: identity,
      }),
    ];
    const once = correlateEvents(evs);
    expect(once).toHaveLength(2);
    const twice = correlateEvents(once);
    expect(twice).toHaveLength(2);
    expect(twice.map((e) => e.description).sort()).toEqual(once.map((e) => e.description).sort());
  });

  it("keeps a record NUMBER reused after a log clear apart", () => {
    // EventRecordID is a per-channel counter that restarts when the log is cleared, so a capture
    // from before the clear and one from after hold the same host + channel + number for unrelated
    // events — precisely the pair an analyst holds when investigating the clear itself.
    const before = ev({
      id: "h1",
      timestamp: "2024-01-02T03:04:05Z",
      description: "Hayabusa: old logon",
      asset: HOST,
      sources: ["Hayabusa"],
      sourceRecordId: "evtx:security:1",
    });
    const after = ev({
      id: "c1",
      timestamp: "2026-05-26T12:00:00Z",
      description: "Sigma - fresh logon",
      asset: HOST,
      sources: ["Chainsaw"],
      sourceRecordId: "evtx:security:1",
    });
    expect(correlateEvents([before, after])).toHaveLength(2);
  });

  // #3201: both sides of a log clear, each read by two parsers. Every member used to be compared
  // only with the bucket's first member, so the second record's two readings never met.
  describe("both sides of a reused record number, each read by two parsers (#3201)", () => {
    const reused = "evtx:security:783";
    const OLD = "2024-01-02T03:04:05Z";
    const NEW = "2026-05-26T12:00:00Z";
    const h1 = ev({
      id: "h1",
      timestamp: OLD,
      description: "Hayabusa: old logon",
      asset: "WS-A",
      sources: ["Hayabusa"],
      sourceRecordId: reused,
    });
    const c1 = ev({
      id: "c1",
      timestamp: OLD,
      description: "Sigma - old logon",
      asset: "WS-A",
      sources: ["Chainsaw"],
      sourceRecordId: reused,
    });
    const h2 = ev({
      id: "h2",
      timestamp: NEW,
      description: "Hayabusa: fresh logon",
      asset: "WS-A",
      sources: ["Hayabusa"],
      sourceRecordId: reused,
    });
    const c2 = ev({
      id: "c2",
      timestamp: NEW,
      description: "Sigma - fresh logon",
      asset: "WS-A",
      sources: ["Chainsaw"],
      sourceRecordId: reused,
    });

    it("gives one row per physical record, each carrying both parsers, in every order", () => {
      for (const order of [
        [h1, c1, h2, c2],
        [h1, h2, c1, c2],
        [c1, h2, c2, h1],
        [c2, h1, c1, h2],
      ]) {
        const out = correlateEvents(order);
        expect(out).toHaveLength(2);
        for (const row of out) expect([...(row.sources ?? [])].sort()).toEqual(["Chainsaw", "Hayabusa"]);
        expect(out.map((e) => e.timestamp).sort()).toEqual([OLD, NEW]);
        expect(correlateEvents(out)).toHaveLength(2);
      }
    });

    it("still keeps a parser's second detection of one record apart", () => {
      const h1b = ev({
        id: "h1b",
        timestamp: OLD,
        description: "Hayabusa: suspicious parent",
        asset: "WS-A",
        sources: ["Hayabusa"],
        sourceRecordId: reused,
      });
      const out = correlateEvents([h1, h1b, c1]);
      expect(out).toHaveLength(2);
      expect(correlateEvents(out)).toHaveLength(2);
    });
  });

  it("does not merge on record identity alone when an event carries no time", () => {
    const dated = ev({ id: "h1", asset: HOST, sources: ["Hayabusa"], sourceRecordId: identity });
    const undated = ev({
      id: "c1",
      timestamp: "",
      asset: HOST,
      sources: ["Chainsaw"],
      sourceRecordId: identity,
    });
    expect(correlateEvents([dated, undated])).toHaveLength(2);
  });

  it("leaves events without a record identity to the existing correlation steps", () => {
    const a = ev({ id: "a1", description: "one thing", asset: HOST, sources: ["Hayabusa"] });
    const b = ev({ id: "b1", description: "another thing", asset: HOST, sources: ["Chainsaw"] });
    expect(correlateEvents([a, b])).toHaveLength(2);
  });
});
