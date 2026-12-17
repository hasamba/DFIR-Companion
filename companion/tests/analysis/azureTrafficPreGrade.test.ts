import { describe, it, expect } from "vitest";
import { createPreGrader } from "../../src/analysis/cloudStreamPreGrade.js";
import { runInImportPreGrade } from "../../src/analysis/importPreGradeScope.js";
import { compileRuleset } from "../../src/analysis/taggerRules.js";
import { parseAzureTraffic } from "../../src/analysis/azureTrafficFile.js";
import { raiseTrafficFlow } from "../../src/analysis/azureThreatMerge.js";
import type { SiemEvent } from "../../src/analysis/siemImport.js";
import { egressRow, ipRow, jsonl, netRow, pub } from "../helpers/azureTrafficFixtures.js";

// #3753: the traffic analytics importer re-grades each flow group from its flow facts just before its
// own cut. That re-grade overwrote a severity the import-time tagger pre-grade (#3727) raised, kept a
// stale "raised by the tagger" marker, and let the cut drop the flow. Synthetic data only: 10.x and
// RFC 5737 addresses, invented VM names.

const RULES = compileRuleset({
  watched_peer: {
    any: [{ field: "dstIp", equals: "203.0.113.50" }],
    severity: "High",
    mitre: ["T1071"],
    tags: ["watched"],
  },
  medium_peer: {
    any: [{ field: "dstIp", equals: "203.0.113.60" }],
    severity: "Medium",
    tags: ["watched"],
  },
  final_text: {
    any: [{ field: "description", contains: "vm-ledger7" }],
    severity: "High",
    tags: ["text"],
  },
  placeholder_only: {
    all: [
      { field: "dstIp", equals: "203.0.113.77" },
      { field: "description", exists: false },
    ],
    severity: "High",
    tags: ["placeholder"],
  },
  evil_vm: {
    any: [{ field: "asset", contains: "vm-evil" }],
    severity: "High",
    tags: ["vm"],
  },
});
const grader = createPreGrader(RULES);
const scoped = <T>(fn: () => Promise<T>): Promise<T> => runInImportPreGrade(grader, fn);

const MIB = 1024 ** 2;

/** N ordinary intra-VNet flows, each its own group, all timed after the watched one. */
const ordinary = (n: number) =>
  Array.from({ length: n }, (_, i) =>
    netRow({
      DestIp: `10.20.3.${i + 1}`,
      FlowStartTime: `2026-01-10T02:${String(20 + i).padStart(2, "0")}:00.000Z`,
    }),
  );
/** One allowed egress flow to `ip`, timed before every ordinary flow. */
const egress = (ip: string, up = 1000) =>
  egressRow([pub(ip, up, 500)], { FlowStartTime: "2026-01-10T02:01:00.000Z" });
const to = (events: SiemEvent[], ip: string) => events.find((e) => e.dstIp === ip);

describe("the traffic analytics re-grade keeps the tagger's pre-grade (#3753)", () => {
  it("without a scope the rule's flow is Info and the cut sends it to overflow (the control)", async () => {
    const r = await parseAzureTraffic(jsonl([egress("203.0.113.50"), ...ordinary(3)]), { maxEvents: 3 });
    expect(to(r.events, "203.0.113.50")).toBeUndefined();
    const over = to(r.overflow, "203.0.113.50");
    expect(over?.severity).toBe("Info");
    expect(over?.taggerRaisedFrom).toBeUndefined();
  });

  it("in scope the rule's flow is High, marked raised from Info, and survives the cut", async () => {
    const r = await scoped(() =>
      parseAzureTraffic(jsonl([egress("203.0.113.50"), ...ordinary(3)]), { maxEvents: 3 }),
    );
    const flow = to(r.events, "203.0.113.50");
    expect(flow?.severity).toBe("High");
    expect(flow?.taggerRaisedFrom).toBe("Info");
    expect(flow?.mitreTechniques).toContain("T1071");
    expect(flow?.description).toMatch(/^Azure traffic analytics flow: /); // the final text, not ""
    expect(to(r.overflow, "203.0.113.50")).toBeUndefined();
  });

  it("an own grade below the rule's is raised, and the marker names the own grade", async () => {
    // >= 100 MiB to an external peer: the importer's own grade is Medium.
    const r = await scoped(() => parseAzureTraffic(jsonl([egress("203.0.113.50", 200 * MIB)])));
    const flow = to(r.events, "203.0.113.50");
    expect(flow?.severity).toBe("High");
    expect(flow?.taggerRaisedFrom).toBe("Medium");
    expect(flow?.description).toContain("Graded: ");
  });

  it("an own grade at or above the rule's is kept, with no marker", async () => {
    // An allowed flow to a same-file threat address is High; the rule for that peer is only Medium.
    const rows = [
      egress("203.0.113.60"),
      ipRow({ Ip: "203.0.113.60", ThreatType: "C2", ThreatDescription: "test indicator" }),
    ];
    const r = await scoped(() => parseAzureTraffic(jsonl(rows)));
    const flow = r.events.find((e) => e.dstIp === "203.0.113.60" && e.description.includes("flow:"));
    expect(flow?.severity).toBe("High");
    expect(flow?.taggerRaisedFrom).toBeUndefined();
  });

  it("a rule on the group's final text grades the flow before the cut", async () => {
    const watched = netRow({
      DestIp: "10.20.9.9",
      DestVm: "rg-lab/vm-ledger7",
      FlowStartTime: "2026-01-10T02:01:00.000Z",
    });
    const r = await scoped(() => parseAzureTraffic(jsonl([watched, ...ordinary(3)]), { maxEvents: 3 }));
    const flow = to(r.events, "10.20.9.9");
    expect(flow?.severity).toBe("High");
    expect(flow?.taggerRaisedFrom).toBe("Info");
  });

  it("a rule that only matches an observation's empty placeholder text raises nothing", async () => {
    const r = await scoped(() => parseAzureTraffic(jsonl([egress("203.0.113.77")])));
    const flow = to(r.events, "203.0.113.77");
    expect(flow?.severity).toBe("Info");
    expect(flow?.taggerRaisedFrom).toBeUndefined();
  });

  it("a rule matching a later observation's VM does not drop the group's flow envelope", async () => {
    const first = netRow({ DestIp: "10.20.4.4", FlowStartTime: "2026-01-10T02:05:00.000Z" });
    const second = netRow({
      DestIp: "10.20.4.4",
      SrcVm: "rg-lab/vm-evil",
      FlowIntervalStartTime: "2026-01-10T03:00:00Z",
      FlowIntervalEndTime: "2026-01-10T03:30:00Z",
      FlowStartTime: "2026-01-10T03:05:00.000Z",
    });
    const r = await scoped(() => parseAzureTraffic(jsonl([first, second])));
    const flow = to(r.events, "10.20.4.4");
    expect(flow?.count).toBe(2);
    expect(flow?.canonical?.event.type).toBe("flow");
    expect(flow?.canonical?.network?.destination?.address).toBe("10.20.4.4");
  });

  it("a threat-intelligence row is still pre-graded", async () => {
    const r = await scoped(() =>
      parseAzureTraffic(jsonl([ipRow({ Ip: "203.0.113.50", ThreatType: "Other", ThreatDescription: "x" })])),
    );
    const row = r.events.find((e) => e.description.includes("threat intelligence"));
    expect(row?.severity).toBe("High");
    expect(row?.taggerRaisedFrom).toBe("Low");
  });
});

describe("the cross-upload threat join keeps a tagger raise (#3724 path, #3753)", () => {
  it("never lowers a tagger-raised flow and keeps its marker", async () => {
    const r = await scoped(() => parseAzureTraffic(jsonl([egress("203.0.113.50")])));
    const flow = to(r.events, "203.0.113.50")!;
    expect(flow.severity).toBe("High");
    const raised = raiseTrafficFlow(
      { ...flow, relatedFindingIds: [], sourceScreenshots: [] },
      new Map([["203.0.113.50", "Botnet (traffic analytics threat intelligence)"]]),
      "case",
    );
    expect(raised?.severity).toBe("High");
    expect(raised?.taggerRaisedFrom).toBe("Info");
  });
});
