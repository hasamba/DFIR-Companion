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

// #3758: past the 200,000-group memory bound a new group was dropped before any rule saw it. A group whose
// first observation grades above Info (a tagger rule, or the importer's own grade) is now held, inside a
// second, smaller bound; an ordinary group is still dropped and counted.
describe("the traffic analytics group bound grades before it drops (#3758)", () => {
  const bounded = { groupsMax: 3, raisedGroupsMax: 1 };
  const late = (ip: string, minute: number, up = 1000) =>
    egressRow([pub(ip, up, 500)], {
      FlowStartTime: `2026-01-10T03:${String(minute).padStart(2, "0")}:00.000Z`,
    });

  it("without a scope the rule's flow past the bound is dropped (the control)", async () => {
    const r = await parseAzureTraffic(jsonl([...ordinary(3), late("203.0.113.50", 1)]), bounded);
    expect(to(r.events, "203.0.113.50")).toBeUndefined();
    expect(r.groupOverflow).toBe(1);
  });

  it("in scope the rule's flow past the bound is held and graded; an ordinary one is still dropped", async () => {
    const rows = [...ordinary(3), late("203.0.113.50", 1), netRow({ DestIp: "10.20.8.8" })];
    const r = await scoped(() => parseAzureTraffic(jsonl(rows), bounded));
    const flow = to(r.events, "203.0.113.50");
    expect(flow?.severity).toBe("High");
    expect(flow?.taggerRaisedFrom).toBe("Info");
    expect(to(r.events, "10.20.8.8")).toBeUndefined();
    expect(r.groupOverflow).toBe(1);
    expect(r.groups).toBe(4);
  });

  it("a later observation of a held group folds into it", async () => {
    const again = egressRow([pub("203.0.113.50", 1000, 500)], {
      FlowIntervalStartTime: "2026-01-10T04:00:00Z",
      FlowIntervalEndTime: "2026-01-10T04:30:00Z",
      FlowStartTime: "2026-01-10T04:05:00.000Z",
    });
    const r = await scoped(() =>
      parseAzureTraffic(jsonl([...ordinary(3), late("203.0.113.50", 1), again]), bounded),
    );
    expect(to(r.events, "203.0.113.50")?.count).toBe(2);
    expect(r.groupOverflow).toBe(0);
  });

  it("the extra room is bounded: past it a raised group is dropped too", async () => {
    const rows = [...ordinary(3), late("203.0.113.50", 1), late("203.0.113.60", 2)];
    const r = await scoped(() => parseAzureTraffic(jsonl(rows), bounded));
    expect(to(r.events, "203.0.113.50")?.severity).toBe("High");
    expect(to(r.events, "203.0.113.60")).toBeUndefined();
    expect(r.groupOverflow).toBe(1);
  });

  it("a flow the importer itself grades (>= 100 MiB egress) is held past the bound, no scope needed", async () => {
    const r = await parseAzureTraffic(jsonl([...ordinary(3), late("198.51.100.7", 1, 200 * MIB)]), bounded);
    expect(to(r.events, "198.51.100.7")?.severity).toBe("Medium");
    expect(r.groupOverflow).toBe(0);
  });

  it("a held group is graded again on its finished text: a raise that no longer matches is dropped", async () => {
    // The rule matches the one-observation text only; the second observation changes the count.
    const once = createPreGrader(
      compileRuleset({
        single: {
          any: [{ field: "description", contains: "; 1 observation(s)" }],
          severity: "High",
          tags: ["t"],
        },
      }),
    );
    const again = netRow({
      DestIp: "10.20.8.8",
      FlowIntervalStartTime: "2026-01-10T04:00:00Z",
      FlowIntervalEndTime: "2026-01-10T04:30:00Z",
      FlowStartTime: "2026-01-10T04:05:00.000Z",
    });
    const rows = [...ordinary(3), netRow({ DestIp: "10.20.8.8" }), again];
    const r = await runInImportPreGrade(once, () => parseAzureTraffic(jsonl(rows), bounded));
    const flow = [...r.events, ...r.overflow].find((e) => e.dstIp === "10.20.8.8");
    expect(flow?.count).toBe(2);
    expect(flow?.severity).toBe("Info");
    expect(flow?.taggerRaisedFrom).toBeUndefined();
  });
});
