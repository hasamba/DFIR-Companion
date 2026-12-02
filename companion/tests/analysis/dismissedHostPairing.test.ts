import { describe, it, expect } from "vitest";
import { machineKeyer, sameMachine } from "../../src/analysis/correlateHost.js";
import { findPrecursorGroups } from "../../src/analysis/ransomwarePrecursor.js";
import { collectSatisfiedBy, type OpenCollectTarget } from "../../src/analysis/collectSatisfaction.js";
import {
  corroborateDownloadExecution,
  DOWNLOAD_EXECUTED_MARKER,
} from "../../src/analysis/downloadExecution.js";
import { resolveSecondLookRequests, type SecondLookRequest } from "../../src/analysis/secondLook.js";
import { runTimelineChain } from "../../src/analysis/timelineChain.js";
import { fixedPoints } from "../../src/analysis/incrementalMergeRows.js";
import { fixedPointsYielding, runTimelineChainYielding } from "../../src/analysis/mergeYielding.js";
import { PROVENANCE_NOTE } from "../../src/analysis/ntfsStreams.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// #3250: the host-pairing detectors honour Duplicate Hosts dismissals too. With bare `ws01`
// dismissed against `ws01.east.example.test`, nothing pairs the two spellings as one machine.
const EAST = "ws01.east.example.test";
const WEST = "ws01.west.example.test";
const DISMISSED: ReadonlySet<string> = new Set(["ws01"]);

const T0 = Date.parse("2026-01-01T10:00:00Z");
const at = (sec: number) => new Date(T0 + sec * 1000).toISOString();
let seq = 0;
const ev = (over: Partial<ForensicEvent> = {}): ForensicEvent => ({
  id: `d${++seq}`,
  timestamp: at(0),
  description: "",
  severity: "Medium",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  ...over,
});
const byId = (events: readonly ForensicEvent[], id: string) => events.find((e) => e.id === id)!;

describe("the helpers with a dismissal set (#3250)", () => {
  it("machineKeyer keys a dismissed bare name to itself", () => {
    expect(machineKeyer(["ws01", EAST], DISMISSED)("ws01")).toBe("ws01");
    expect(machineKeyer(["ws01", EAST])("ws01")).toBe(EAST);
  });
  it("sameMachine refuses a dismissed bare name against an FQDN", () => {
    expect(sameMachine("ws01", EAST, DISMISSED)).toBe(false);
    expect(sameMachine("ws01", EAST)).toBe(true);
  });
  it("the set does not touch two bare names or two FQDNs", () => {
    expect(sameMachine("ws01", "WS01", DISMISSED)).toBe(true);
    expect(sameMachine(EAST, EAST, DISMISSED)).toBe(true);
    expect(sameMachine(EAST, WEST, DISMISSED)).toBe(false);
  });
});

const mark = (asset: string) =>
  ev({
    id: "m1",
    description: `MFT: .\\Users\\x\\Downloads\\tool.exe — downloaded from the Internet zone (https://evil.example/tool.exe) — ${PROVENANCE_NOTE}`,
    path: "C:\\Users\\x\\Downloads\\tool.exe",
    sources: ["Sysmon"],
    asset,
  });
const sysmon = (asset: string) =>
  ev({
    id: "s1",
    timestamp: at(3),
    description: "Sysmon 1 Process create: tool.exe",
    severity: "Low",
    path: "C:\\Users\\x\\Downloads\\tool.exe",
    sources: ["Sysmon"],
    canonical: { event: { category: "process", type: "start" } },
    asset,
  } as Partial<ForensicEvent>);

describe("detectors with a dismissal set (#3250)", () => {
  it("download → execution: a bare ws01 run does not corroborate a ws01.east download", () => {
    const rows = [mark(EAST), sysmon("ws01")];
    expect(byId(corroborateDownloadExecution(rows), "m1").description).toContain(DOWNLOAD_EXECUTED_MARKER);
    expect(byId(corroborateDownloadExecution(rows, DISMISSED), "m1").description).not.toContain(
      DOWNLOAD_EXECUTED_MARKER,
    );
  });

  it("ransomware precursors: no window spans the dismissed pair", () => {
    const rows = [
      ev({
        mitreTechniques: ["T1562.001"],
        asset: EAST,
        commandLine: "netsh advfirewall set allprofiles state off",
      }),
      ev({
        mitreTechniques: ["T1490"],
        asset: "ws01",
        timestamp: at(60),
        commandLine: "vssadmin delete shadows",
      }),
      ev({
        mitreTechniques: ["T1070.001"],
        asset: EAST,
        timestamp: at(120),
        commandLine: "wevtutil cl Security",
      }),
    ];
    expect(findPrecursorGroups(rows)).toHaveLength(1);
    expect(findPrecursorGroups(rows, { distinctBareHosts: DISMISSED })).toHaveLength(0);
  });

  it("collect satisfaction: a ws01.east request is not satisfied by a bare ws01 row", () => {
    const target: OpenCollectTarget = {
      key: `${EAST}|logs`,
      host: EAST,
      source: "logs",
      from: "nextStep",
      refId: "n1",
      summary: "collect logs",
      issuedAfterImportSeq: 0,
    };
    const rows = [ev({ id: "1e1", asset: "ws01" })];
    expect(collectSatisfiedBy(target, rows)).toEqual(["1e1"]);
    expect(collectSatisfiedBy(target, rows, DISMISSED)).toEqual([]);
  });

  it("second look: a bare ws01 restriction does not pull ws01.east rows", () => {
    const req: SecondLookRequest = {
      source: "question",
      tag: "[second-look: q1]",
      label: "q1",
      keywords: ["exfil"],
      host: "ws01",
      reason: "r",
    };
    const rows = [
      ev({ id: "a", description: "exfil", asset: EAST }),
      ev({ id: "b", description: "exfil", asset: "ws01" }),
    ];
    const [plain] = resolveSecondLookRequests([req], rows, new Set());
    expect(plain.promotable.map((e) => e.id).sort()).toEqual(["a", "b"]);
    const [refused] = resolveSecondLookRequests([req], rows, new Set(), {}, DISMISSED);
    expect(refused.promotable.map((e) => e.id)).toEqual(["b"]);
  });
});

describe("the chain carries the set on every path (#3250)", () => {
  const rows = () => [mark(EAST), sysmon("ws01")];
  it("runTimelineChain and its yielding twin give the same notes with the set", async () => {
    const full = runTimelineChain(rows(), [], at(0), undefined, true, DISMISSED);
    const yielding = await runTimelineChainYielding(rows(), [], at(0), undefined, true, DISMISSED);
    expect(byId(full, "m1").description).not.toContain(DOWNLOAD_EXECUTED_MARKER);
    expect(yielding).toEqual(full);
  });
  it("fixedPoints and fixedPointsYielding agree with the set", async () => {
    const chained = runTimelineChain(rows(), [], at(0), undefined, true, DISMISSED);
    const a = fixedPoints(chained, at(0), DISMISSED);
    const b = await fixedPointsYielding(chained, at(0), DISMISSED);
    expect(b).toEqual(a);
    expect(a.every(Boolean)).toBe(true); // the chain leaves its own output alone
    expect(fixedPoints(chained, at(0)).every(Boolean)).toBe(false); // without the set it would corroborate
  });
});
