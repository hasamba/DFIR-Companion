import { describe, it, expect } from "vitest";
import { buildEvidenceGraph } from "../../src/analysis/evidenceGraph.js";
import { buildEvidenceGraphYielding } from "../../src/analysis/evidenceGraphYielding.js";
import { createEvidenceGraphBuilder } from "../../src/analysis/evidenceGraphBuild.js";
import {
  buildSharedHostLinks,
  buildSharedHostLinksYielding,
  evidenceGraphRead,
  evidenceGraphReadYielding,
} from "../../src/analysis/sharedHostLinks.js";
import { createCanonicalEvent } from "../../src/analysis/canonicalEvent.js";
import { emptyState, type ForensicEvent, type InvestigationState } from "../../src/analysis/stateTypes.js";
import { countTurns, parityState } from "./fixtures/yieldingParityFixture.js";

// #3667: the sliced evidence graph (and the panel read beside it) must give exactly the one-go answer.
// Synthetic hosts and TEST-NET addresses only.

const T = (hhmm: string) => `2026-05-20T${hhmm}:00Z`;

function ev(p: Partial<ForensicEvent> & { id: string }): ForensicEvent {
  return {
    timestamp: T("07:00"),
    description: "",
    severity: "Low",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    ...p,
  };
}

function logon(id: string, target: string, at: string, ws: string, account: string): ForensicEvent {
  const description =
    `Windows Security Successful logon (EID 4624) - ${account} - LogonType=3 - IpAddress=192.0.2.10 - ` +
    `WorkstationName=${ws} @ ${target} [Network]`;
  return ev({ id, asset: target, timestamp: T(at), description });
}

function serviceInstall(id: string, host: string, at: string): ForensicEvent {
  return ev({
    id,
    asset: host,
    severity: "Medium",
    timestamp: T(at),
    description: "service installed",
    canonical: createCanonicalEvent({
      event: { category: "service", type: "service" },
      target: { kind: "host", name: host },
      service: { name: "PSEXESVC", executable: "%SystemRoot%\\PSEXESVC.exe" },
      time: { observed: T(at), normalized: T(at) },
      evidence: { rawRecords: [{ source: "test", locator: `row:${id}` }] },
      producer: { importer: "test", parserVersion: "1", mappingVersion: "1" },
    }),
  });
}

// A source host fanning out to two targets (directed hops), a binary shared by both targets, and an
// account seen on both: every lateral_move rule the graph has.
function lateralState(): InvestigationState {
  const s = emptyState("lateral");
  s.forensicTimeline.push(
    ev({ id: "src", asset: "HOST-SRC", description: "PsExec.exe started", processName: "PsExec.exe" }),
    logon("la", "HOST-A", "08:00", "HOST-SRC", "CORP\\alpha"),
    serviceInstall("sa", "HOST-A", "08:01"),
    logon("lb", "HOST-B", "08:30", "HOST-SRC", "CORP\\alpha"),
    serviceInstall("sb", "HOST-B", "08:31"),
    logon("lb2", "HOST-B", "08:40", "HOST-SRC", "CORP\\alpha"),
    ev({
      id: "h1",
      asset: "HOST-A",
      sha256: "ab".repeat(32),
      path: "D:\\drop\\tool.exe",
      timestamp: T("09:00"),
    }),
    ev({
      id: "h2",
      asset: "HOST-B",
      sha256: "ab".repeat(32),
      path: "D:\\drop\\tool.exe",
      timestamp: T("09:05"),
    }),
  );
  return s;
}

// Many events on one host node, and one event id that appears twice: the node and edge event lists
// keep their first-seen order and list each event once.
function duplicateHeavyState(): InvestigationState {
  const s = emptyState("dups");
  for (let i = 0; i < 400; i++) {
    const at = T(`${String(8 + Math.floor(i / 60)).padStart(2, "0")}:${String(i % 60).padStart(2, "0")}`);
    s.forensicTimeline.push(
      ev({
        id: `p${i}`,
        asset: "HOST-A",
        timestamp: at,
        processName: `tool${i % 3}.exe`,
        parentName: "cmd.exe",
      }),
      ev({ id: `n${i}`, asset: "HOST-A", timestamp: at, dstIp: `198.51.100.${i % 4}`, port: 443 }),
      ev({
        id: `w${i}`,
        asset: i % 2 ? "HOST-A" : "HOST-B",
        timestamp: at,
        sha256: "cd".repeat(32),
        action: i % 2 ? "write" : "execute",
      }),
    );
  }
  s.forensicTimeline.push(ev({ id: "p0", asset: "HOST-A", processName: "tool0.exe", parentName: "cmd.exe" }));
  return s;
}

const WINDOW = { from: "2026-01-05T09:00:00Z", until: "2026-01-05T14:00:00Z" };

describe("buildEvidenceGraphYielding (#3667)", () => {
  it("equals buildEvidenceGraph on the parity case", async () => {
    const expected = buildEvidenceGraph(parityState());
    expect(expected.edges.some((e) => e.type === "lateral_move")).toBe(true);
    expect(await buildEvidenceGraphYielding(parityState(), undefined, 0)).toEqual(expected);
  });

  it("equals buildEvidenceGraph with a time window", async () => {
    const expected = buildEvidenceGraph(parityState(), WINDOW);
    expect(expected.nodes.length).toBeGreaterThan(0);
    expect(expected).not.toEqual(buildEvidenceGraph(parityState()));
    expect(await buildEvidenceGraphYielding(parityState(), WINDOW, 0)).toEqual(expected);
  });

  it("equals buildEvidenceGraph on a case with directed hops", async () => {
    const expected = buildEvidenceGraph(lateralState());
    const directed = expected.edges.filter((e) => e.type === "lateral_move" && !e.undirected);
    expect(directed.length).toBe(2);
    expect(expected.edges.some((e) => e.rule === "shared-hash")).toBe(true);
    expect(expected.edges.some((e) => e.rule === "shared-account")).toBe(true);
    expect(await buildEvidenceGraphYielding(lateralState(), undefined, 0)).toEqual(expected);
  });

  it("equals buildEvidenceGraph on a duplicate-heavy case, each event listed once, in order", async () => {
    const expected = buildEvidenceGraph(duplicateHeavyState());
    const host = expected.nodes.find((n) => n.id === "host:host-a")!;
    expect(host.eventIds.length).toBeGreaterThan(400);
    for (const list of [...expected.nodes, ...expected.edges].map((x) => x.eventIds))
      expect(new Set(list).size).toBe(list.length);
    const spawned = expected.edges.find((e) => e.id === "spawned|proc:host-a:cmd.exe|proc:host-a:tool0.exe")!;
    expect(spawned.eventIds.slice(0, 3)).toEqual(["p0", "p3", "p6"]);
    expect(await buildEvidenceGraphYielding(duplicateHeavyState(), undefined, 0)).toEqual(expected);
  });

  it("does not modify the state it reads", async () => {
    const state = lateralState();
    const before = structuredClone(state);
    await buildEvidenceGraphYielding(state, undefined, 0);
    expect(state).toEqual(before);
  });

  it("hands the event loop turns while it works", async () => {
    const { turns } = await countTurns(() => buildEvidenceGraphYielding(parityState(), undefined, 0));
    expect(turns).toBeGreaterThan(10);
  });
});

describe("evidenceGraphReadYielding (#3667)", () => {
  it("equals evidenceGraphRead, shared host links included, with and without a window", async () => {
    for (const window of [undefined, WINDOW]) {
      const expected = evidenceGraphRead(parityState(), window);
      expect(expected.sharedHostLinks.length).toBeGreaterThan(0);
      expect(await evidenceGraphReadYielding(parityState(), window, 0)).toEqual(expected);
    }
  });

  it("gives the same shared host links on a lateral case", async () => {
    const expected = buildSharedHostLinks(lateralState());
    expect(expected.map((l) => l.actorKind).sort()).toEqual(["account", "binary"]);
    expect(await buildSharedHostLinksYielding(lateralState(), undefined, 0)).toEqual(expected);
  });

  it("hands the event loop turns while it works", async () => {
    const { turns } = await countTurns(() => evidenceGraphReadYielding(parityState(), undefined, 0));
    expect(turns).toBeGreaterThan(10);
  });
});

// The passes whose items are groups of events (a hash's or account's hosts, a hash's writes, a node's
// eventIds) run on the exact clock in a sliced build; the per-event passes keep the strided one.
describe("evidence graph group passes", () => {
  it("marks the emit, ran_on and kill-chain passes as group passes, and only those", () => {
    const { passes } = createEvidenceGraphBuilder(emptyState("c1"));
    const groups = passes.map((p, i) => (p.groups ? i : -1)).filter((i) => i >= 0);
    // spawned, hash acc, hash emit, account acc, account emit, directed hop, lineage acc, lineage emit,
    // network flow, ran_on, kill chain
    expect(passes).toHaveLength(11);
    expect(groups).toEqual([2, 4, 7, 9, 10]);
  });
});
