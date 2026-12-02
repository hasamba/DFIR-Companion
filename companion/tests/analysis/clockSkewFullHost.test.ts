import { describe, it, expect, beforeEach } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  alignedEpoch,
  alignmentOffsets,
  alignTimestamps,
  detectClockSkew,
  detectHostTimeGaps,
  effectiveOffsets,
  hostKey,
  projectAlignment,
  skewKeyer,
  type ClockSkewResult,
} from "../../src/analysis/clockSkew.js";
import { ClockSkewStore } from "../../src/analysis/clockSkewStore.js";
import { correlationGroups } from "../../src/analysis/correlate.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// #3247: clocks are keyed by the full host. Two machines named ws01 in two domains get their own
// estimate and their own offset; a bare ws01 shares the FQDN's row only when the case holds one.
const EAST = "ws01.east.example.test";
const WEST = "ws01.west.example.test";
const SEVEN_MIN = 420_000;
const T0 = Date.parse("2026-05-20T14:00:00Z");

function ev(id: string, timestamp: string, extra: Partial<ForensicEvent> = {}): ForensicEvent {
  return {
    id,
    timestamp,
    description: "",
    severity: "Info",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    ...extra,
  };
}
// One anchor: one artifact on `host`, dc01 and fs01, `host` running `skewMs` off.
function anchor(i: number, host: string, skewMs: number): ForensicEvent[] {
  const at = T0 + i * 600_000;
  return [
    ev(`${host}-${i}`, new Date(at + skewMs).toISOString(), {
      asset: host,
      sha256: `${host}-hash-${i}`,
      sources: ["Velociraptor"],
    }),
    ev(`dc-${host}-${i}`, new Date(at).toISOString(), {
      asset: "dc01",
      sha256: `${host}-hash-${i}`,
      sources: ["Windows Security"],
    }),
    // A second on-time clock, so each anchor's consensus is the true time, not a midpoint.
    ev(`fs-${host}-${i}`, new Date(at).toISOString(), {
      asset: "fs01",
      sha256: `${host}-hash-${i}`,
      sources: ["Sysmon"],
    }),
  ];
}
const groupsOf = (events: ForensicEvent[]) => correlationGroups(events, { crossHostArtifacts: true });
const row = (asset: string) => ev(`r-${asset}`, new Date(T0).toISOString(), { asset });
const result = (key: string, offsetMs: number): ClockSkewResult => ({
  host: key,
  hostKey: key,
  offsetMs,
  anchorCount: 5,
  dispersionMs: 0,
  confidence: "high",
  qualified: true,
  alignable: true,
  skewed: true,
  sources: ["Velociraptor"],
});
const shiftOf = (events: ForensicEvent[], asset: string) =>
  events.find((e) => e.asset === asset)?.skewOffsetMs ?? 0;

describe("detection keys by machine (#3247)", () => {
  it("(a) east 7 min fast and west on time are two rows with their own offsets", () => {
    const events = [
      ...[0, 1, 2, 3, 4].flatMap((i) => anchor(i, EAST, SEVEN_MIN)),
      ...[5, 6, 7].flatMap((i) => anchor(i, WEST, 0)),
    ];
    const { results } = detectClockSkew(groupsOf(events));
    const byKey = new Map(results.map((r) => [r.hostKey, r]));
    expect(byKey.has(EAST) && byKey.has(WEST)).toBe(true);
    // Offsets are relative to the reference clock; between the two machines the gap is east's 7 min.
    expect(byKey.get(EAST)!.offsetMs - byKey.get(WEST)!.offsetMs).toBe(SEVEN_MIN);
  });

  it("(c) a bare ws01 and one FQDN share one row, named by the FQDN", () => {
    const events = [
      anchor(0, "WS01", SEVEN_MIN),
      anchor(1, EAST, SEVEN_MIN),
      anchor(2, EAST, SEVEN_MIN),
    ].flat();
    const { results } = detectClockSkew(groupsOf(events));
    const ws = results.filter((r) => r.hostKey !== "dc01" && r.hostKey !== "fs01");
    expect(ws.map((r) => [r.hostKey, r.host, r.anchorCount])).toEqual([[EAST, EAST, 3]]);
  });

  it("with the bare name dismissed against the FQDN, the two get separate rows (#3250)", () => {
    const events = [anchor(0, "ws01", 0), anchor(1, EAST, SEVEN_MIN), anchor(2, EAST, SEVEN_MIN)].flat();
    const keys = (opts = {}) =>
      detectClockSkew(groupsOf(events), { minAnchors: 1, ...opts })
        .results.map((r) => r.hostKey)
        .sort();
    expect(keys()).toEqual(["dc01", "fs01", EAST]);
    expect(keys({ distinctBareHosts: new Set(["ws01"]) })).toEqual(["dc01", "fs01", "ws01", EAST]);
  });

  it("(h) the time-gap warning keeps two machines apart", () => {
    const day = 86_400_000;
    const rows: ForensicEvent[] = [];
    for (let i = 0; i < 12; i++)
      rows.push(ev(`e${i}`, new Date(T0 + i * 60_000).toISOString(), { asset: EAST }));
    for (let i = 0; i < 3; i++)
      rows.push(ev(`w${i}`, new Date(T0 - 300 * day + i).toISOString(), { asset: WEST }));
    // Pooled, west's three rows would read as east's far cluster.
    expect(detectHostTimeGaps(rows).map((g) => g.hostKey)).toEqual([]);
  });
});

describe("alignment resolves offsets per machine (#3247)", () => {
  it("(b) an override for ws01.east does not move a ws01.west row", () => {
    const events = [row(EAST), row(WEST)];
    const out = alignTimestamps(events, effectiveOffsets([], { [EAST]: SEVEN_MIN }));
    expect(shiftOf(out, EAST)).toBe(SEVEN_MIN);
    expect(shiftOf(out, WEST)).toBe(0);
  });

  it("(c) a bare row takes the one FQDN's offset", () => {
    const out = alignTimestamps([row(EAST), row("ws01")], effectiveOffsets([result(EAST, SEVEN_MIN)]));
    expect(shiftOf(out, "ws01")).toBe(SEVEN_MIN);
  });

  it("(d) with two FQDNs and only east measured, bare and west rows stay put", () => {
    const out = alignTimestamps(
      [row(EAST), row(WEST), row("ws01")],
      effectiveOffsets([result(EAST, SEVEN_MIN)]),
    );
    expect(shiftOf(out, EAST)).toBe(SEVEN_MIN);
    expect(shiftOf(out, WEST)).toBe(0);
    expect(shiftOf(out, "ws01")).toBe(0);
  });

  it("(e) a bare-name offset with two FQDNs shifts only the bare rows", () => {
    const out = alignTimestamps(
      [row(EAST), row(WEST), row("ws01")],
      effectiveOffsets([], { ws01: SEVEN_MIN }),
    );
    expect(shiftOf(out, "ws01")).toBe(SEVEN_MIN);
    expect(shiftOf(out, EAST)).toBe(0);
    expect(shiftOf(out, WEST)).toBe(0);
  });

  it("(f) an offset set while only bare ws01 existed applies to the one FQDN that arrives later", () => {
    const offsets = effectiveOffsets([], { ws01: SEVEN_MIN });
    const out = alignTimestamps([row(EAST), row("ws01")], offsets);
    expect(shiftOf(out, EAST)).toBe(SEVEN_MIN);
    expect(shiftOf(out, "ws01")).toBe(SEVEN_MIN);
    // ...and stops at the second FQDN: then it is the bare rows' alone (case e).
  });

  it("an explicit 0 on the FQDN pins its clock over a bare-name entry", () => {
    const offsets = alignmentOffsets([], { ws01: SEVEN_MIN, [EAST]: 0 });
    const out = alignTimestamps([row(EAST), row("ws01")], offsets);
    expect(shiftOf(out, EAST)).toBe(0);
    expect(shiftOf(out, "ws01")).toBe(0);
  });

  it("a machine measured at 0 (the reference clock) is not shifted by an older bare-name row", () => {
    const state = {
      alignEnabled: true,
      results: [result(EAST, 0), result("ws01", SEVEN_MIN)],
      overrides: {},
    };
    const out = projectAlignment(state, [row(EAST)], { hosts: [EAST, "ws01"] });
    expect(shiftOf(out, EAST)).toBe(0);
  });

  it("(g) IP literals key whole", () => {
    expect(hostKey("198.51.100.7")).toBe("198.51.100.7");
    const out = alignTimestamps(
      [row("198.51.100.7"), row("198.51.100.8")],
      effectiveOffsets([], { "198.51.100.7": 5_000 }),
    );
    expect(shiftOf(out, "198.51.100.8")).toBe(0);
  });

  it("projectAlignment keys a page by the whole case's hosts, and honours a dismissal (#3250)", () => {
    const state = { alignEnabled: true, results: [result(EAST, SEVEN_MIN)], overrides: {} };
    const page = [row("ws01")];
    // The page alone names no FQDN; the case does, once.
    expect(shiftOf(projectAlignment(state, page), "ws01")).toBe(0);
    expect(shiftOf(projectAlignment(state, page, { hosts: ["ws01", EAST] }), "ws01")).toBe(SEVEN_MIN);
    const refused = projectAlignment(state, page, {
      hosts: ["ws01", EAST],
      distinctBareHosts: new Set(["ws01"]),
    });
    expect(shiftOf(refused, "ws01")).toBe(0);
  });

  it("alignedEpoch reads the same keyer", () => {
    const offsets = effectiveOffsets([result(EAST, SEVEN_MIN)]);
    const keyOf = skewKeyer(["ws01", EAST]);
    expect(alignedEpoch(row("ws01"), offsets, keyOf)).toBe(T0 - SEVEN_MIN);
    expect(alignedEpoch(row(WEST), offsets, skewKeyer([EAST, WEST]))).toBe(T0);
  });
});

describe("the store keys overrides by the full host (#3247)", () => {
  let store: ClockSkewStore;
  beforeEach(async () => {
    const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-skewfull-")));
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    store = new ClockSkewStore(cases);
  });

  it("(m) setOverride normalises case and a trailing dot but keeps the domain", async () => {
    await store.setOverride("c1", "WS01.East.Example.Test.", SEVEN_MIN);
    expect((await store.load("c1")).overrides).toEqual({ [EAST]: SEVEN_MIN });
  });

  it("a detection's FQDN key survives a save and a load", async () => {
    await store.recordDetection("c1", {
      results: [result(EAST, SEVEN_MIN), result(WEST, 0)],
      referenceHost: "dc01",
      anchorGroups: 8,
      groupsExamined: 8,
    });
    expect((await store.load("c1")).results.map((r) => r.hostKey)).toEqual([EAST, WEST]);
  });
});
