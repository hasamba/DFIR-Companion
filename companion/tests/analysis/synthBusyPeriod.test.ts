import { describe, it, expect } from "vitest";
import {
  findBusyPeriod,
  inBusyPeriod,
  busyMediumCap,
  splitByBusyPeriod,
} from "../../src/analysis/synthBusyPeriod.js";
import { busyPeriodSplit } from "../../src/analysis/synthCoverageText.js";
import type { ForensicEvent, Severity } from "../../src/analysis/stateTypes.js";

// #3708: the densest run of suspicious (Critical/High/Medium) rows, by the hour.

const BASE = Date.parse("2026-03-08T00:00:00Z");
const HOUR = 3_600_000;
const at = (ms: number): string => new Date(BASE + ms).toISOString();

function ev(id: string, ms: number, severity: Severity = "High"): ForensicEvent {
  return {
    id,
    timestamp: at(ms),
    description: `row ${id}`,
    severity,
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
  };
}

/** A quiet two-day build (one High row every 2 hours) then a 5-hour burst (40 rows an hour). */
function buildThenBurst(): ForensicEvent[] {
  const out: ForensicEvent[] = [];
  for (let h = 0; h < 48; h += 2) out.push(ev(`b${h}`, h * HOUR));
  for (let h = 0; h < 5; h++)
    for (let i = 0; i < 40; i++)
      out.push(ev(`a${h}-${i}`, (50 + h) * HOUR + i * 60_000, i % 10 === 0 ? "Medium" : "High"));
  return out;
}

describe("findBusyPeriod (#3708)", () => {
  it("finds the attack burst after a quiet build period", () => {
    const p = findBusyPeriod(buildThenBurst());
    expect(p).not.toBeNull();
    expect(p!.start).toBe(at(50 * HOUR));
    expect(p!.end).toBe(at(55 * HOUR));
  });

  it("returns null when suspicious rows are spread evenly", () => {
    const even = Array.from({ length: 200 }, (_, i) => ev(`e${i}`, i * HOUR));
    expect(findBusyPeriod(even)).toBeNull();
  });

  it("returns null when every suspicious row is inside the busy hours", () => {
    const only = Array.from({ length: 100 }, (_, i) => ev(`e${i}`, i * 60_000));
    expect(findBusyPeriod(only)).toBeNull();
  });

  it("returns null with too few suspicious rows to call a burst", () => {
    const few = [ev("x", 0), ...Array.from({ length: 5 }, (_, i) => ev(`e${i}`, 40 * HOUR + i))];
    expect(findBusyPeriod(few)).toBeNull();
  });

  it("ignores Low, Info and undated rows when measuring density", () => {
    const rows = buildThenBurst();
    const noise = Array.from({ length: 500 }, (_, i) => ev(`n${i}`, 10 * HOUR + i, "Low"));
    const undated = { ...ev("u", 0), timestamp: "" };
    expect(findBusyPeriod([...rows, ...noise, undated])!.start).toBe(at(50 * HOUR));
  });

  it("is deterministic regardless of input order", () => {
    const rows = buildThenBurst();
    expect(findBusyPeriod([...rows].reverse())).toEqual(findBusyPeriod(rows));
  });
});

describe("busy-period helpers (#3708)", () => {
  it("inBusyPeriod is inclusive of the start and exclusive of the end", () => {
    const p = findBusyPeriod(buildThenBurst())!;
    expect(inBusyPeriod(ev("s", 50 * HOUR), p)).toBe(true);
    expect(inBusyPeriod(ev("e", 55 * HOUR), p)).toBe(false);
    expect(inBusyPeriod({ ...ev("u", 0), timestamp: "" }, p)).toBe(false);
  });

  it("busyMediumCap is a tenth of the cap", () => {
    expect(busyMediumCap(600)).toBe(60);
    expect(busyMediumCap(9)).toBe(0);
  });

  it("splitByBusyPeriod counts dated rows inside and outside", () => {
    const p = findBusyPeriod(buildThenBurst())!;
    const rows = [ev("in", 51 * HOUR), ev("out", 2 * HOUR), { ...ev("u", 0), timestamp: "" }];
    expect(splitByBusyPeriod(rows, p)).toEqual({ inside: 1, outside: 1 });
  });
});

// #3828: on a cloud case one setup account's thousands of build operations made the build afternoon the
// "busiest" hours, and the 10%-of-peak edge then grew the period over the whole 11-hour afternoon.
// One account (or, for a row naming none, one source address) now counts at most 10 rows an hour.
// Synthetic accounts, RFC 5737 only.

function cloudRow(
  id: string,
  ms: number,
  account: string,
  ip: string,
  severity: Severity = "High",
): ForensicEvent {
  return {
    ...ev(id, ms, severity),
    description: `Azure Activity: write by ${account}`,
    sources: ["Azure Activity"],
    canonical: {
      schemaVersion: 1,
      event: { category: "cloud", type: "change", action: "Microsoft.Authorization/roleAssignments/write" },
      actor: { kind: "account", name: account },
      network: { source: { address: ip, provenance: "edge-observed" } },
      evidence: { rawRecords: [{ source: "azure-activity", locator: "record:1" }] },
      producer: { importer: "azure-activity", parserVersion: "1", mappingVersion: "test" },
    } as unknown as ForensicEvent["canonical"],
  };
}

const SETUP = "lab-setup@example.test";
const SETUP_IP = "192.0.2.10";
const ATTACKERS: ReadonlyArray<[string, string]> = [
  ["victim01@example.test", "203.0.113.7"],
  ["victim02@example.test", "203.0.113.7"],
  ["victim03@example.test", "203.0.113.8"],
  ["svc-backup@example.test", "198.51.100.4"],
  ["victim01@example.test", "198.51.100.5"],
  ["admin02@example.test", "203.0.113.9"],
];

/** `hours` hours of one setup account (`perHour` High rows an hour) from hour `from`. */
function setupHours(from: number, hours: number, perHour: number): ForensicEvent[] {
  const out: ForensicEvent[] = [];
  for (let h = from; h < from + hours; h++)
    for (let i = 0; i < perHour; i++)
      out.push(cloudRow(`s${h}-${i}`, h * HOUR + i * 30_000, SETUP, SETUP_IP));
  return out;
}

/** `hours` hours of mixed attack rows (30 an hour across six account/address pairs) from hour `from`. */
function attackHours(from: number, hours: number): ForensicEvent[] {
  const out: ForensicEvent[] = [];
  for (let h = from; h < from + hours; h++)
    for (let i = 0; i < 30; i++) {
      const [account, ip] = ATTACKERS[i % ATTACKERS.length];
      out.push(cloudRow(`x${h}-${i}`, h * HOUR + i * 60_000, account, ip, i % 3 === 0 ? "Medium" : "High"));
    }
  return out;
}

describe("findBusyPeriod on a cloud case (#3828)", () => {
  it("picks the attack hours, not five denser hours of one setup account before a gap", () => {
    const rows = [...setupHours(0, 5, 120), ...attackHours(6, 5)];
    const p = findBusyPeriod(rows);
    expect(p).not.toBeNull();
    expect(p!.start).toBe(at(6 * HOUR));
    expect(p!.end).toBe(at(11 * HOUR));
  });

  it("stops at the attack when the build afternoon runs straight into it", () => {
    // A quiet straggler a day earlier, the build 13:00-19:00, the attack 18:00-23:00 (sharing an hour).
    const rows = [
      cloudRow("early", -24 * HOUR, SETUP, SETUP_IP, "Medium"),
      ...setupHours(13, 6, 120),
      ...attackHours(18, 5),
    ];
    const p = findBusyPeriod(rows);
    expect(p).not.toBeNull();
    expect(p!.start).toBe(at(18 * HOUR));
    expect(p!.end).toBe(at(23 * HOUR));
  });

  it("counts the setup account once an hour even when it writes from several addresses", () => {
    const rotating = setupHours(0, 5, 120).map((e, i) => {
      const c = e.canonical as unknown as { network: { source: { address: string } } };
      return {
        ...e,
        canonical: {
          ...c,
          network: { source: { address: `192.0.2.${10 + (i % 3)}`, provenance: "edge-observed" } },
        } as unknown as ForensicEvent["canonical"],
      };
    });
    const p = findBusyPeriod([...rotating, ...attackHours(6, 5)]);
    expect([p?.start, p?.end]).toEqual([at(6 * HOUR), at(11 * HOUR)]);
  });

  it("says why the window was chosen", () => {
    const p = findBusyPeriod([...setupHours(0, 5, 120), ...attackHours(6, 5)])!;
    expect(p.reason).toMatch(/one account counting at most 10 rows an hour/);
    expect(findBusyPeriod(buildThenBurst())!.reason).toMatch(/suspicious rows/);
  });

  it("weighs endpoint rows one each, as before, even next to a logon account", () => {
    // Endpoint rows with an account (a Windows logon) are not cloud identities: the period is unchanged.
    const rows = buildThenBurst().map((e) => ({
      ...e,
      canonical: {
        schemaVersion: 1,
        event: { category: "authentication", type: "logon" },
        actor: { kind: "account", name: "CORP\\analyst" },
      } as unknown as ForensicEvent["canonical"],
    }));
    const p = findBusyPeriod(rows)!;
    expect([p.start, p.end]).toEqual([at(50 * HOUR), at(55 * HOUR)]);
  });
});

describe("the busy-period warning says why (#3828)", () => {
  it("adds the reason after the split, and nothing on a run recorded before it", () => {
    const base = {
      omittedBudget: 5,
      busyPeriodStart: "2026-03-10T18:00:00.000Z",
      busyPeriodEnd: "2026-03-10T23:00:00.000Z",
      sentInBusyPeriod: 3,
      sentOutsideBusyPeriod: 2,
      signInSeatsOutsideBusyPeriod: 0,
    };
    const reason = findBusyPeriod([...setupHours(0, 5, 120), ...attackHours(6, 5)])!.reason;
    expect(busyPeriodSplit({ ...base, busyPeriodReason: reason })).toBe(
      `busiest period 2026-03-10 18:00 UTC–2026-03-10 23:00 UTC: 3 of 5 sent rows inside, 2 outside; chosen as ${reason}`,
    );
    expect(busyPeriodSplit(base)).not.toContain("chosen as");
  });
});
