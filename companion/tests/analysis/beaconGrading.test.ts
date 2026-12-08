// #3391: beacon candidates split by owning process, and High needs more than a public address —
// either a bad threat-intel verdict on the destination or a public destination that at most
// BEACON_RARE_MAX_HOSTS hosts contact (counted over the input timeline only).
import { describe, it, expect } from "vitest";
import {
  detectBeacons,
  badReputationIps,
  caseBeacons,
  BEACON_RARE_MAX_HOSTS,
} from "../../src/analysis/beaconDetect.js";
import type { ForensicEvent, IOC } from "../../src/analysis/stateTypes.js";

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

interface Chan {
  host: string;
  dst: string;
  port?: number;
  intervalS: number;
  count: number;
  processName?: string;
  start?: string;
  action?: ForensicEvent["action"];
}

function chan(prefix: string, c: Chan): ForensicEvent[] {
  let ms = Date.parse(c.start ?? "2026-05-20T00:00:00Z");
  const out: ForensicEvent[] = [];
  for (let i = 0; i < c.count; i++) {
    out.push(
      ev(`${prefix}${i}`, new Date(ms).toISOString(), {
        asset: c.host,
        dstIp: c.dst,
        ...(c.port !== undefined ? { port: c.port } : {}),
        ...(c.processName !== undefined ? { processName: c.processName } : {}),
        action: c.action ?? "network_send",
      }),
    );
    ms += c.intervalS * 1000;
  }
  return out;
}

function ipIoc(value: string, verdicts: Array<"malicious" | "suspicious" | "harmless" | "unknown">): IOC {
  return {
    id: `i-${value}`,
    type: "ip",
    value,
    firstSeen: "2026-05-20T00:00:00Z",
    enrichments: verdicts.map((verdict) => ({ source: "TestIntel", verdict })),
  } as IOC;
}

const CDN = "203.0.113.10";
const RARE = "198.51.100.7";

function cdnAndRare(): ForensicEvent[] {
  return [
    ...chan("a", { host: "WS01", dst: CDN, port: 443, intervalS: 300, count: 6 }),
    ...chan("b", { host: "WS02", dst: CDN, port: 443, intervalS: 300, count: 6 }),
    ...chan("c", { host: "WS03", dst: CDN, port: 443, intervalS: 300, count: 6 }),
    ...chan("r", { host: "WS04", dst: RARE, port: 8443, intervalS: 60, count: 6 }),
  ];
}

describe("beacon severity rule (#3391)", () => {
  it("grades a rare public destination High and a widely-polled one Medium", () => {
    const out = detectBeacons(cdnAndRare());
    expect(out[0]).toMatchObject({
      id: "beacon-1",
      destIp: RARE,
      severity: "High",
      severityReason: "public-rare",
      hostCount: 1,
    });
    const cdn = out.filter((b) => b.destIp === CDN);
    expect(cdn).toHaveLength(3);
    for (const b of cdn)
      expect(b).toMatchObject({ severity: "Medium", severityReason: "public-common", hostCount: 3 });
  });

  it("grades any destination with a malicious or suspicious verdict High, even when common", () => {
    const out = detectBeacons(cdnAndRare(), {
      badReputationIps: badReputationIps([ipIoc(CDN, ["malicious"])]),
    });
    for (const b of out.filter((x) => x.destIp === CDN)) {
      expect(b).toMatchObject({ severity: "High", severityReason: "bad-reputation" });
    }
  });

  it("grades an internal destination with a bad verdict High (bad reputation wins)", () => {
    const events = chan("i", { host: "WS01", dst: "10.0.0.5", port: 445, intervalS: 60, count: 6 });
    const [b] = detectBeacons(events, {
      badReputationIps: badReputationIps([ipIoc("10.0.0.5", ["suspicious"])]),
    });
    expect(b).toMatchObject({ severity: "High", severityReason: "bad-reputation" });
  });

  it("ignores harmless and unknown verdicts", () => {
    const out = detectBeacons(cdnAndRare(), {
      badReputationIps: badReputationIps([ipIoc(CDN, ["harmless", "unknown"])]),
    });
    for (const b of out.filter((x) => x.destIp === CDN)) expect(b.severity).toBe("Medium");
  });

  it(`treats ${BEACON_RARE_MAX_HOSTS} hosts as rare`, () => {
    const events = [
      ...chan("a", { host: "WS01", dst: RARE, port: 443, intervalS: 60, count: 6 }),
      ...chan("b", { host: "WS02", dst: RARE, port: 443, intervalS: 60, count: 6 }),
    ];
    for (const b of detectBeacons(events)) expect(b).toMatchObject({ severity: "High", hostCount: 2 });
  });

  it("counts a host that is not itself a candidate, on any port, toward the host count", () => {
    const events = [
      ...chan("a", { host: "WS01", dst: RARE, port: 443, intervalS: 60, count: 6 }),
      ...chan("b", { host: "WS02", dst: RARE, port: 443, intervalS: 60, count: 6 }),
      ...chan("c", { host: "WS03", dst: RARE, port: 80, intervalS: 999, count: 2 }), // too few to qualify
    ];
    const out = detectBeacons(events);
    expect(out).toHaveLength(2);
    for (const b of out)
      expect(b).toMatchObject({ hostCount: 3, severity: "Medium", severityReason: "public-common" });
  });

  it("does not count inbound rows toward the host count", () => {
    const events = [
      ...chan("a", { host: "WS01", dst: RARE, port: 443, intervalS: 60, count: 6 }),
      ...chan("b", {
        host: "WS02",
        dst: RARE,
        port: 443,
        intervalS: 60,
        count: 3,
        action: "network_receive",
      }),
      ...chan("c", {
        host: "WS03",
        dst: RARE,
        port: 443,
        intervalS: 60,
        count: 3,
        action: "network_receive",
      }),
    ];
    const [b] = detectBeacons(events);
    expect(b).toMatchObject({ hostCount: 1, severity: "High" });
  });

  it("keeps an internal destination Medium", () => {
    const [b] = detectBeacons(
      chan("i", { host: "WS01", dst: "192.168.1.20", port: 80, intervalS: 60, count: 6 }),
    );
    expect(b).toMatchObject({
      severity: "Medium",
      severityReason: "internal",
      external: false,
      hostCount: 1,
    });
  });

  it("treats a private IPv6 destination and a masked internal token as internal", () => {
    for (const dst of ["fd00::1", "fe80::2", "::1", "ANON_IP_3"]) {
      const [b] = detectBeacons(chan("v", { host: "WS01", dst, port: 443, intervalS: 60, count: 6 }));
      expect(b, dst).toMatchObject({ external: false, severityReason: "internal" });
    }
  });

  it("matches destinations case-insensitively for the host count and the verdict", () => {
    const events = [
      ...chan("a", { host: "WS01", dst: "2001:DB8::5", port: 443, intervalS: 60, count: 6 }),
      ...chan("b", { host: "WS02", dst: "2001:db8::5", port: 443, intervalS: 60, count: 6 }),
      ...chan("c", { host: "WS03", dst: " 2001:db8::5 ", port: 443, intervalS: 60, count: 2 }),
    ];
    const out = detectBeacons(events, {
      badReputationIps: badReputationIps([ipIoc("2001:DB8::5 ", ["malicious"])]),
    });
    for (const b of out) expect(b).toMatchObject({ hostCount: 3, severityReason: "bad-reputation" });
  });

  it("treats IPv4-mapped and differently-written IPv6 spellings as one destination", () => {
    const events = [
      ...chan("a", { host: "WS01", dst: "::ffff:198.51.100.20", port: 443, intervalS: 60, count: 6 }),
      ...chan("b", { host: "WS02", dst: "198.51.100.20", port: 443, intervalS: 60, count: 6 }),
      ...chan("c", { host: "WS03", dst: "::FFFF:C633:6414", port: 443, intervalS: 60, count: 2 }),
      ...chan("d", { host: "WS04", dst: "2001:db8:0:0:0:0:0:9", port: 443, intervalS: 60, count: 6 }),
      ...chan("e", { host: "WS05", dst: "2001:DB8::9", port: 443, intervalS: 60, count: 6 }),
    ];
    const out = detectBeacons(events, {
      badReputationIps: badReputationIps([ipIoc("198.51.100.20", ["malicious"])]),
    });
    const v4 = out.filter((b) => b.hostCount === 3);
    expect(v4).toHaveLength(2);
    for (const b of v4) expect(b.severityReason).toBe("bad-reputation");
    expect(v4.map((b) => b.destIp).sort()).toEqual(["198.51.100.20", "::ffff:198.51.100.20"]); // raw spelling shown
    const v6 = out.filter((b) => b.destIp.toLowerCase().startsWith("2001"));
    for (const b of v6) expect(b).toMatchObject({ hostCount: 2, severityReason: "public-rare" });
  });

  it("sorts High before Medium even when the Medium channel is more regular", () => {
    const events = [
      ...chan("a", { host: "WS01", dst: CDN, port: 443, intervalS: 300, count: 9 }),
      ...chan("b", { host: "WS02", dst: CDN, port: 443, intervalS: 300, count: 9 }),
      ...chan("c", { host: "WS03", dst: CDN, port: 443, intervalS: 300, count: 9 }),
      ...chan("r", { host: "WS04", dst: RARE, port: 443, intervalS: 60, count: 5 }),
    ];
    expect(detectBeacons(events).map((b) => b.severity)).toEqual(["High", "Medium", "Medium", "Medium"]);
  });
});

// #3411: a row with no recorded source host (no asset, no srcIp) lands in one "(unknown)" bucket, so
// it cannot prove how many machines contacted the destination. Rarity is then unproven → Medium.
describe("beacon grading with an unrecorded source (#3411)", () => {
  it("grades several unnamed hosts polling one public destination Medium, not High", () => {
    const events = [
      ...chan("a", { host: "", dst: CDN, port: 443, intervalS: 60, count: 8 }),
      ...chan("b", { host: "", dst: CDN, port: 443, intervalS: 60, count: 8, start: "2026-05-20T00:00:20Z" }),
      ...chan("c", { host: "", dst: CDN, port: 443, intervalS: 60, count: 8, start: "2026-05-20T00:00:40Z" }),
    ];
    const out = detectBeacons(events);
    expect(out.length).toBeGreaterThan(0);
    for (const b of out)
      expect(b).toMatchObject({ source: "(unknown)", severity: "Medium", severityReason: "public-unproven" });
  });

  it("grades a named host Medium when any row to the same destination has no recorded source", () => {
    const events = [
      ...chan("a", { host: "WS01", dst: RARE, port: 443, intervalS: 60, count: 6 }),
      ...chan("u", { host: "", dst: RARE, port: 80, intervalS: 999, count: 1 }),
    ];
    const [b] = detectBeacons(events);
    expect(b).toMatchObject({ source: "WS01", severity: "Medium", severityReason: "public-unproven" });
  });

  it("falls back to a recorded source IP when the asset is blank, so rarity stays proven", () => {
    const stray = ev("s0", "2026-05-20T05:00:00Z", {
      asset: "  ",
      srcIp: "10.0.0.9",
      dstIp: RARE,
      port: 80,
      action: "network_send",
    });
    const [b] = detectBeacons([
      ...chan("a", { host: "WS01", dst: RARE, port: 443, intervalS: 60, count: 6 }),
      stray,
    ]);
    expect(b).toMatchObject({ source: "WS01", severity: "High", severityReason: "public-rare" });
  });

  it("still grades an unnamed source High when the destination has a bad verdict", () => {
    const [b] = detectBeacons(chan("u", { host: "", dst: RARE, port: 443, intervalS: 60, count: 6 }), {
      badReputationIps: badReputationIps([ipIoc(RARE, ["malicious"])]),
    });
    expect(b).toMatchObject({ severity: "High", severityReason: "bad-reputation" });
  });

  it("keeps an unnamed source to an internal destination Medium internal", () => {
    const [b] = detectBeacons(chan("u", { host: "", dst: "10.0.0.5", port: 445, intervalS: 60, count: 6 }));
    expect(b).toMatchObject({ severity: "Medium", severityReason: "internal" });
  });
});

describe("beacon split by owning process (#3391)", () => {
  it("groups by executable basename and keeps the earliest row's recorded name", () => {
    const events = [
      ...chan("p", {
        host: "WS01",
        dst: RARE,
        port: 443,
        intervalS: 60,
        count: 6,
        processName: "C:\\x\\Updater.exe",
      }),
      ...chan("q", {
        host: "WS01",
        dst: RARE,
        port: 443,
        intervalS: 60,
        count: 6,
        processName: "updater.exe",
        start: "2026-05-20T01:00:00Z",
      }),
      ...chan("s", {
        host: "WS01",
        dst: RARE,
        port: 443,
        intervalS: 60,
        count: 6,
        processName: "/tmp/beacon.exe",
      }),
    ];
    const out = detectBeacons(events);
    expect(out).toHaveLength(2);
    const updater = out.find((b) => b.processName?.toLowerCase().includes("updater"));
    expect(updater).toMatchObject({ processName: "C:\\x\\Updater.exe", eventCount: 12 });
    expect(out.find((b) => b.processName === "/tmp/beacon.exe")?.eventCount).toBe(6);
  });

  it("keeps rows with no recorded process in their own candidate with no process name", () => {
    const events = [
      ...chan("n", { host: "WS01", dst: RARE, port: 443, intervalS: 60, count: 6 }),
      ...chan("w", { host: "WS01", dst: RARE, port: 443, intervalS: 60, count: 6, processName: "a.exe" }),
      ...chan("x", {
        host: "WS01",
        dst: RARE,
        port: 443,
        intervalS: 60,
        count: 6,
        processName: "   ",
        start: "2026-05-20T01:00:00Z",
      }),
    ];
    const out = detectBeacons(events);
    expect(out).toHaveLength(2);
    const none = out.find((b) => b.processName === undefined);
    expect(none?.eventCount).toBe(12); // blank process name counts as not recorded
    expect(none && "processName" in none).toBe(false);
    expect(out.find((b) => b.processName === "a.exe")).toBeDefined();
  });

  it("orders same-severity candidates on one channel by process name, absent last", () => {
    const events = [
      ...chan("n", { host: "WS01", dst: RARE, port: 443, intervalS: 60, count: 6 }),
      ...chan("z", { host: "WS01", dst: RARE, port: 443, intervalS: 60, count: 6, processName: "z.exe" }),
      ...chan("a", { host: "WS01", dst: RARE, port: 443, intervalS: 60, count: 6, processName: "a.exe" }),
    ];
    expect(detectBeacons(events).map((b) => b.processName)).toEqual(["a.exe", "z.exe", undefined]);
  });
});

describe("badReputationIps / caseBeacons (#3391)", () => {
  it("keeps only ip IOCs with a malicious or suspicious verdict, normalised", () => {
    const set = badReputationIps([
      ipIoc(" 198.51.100.9 ", ["malicious"]),
      ipIoc("198.51.100.10", ["harmless", "suspicious"]),
      ipIoc("198.51.100.11", ["harmless"]),
      { ...ipIoc("198.51.100.12", ["malicious"]), type: "domain" },
      { ...ipIoc("198.51.100.13", []), enrichments: undefined },
    ]);
    expect([...set].sort()).toEqual(["198.51.100.10", "198.51.100.9"]);
  });

  it("returns an empty set for missing IOCs", () => {
    expect(badReputationIps(undefined).size).toBe(0);
  });

  it("caseBeacons applies the case IOCs' verdicts", () => {
    const out = caseBeacons(cdnAndRare(), [ipIoc(CDN, ["malicious"])]);
    expect(out.filter((b) => b.destIp === CDN).every((b) => b.severityReason === "bad-reputation")).toBe(
      true,
    );
  });
});

describe("every beacon surface passes the case IOCs (#3391)", () => {
  // The panel route, report §4.9 and the AI synthesis prompt must all grade with the same reputation
  // input. A caller that went back to detectBeacons() without it would silently lose bad-reputation Highs.
  it.each([
    ["src/reports/reportWriter.ts", "caseBeacons(state.forensicTimeline, state.iocs)"],
    ["src/reports/markdown.ts", "caseBeacons(state.forensicTimeline, state.iocs)"],
    ["src/analysis/ai/synthesisPromptBlocks.ts", "caseBeacons(scopedEvents, state.iocs)"],
  ])("%s", async (file, call) => {
    const { readFileSync } = await import("node:fs");
    const src = readFileSync(new URL(`../../${file}`, import.meta.url), "utf8");
    expect(src).toContain(call);
    expect(src).not.toMatch(/\bdetectBeacons\(/);
  });
});
