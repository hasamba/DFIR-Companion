import { describe, it, expect } from "vitest";
import { createPreGrader } from "../../src/analysis/cloudStreamPreGrade.js";
import { runInImportPreGrade } from "../../src/analysis/importPreGradeScope.js";
import { compileRuleset } from "../../src/analysis/taggerRules.js";
import { parseNetworkLogs, type NetworkImportOptions } from "../../src/analysis/networkImport.js";
import { DNS_SHAPES_MAX } from "../../src/analysis/dnsWireRows.js";
import type { SiemEvent } from "../../src/analysis/siemImport.js";

// #3769: Zeek/Suricata DNS rows were cut before the import's tagger pre-grade (#3727) — by the
// DNS_SHAPES_MAX shape fold, and at the default event budget by the DNS family's budget and the
// telemetry round-robin. A lookup of a known-bad name, seen once and late, never met its rule.
// Synthetic data only: .example.test names, 10.x and 203.0.113.x addresses.

const RULES = compileRuleset({
  bad_name: {
    any: [{ field: "description", contains: "bad.example.test" }],
    severity: "High",
    mitre: ["T1071.004"],
    tags: ["c2"],
  },
});
const BROAD = compileRuleset({
  every_test_name: {
    any: [{ field: "description", contains: ".example.test" }],
    severity: "Medium",
    mitre: ["T1071.004"],
    tags: ["watched"],
  },
});
const NOTHING = compileRuleset({
  none: { any: [{ field: "description", contains: "no-such-text" }], severity: "High" },
});
const under = <T>(rules: ReturnType<typeof compileRuleset>, fn: () => T): Promise<T> =>
  runInImportPreGrade(createPreGrader(rules), async () => fn());

const T0 = 1767225600;
const dns = (query: string, i: number, answer = "10.1.2.3", ttl = 60): object => ({
  ts: T0 + i,
  _path: "dns",
  uid: `C${i}`,
  "id.orig_h": "10.0.0.5",
  "id.orig_p": 40000 + (i % 1000),
  "id.resp_h": "10.0.0.53",
  "id.resp_p": 53,
  proto: "udp",
  query,
  qtype: 1,
  qtype_name: "A",
  rcode: 0,
  rcode_name: "NOERROR",
  answers: [answer],
  TTLs: [ttl],
});
const conn = (i: number, to: string): object => ({
  ts: T0 + i,
  _path: "conn",
  uid: `K${i}`,
  "id.orig_h": "10.0.0.5",
  "id.orig_p": 50000 + (i % 10000),
  "id.resp_h": to,
  "id.resp_p": 443,
  proto: "tcp",
  orig_bytes: 100,
  resp_bytes: 200,
  conn_state: "SF",
});
const notice = (i: number): object => ({
  ts: T0 + i,
  _path: "notice",
  note: "Scan::Port_Scan",
  msg: `203.0.113.9 scanned ${i} ports of 10.0.0.5`,
  src: "203.0.113.9",
  dst: "10.0.0.5",
});
const names = (n: number): object[] => Array.from({ length: n }, (_, i) => dns(`host${i}.example.test`, i));
const lines = (rows: object[]): string => rows.map((r) => JSON.stringify(r)).join("\n");

const badRows = (events: SiemEvent[]): SiemEvent[] =>
  events.filter((e) => e.description.includes("bad.example.test"));
const overflowRows = (events: SiemEvent[]): SiemEvent[] =>
  events.filter((e) => e.description.includes("[overflow:") && e.description.includes("DNS record"));
const parse = (text: string, opts: NetworkImportOptions = {}) => parseNetworkLogs(text, opts);

// The large uploads take seconds to parse, so they are built once and their tests get a minute.
const SLOW = 60_000;
const LATE_2500 = lines([...names(2500), dns("bad.example.test", 9999)]);
const LATE_9000 = lines([...names(9000), dns("bad.example.test", 99999)]);

describe("network DNS shapes are graded before the shape bound and the family budget (#3769)", () => {
  it("a bad lookup last among 2,500 names is kept High at the default event budget", async () => {
    const r = await under(RULES, () => parse(LATE_2500));
    const bad = badRows(r.events);
    expect(bad).toHaveLength(1);
    expect(bad[0].severity).toBe("High");
    expect(bad[0].mitreTechniques).toContain("T1071.004");
  });

  it(
    "a bad lookup last among 9,000 names is kept High past the 8,192-shape bound",
    async () => {
      const r = await under(RULES, () => parse(LATE_9000, { maxEvents: 20_000 }));
      expect(badRows(r.events).map((e) => e.severity)).toEqual(["High"]);
      // The bound holds: retained shapes plus one overflow row.
      expect(r.events.length).toBeLessThanOrEqual(DNS_SHAPES_MAX + 1);
      expect(overflowRows(r.events)).toHaveLength(1);
    },
    SLOW,
  );

  it(
    "a bad lookup last among 9,000 names is kept High at the default event budget",
    async () => {
      const r = await under(RULES, () => parse(LATE_9000));
      expect(badRows(r.events).map((e) => e.severity)).toEqual(["High"]);
    },
    SLOW,
  );

  it("outside a pre-grade scope nothing changes: the late lookup is still cut, as before", () => {
    const r = parse(LATE_2500);
    expect(badRows(r.events)).toHaveLength(0);
  });

  it(
    "no scope and a grader no rule of which matches give the same output",
    async () => {
      const cases: [string, NetworkImportOptions][] = [
        [LATE_2500, {}],
        [LATE_2500, { maxEvents: 20_000 }],
        [
          lines([
            ...Array.from({ length: 50 }, (_, i) => conn(i, "10.1.2.3")),
            ...names(300),
            ...Array.from({ length: 30 }, notice),
          ]),
          { maxEvents: 100 },
        ],
      ];
      for (const [text, opts] of cases) {
        const bare = parse(text, opts);
        const graded = await under(NOTHING, () => parse(text, opts));
        expect(JSON.stringify(graded)).toBe(JSON.stringify(bare));
      }
    },
    SLOW,
  );

  it("a raised DNS row survives the telemetry round-robin, even when notices fill the budget", async () => {
    const text = lines([
      ...Array.from({ length: 2100 }, notice),
      ...Array.from({ length: 50 }, (_, i) => conn(i, "10.1.2.3")),
      ...names(500),
      dns("bad.example.test", 9999),
    ]);
    const r = await under(RULES, () => parse(text));
    expect(badRows(r.events).map((e) => e.severity)).toEqual(["High"]);
  });

  it(
    "past 8,192 raised shapes the overflow row carries the worst raise",
    async () => {
      const text = lines(names(9000));
      const r = await under(BROAD, () => parse(text, { maxEvents: 20_000 }));
      const over = overflowRows(r.events);
      expect(over).toHaveLength(1);
      expect(over[0].severity).toBe("Medium");
      expect(over[0].mitreTechniques).toContain("T1071.004");
      expect(over[0].taggerRaisedFrom).toBe("Info");
      expect(r.events.length).toBeLessThanOrEqual(DNS_SHAPES_MAX + 1);
    },
    SLOW,
  );

  it(
    "a raised shape evicted by a higher raised tier carries its raise onto the overflow row",
    async () => {
      // 8,192 raised plain shapes fill the bound; one raised shape with an in-window contact evicts one.
      const text = lines([
        ...names(DNS_SHAPES_MAX),
        dns("late.example.test", 20_000, "10.9.9.9"),
        conn(20_001, "10.9.9.9"),
      ]);
      const r = await under(BROAD, () => parse(text, { maxEvents: 20_000 }));
      expect(r.events.some((e) => e.description.includes("late.example.test"))).toBe(true);
      const over = overflowRows(r.events);
      expect(over).toHaveLength(1);
      expect(over[0].severity).toBe("Medium");
    },
    SLOW,
  );

  it("repeats of a raised shape still fold with their count and TTL range", async () => {
    const text = lines([
      ...names(2500),
      dns("bad.example.test", 9000, "10.1.2.3", 300),
      dns("bad.example.test", 9001, "10.1.2.3", 120),
      dns("bad.example.test", 9002, "10.1.2.3", 30),
    ]);
    const r = await under(RULES, () => parse(text));
    const bad = badRows(r.events);
    expect(bad).toHaveLength(1);
    expect(bad[0].severity).toBe("High");
    expect(bad[0].description).toContain("3 records");
    const dnsBlock = (bad[0].canonical as { dns?: { ttl?: unknown; records?: number } } | undefined)?.dns;
    expect(dnsBlock?.ttl).toEqual({ min: 30, max: 300 });
    expect(dnsBlock?.records).toBe(3);
  });
});
