import { describe, it, expect } from "vitest";
import { createPreGrader } from "../../src/analysis/cloudStreamPreGrade.js";
import { runInImportPreGrade } from "../../src/analysis/importPreGradeScope.js";
import { compileRuleset } from "../../src/analysis/taggerRules.js";
import { parseNetworkLogs, type NetworkImportOptions } from "../../src/analysis/networkImport.js";
import type { SiemEvent } from "../../src/analysis/siemImport.js";

// Review of #3770 part B: a DNS record past the 65,536 read bound is graded on a probe — the record
// on its own, "joined" with no lead — and kept when a rule raises it. The kept record then joins the
// upload's connection records like any other, and its row is graded again on the JOINED words. A rule
// whose match the join text breaks (here: the answer's tag sits right after "answered" only while no
// lead is shown) raised the probe and missed the row: the record lost its raised rank and its raise.
// The worse of the probe's raise and the final grade now decides. Synthetic data only.

// Matches "answered [returned: …" — the probe's words; a lead tag in between breaks it.
const PROBE_ONLY = compileRuleset({
  bad: {
    any: [{ field: "description", regex: "bad3770\\.example\\.test\\] A → answered \\[returned" }],
    severity: "High",
    mitre: ["T1071.004"],
    tags: ["bad"],
  },
});
const under = <T>(fn: () => T): Promise<T> =>
  runInImportPreGrade(createPreGrader(PROBE_ONLY), async () => fn());

const T0 = 1767225600;
const READ_BOUND = 65_536;
const dns = (i: number, query = `host${i % 100}.example.test`, answer = "10.1.2.3"): object => ({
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
  TTLs: [60],
});
const conn = (i: number, dst: string): object => ({
  ts: T0 + i,
  _path: "conn",
  uid: `K${i}`,
  "id.orig_h": "10.0.0.5",
  "id.orig_p": 50000,
  "id.resp_h": dst,
  "id.resp_p": 443,
  proto: "tcp",
  orig_bytes: 100,
  resp_bytes: 300,
  conn_state: "SF",
});
const lines = (rows: object[]): string => rows.map((r) => JSON.stringify(r)).join("\n");
const parse = (text: string, opts: NetworkImportOptions = {}) =>
  parseNetworkLogs(text, { filename: "mixed.json", ...opts });
const bad = (events: SiemEvent[]): SiemEvent[] =>
  events.filter((e) => e.description.includes("[query: bad3770.example.test]"));
const filler = Array.from({ length: READ_BOUND }, (_, i) => dns(i));

describe("a late DNS record keeps its probe's raise after the join (review of #3770)", () => {
  it("joined to a connection, the row's words differ from the probe's and the raise stays", async () => {
    const late = dns(READ_BOUND + 10, "bad3770.example.test", "203.0.113.9");
    const text = lines([...filler, late, conn(READ_BOUND + 11, "203.0.113.9")]);
    // Under a budget the 100 filler names exceed, the raised record must be kept and graded.
    const { events } = await under(() => parse(text, { maxEvents: 40 }));
    const [row] = bad(events);
    expect(row?.description).toContain("inside the window"); // the joined words, not the probe's
    expect(row?.severity).toBe("High");
    expect(row?.mitreTechniques).toContain("T1071.004");
  });

  it("folded into a retained shape with the same joined words, the row carries the raise", async () => {
    // The same lookup inside the bound and past it, each followed by a connection a second later:
    // both rows show the same lead words, so the late record repeats the retained shape, which no
    // rule raised (its joined words miss the rule).
    const early = dns(5, "bad3770.example.test", "203.0.113.9");
    const late = dns(READ_BOUND + 10, "bad3770.example.test", "203.0.113.9");
    const text = lines([
      early,
      conn(6, "203.0.113.9"),
      ...filler.slice(1),
      late,
      conn(READ_BOUND + 11, "203.0.113.9"),
    ]);
    const { events } = await under(() => parse(text, { maxEvents: 40 }));
    const [row] = bad(events);
    expect(row?.description).toContain("2 records");
    expect(row?.severity).toBe("High");
  });

  it("unscoped, the same uploads are unchanged by the fix (the late record is counted, not read)", () => {
    const late = dns(READ_BOUND + 10, "bad3770.example.test", "203.0.113.9");
    const { events } = parse(lines([...filler, late, conn(READ_BOUND + 11, "203.0.113.9")]), {
      maxEvents: 40,
    });
    expect(bad(events)).toHaveLength(0);
  });
});
