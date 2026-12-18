import { describe, it, expect } from "vitest";
import { createPreGrader } from "../../src/analysis/cloudStreamPreGrade.js";
import { runInImportPreGrade } from "../../src/analysis/importPreGradeScope.js";
import { compileRuleset } from "../../src/analysis/taggerRules.js";
import { parseNetworkLogs, type NetworkImportOptions } from "../../src/analysis/networkImport.js";

// Review of #3770: inside a pre-grade scope, every row a tagger rule raises took a slot of the shared
// telemetry budget before the round-robin, but a row the IMPORTER graded above Info (a web request
// carrying an attack pattern, Medium) stayed in the round-robin. Budget 2, one rule-raised Low RDP
// flow, one ordinary flow and one Medium web request: the RDP flow took a slot, the ordinary flow
// took the round-robin's only slot, and the Medium request never reached the aggregator — which the
// two-slot round-robin before #3770 admitted. Synthetic data only: 10.x, 198.51.100.x.

const RDP_LOW = compileRuleset({
  rdp: { any: [{ field: "port", equals: "3389" }], severity: "Low", mitre: ["T1021.001"], tags: ["rdp"] },
});
const NOTHING = compileRuleset({
  none: { any: [{ field: "description", contains: "no-such-text" }], severity: "High" },
});
const under = <T>(rules: ReturnType<typeof compileRuleset>, fn: () => T): Promise<T> =>
  runInImportPreGrade(createPreGrader(rules), async () => fn());

const T0 = 1767225600;
const conn = (i: number, port: number, bytes: number): object => ({
  ts: T0 + i,
  _path: "conn",
  uid: `C${i}`,
  "id.orig_h": "10.0.0.5",
  "id.orig_p": 40000 + i,
  "id.resp_h": `198.51.100.${i}`,
  "id.resp_p": port,
  proto: "tcp",
  orig_bytes: bytes,
  resp_bytes: bytes * 3,
  conn_state: "SF",
});
const http = (i: number, uri: string): object => ({
  ts: T0 + i,
  _path: "http",
  uid: `H${i}`,
  "id.orig_h": "10.0.0.5",
  "id.orig_p": 41000 + i,
  "id.resp_h": "198.51.100.80",
  "id.resp_p": 80,
  method: "GET",
  host: "www.example.test",
  uri,
  status_code: 200,
  user_agent: "Mozilla/5.0",
});
const ATTACK = "/cgi-bin/x?cmd=cat%20/etc/passwd";
const lines = (rows: object[]): string => rows.map((r) => JSON.stringify(r)).join("\n");
const parse = (text: string, opts: NetworkImportOptions = {}) =>
  parseNetworkLogs(text, { filename: "mixed.json", ...opts });

describe("the shared telemetry budget inside a pre-grade scope (review of #3770)", () => {
  const text = lines([conn(1, 3389, 100), conn(2, 443, 900_000), http(3, ATTACK)]);
  const medium = (events: { severity: string; description: string }[]) =>
    events.filter((e) => e.severity === "Medium" && e.description.includes("web-attack"));

  it("an importer-graded Medium web request outlives a rule-raised Low flow's budget slot", async () => {
    const plain = parse(text, { maxEvents: 2 });
    expect(medium(plain.events)).toHaveLength(1); // the round-robin admits it unscoped
    const scoped = await under(RDP_LOW, () => parse(text, { maxEvents: 2 }));
    expect(medium(scoped.events)).toHaveLength(1);
    expect(scoped.events.some((e) => e.severity === "Low" && e.description.includes("3389"))).toBe(true);
    expect(scoped.events).toHaveLength(2);
  });

  it("graded rows beyond the round-robin's reach are kept once something is raised", async () => {
    // Twelve Medium requests and one big flow at budget 4: the round-robin alone gives web two slots.
    const rows = [
      conn(1, 3389, 100),
      conn(2, 443, 900_000),
      ...Array.from({ length: 12 }, (_, i) => http(10 + i, `${ATTACK}&n=${i}`)),
    ];
    const scoped = await under(RDP_LOW, () => parse(lines(rows), { maxEvents: 4 }));
    // The aggregator cuts by severity: four Medium requests fill the cap.
    expect(medium(scoped.events)).toHaveLength(4);
  });

  it("unscoped, and scoped with nothing raised, the selection is unchanged", async () => {
    const rows = [
      conn(1, 3389, 100),
      conn(2, 443, 900_000),
      ...Array.from({ length: 12 }, (_, i) => http(10 + i, `${ATTACK}&n=${i}`)),
    ];
    const plain = parse(lines(rows), { maxEvents: 4 });
    // The round-robin of the two families (flows, web) under 4 slots: two flows, two requests.
    expect(medium(plain.events)).toHaveLength(2);
    const graded = await under(NOTHING, () => parse(lines(rows), { maxEvents: 4 }));
    expect(JSON.stringify(graded)).toBe(JSON.stringify(plain));
  });
});
