import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { createPreGrader } from "../../src/analysis/cloudStreamPreGrade.js";
import { runInImportPreGrade } from "../../src/analysis/importPreGradeScope.js";
import { compileRuleset } from "../../src/analysis/taggerRules.js";
import { compileText } from "../../src/analysis/taggerStore.js";
import { parseNetworkLogs, type NetworkImportOptions } from "../../src/analysis/networkImport.js";
import { ungradedNote } from "../../src/analysis/networkImportDecisions.js";
import { createLateRecordRaiser } from "../../src/analysis/lateRecordRaise.js";
import { TLS_NODES_MAX } from "../../src/analysis/tlsGraphNodes.js";
import { parseSocrates } from "../../src/analysis/socratesImport.js";
import type { MappedEvent, SiemEvent } from "../../src/analysis/siemImport.js";

// #3770 part B: records past the 65,536 DNS, web and SMB read bounds were never read, so no tagger
// rule saw them; TLS graph nodes past 8,192 per kind folded ungraded. Synthetic data only:
// .example.test names, 10.x, 198.51.100.x and 203.0.113.x addresses.

const RULES = compileRuleset({
  bad: {
    any: [
      {
        field: "description",
        contains: ["bad3770.example.test", "/evil-3770.php", "evil3770.exe", "bad-tls.example.test"],
      },
    ],
    severity: "High",
    mitre: ["T1071"],
    tags: ["bad"],
  },
});
const BROAD = compileRuleset({
  every_name: {
    any: [{ field: "description", contains: [".example.test", "/p/", "docs\\"] }],
    severity: "Medium",
    mitre: ["T1071"],
    tags: ["watched"],
  },
});
const NOTHING = compileRuleset({
  none: { any: [{ field: "description", contains: "no-such-text" }], severity: "High" },
});
const BUNDLED = compileText(
  readFileSync(fileURLToPath(new URL("../../data/tags.yaml", import.meta.url)), "utf8"),
);
const under = <T>(rules: ReturnType<typeof compileRuleset>, fn: () => T): Promise<T> =>
  runInImportPreGrade(createPreGrader(rules), async () => fn());

const T0 = 1767225600;
const READ_BOUND = 65_536;
const dns = (i: number, query = `host${i % 100}.example.test`): object => ({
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
  answers: ["10.1.2.3"],
  TTLs: [60],
});
const http = (i: number, uri = `/p/${i % 100}.html`): object => ({
  ts: T0 + i,
  _path: "http",
  uid: `H${i}`,
  "id.orig_h": "10.0.0.5",
  "id.orig_p": 40000 + (i % 1000),
  "id.resp_h": "198.51.100.7",
  "id.resp_p": 80,
  method: "GET",
  host: "www.example.test",
  uri,
  status_code: 200,
  user_agent: "Mozilla/5.0",
});
const smb = (i: number, filename = `docs\\f${i % 100}.docx`, extra: object = {}): object => ({
  timestamp: new Date((T0 + i) * 1000).toISOString(),
  event_type: "smb",
  flow_id: 1000 + (i % 100),
  src_ip: "10.0.0.5",
  dest_ip: "10.0.1.5",
  dest_port: 445,
  smb: {
    id: i,
    command: "SMB2_COMMAND_READ",
    status: "STATUS_SUCCESS",
    share: `\\\\fs01\\share${i % 20}`,
    filename,
    fuid: `F${i % 100}`,
    ...extra,
  },
});
const ssl = (i: number, sni = `h${i}.svc.example.test`): object => ({
  ts: T0 + i,
  _path: "ssl",
  uid: `S${i}`,
  "id.orig_h": "10.0.0.5",
  "id.orig_p": 40000 + (i % 1000),
  "id.resp_h": `198.51.100.${i % 250}`,
  "id.resp_p": 443,
  version: "TLSv13",
  cipher: "TLS_AES_128_GCM_SHA256",
  server_name: sni,
  established: true,
});
// A name node is emitted once two server addresses answer for it.
const named = (i: number, sni = `h${i}.svc.example.test`): object[] => [ssl(2 * i, sni), ssl(2 * i + 1, sni)];
const manyNamed = (n: number): object[] => Array.from({ length: n }, (_, i) => named(i)).flat();
const many = (n: number, f: (i: number) => object): object[] => Array.from({ length: n }, (_, i) => f(i));
const lines = (rows: object[]): string => rows.map((r) => JSON.stringify(r)).join("\n");
const parse = (text: string, opts: NetworkImportOptions = {}) =>
  parseNetworkLogs(text, { filename: "mixed.json", ...opts });
const hits = (events: SiemEvent[], needle: string): SiemEvent[] =>
  events.filter((e) => e.description.includes(needle));

const SLOW = 120_000;
const PAST = 70_000;
const DNS_PAST = lines([...many(PAST, (i) => dns(i)), dns(PAST, "bad3770.example.test")]);
const WEB_PAST = lines([...many(PAST, (i) => http(i)), http(PAST, "/evil-3770.php")]);
const SMB_PAST = lines([...many(PAST, (i) => smb(i)), smb(PAST, "tools\\evil3770.exe")]);

describe("DNS records past the 65,536 read bound are graded as they are read (#3770)", () => {
  it(
    "a bad name last among 70,000 records over 100 names is kept High",
    async () => {
      const r = await under(RULES, () => parse(DNS_PAST));
      const bad = hits(r.events, "bad3770.example.test");
      expect(bad.map((e) => e.severity)).toEqual(["High"]);
      expect(bad[0].canonical?.event?.type).toBe("dns");
      // The admitted record is not also counted as folded: the rest past the bound still are.
      const over = hits(r.events, "beyond the retained bounds folded");
      expect(over).toHaveLength(1);
      expect(over[0].description).toContain(`${PAST - READ_BOUND} DNS records`);
      expect(over[0].severity).toBe("Info");
    },
    SLOW,
  );

  it(
    "outside a scope the record past the bound is still never read",
    () => {
      expect(hits(parse(DNS_PAST).events, "bad3770.example.test")).toHaveLength(0);
    },
    SLOW,
  );
});

describe("web records past the 65,536 read bound are graded as they are read (#3770)", () => {
  it(
    "a bad URI last among 70,000 requests over 100 URIs is kept High",
    async () => {
      const r = await under(RULES, () => parse(WEB_PAST));
      expect(hits(r.events, "/evil-3770.php").map((e) => e.severity)).toEqual(["High"]);
      expect(hits(parse(WEB_PAST).events, "/evil-3770.php")).toHaveLength(0);
    },
    SLOW,
  );
});

describe("SMB records past the 65,536 read bound are graded as they are read (#3770)", () => {
  it(
    "a bad file last among 70,000 operations over 100 files is kept High",
    async () => {
      const r = await under(RULES, () => parse(SMB_PAST, { filename: "eve.json" }));
      expect(hits(r.events, "evil3770.exe").map((e) => e.severity)).toEqual(["High"]);
      expect(hits(parse(SMB_PAST, { filename: "eve.json" }).events, "evil3770.exe")).toHaveLength(0);
    },
    SLOW,
  );

  it(
    "a late PSEXESVC.exe create on an ADMIN$ tree keeps its bundled-rule Medium past the read bound",
    async () => {
      const connect = {
        timestamp: new Date(T0 * 1000).toISOString(),
        event_type: "smb",
        flow_id: 777,
        src_ip: "10.0.0.9",
        dest_ip: "10.0.1.7",
        dest_port: 445,
        smb: { id: 1, command: "SMB2_COMMAND_TREE_CONNECT", tree_id: 5, share: "\\\\srv07\\ADMIN$" },
      };
      const write = {
        ...connect,
        timestamp: new Date((T0 + PAST + 1) * 1000).toISOString(),
        smb: { id: 2, command: "SMB2_COMMAND_CREATE", tree_id: 5, filename: "PSEXESVC.exe", fuid: "Z1" },
      };
      const text = lines([connect, ...many(PAST, (i) => smb(i)), write]);
      const r = await under(BUNDLED, () => parse(text, { filename: "eve.json" }));
      const row = hits(r.events, "PSEXESVC.exe");
      expect(row).toHaveLength(1);
      expect(row[0].severity).toBe("Medium");
      expect(row[0].mitreTechniques).toEqual(expect.arrayContaining(["T1021.002"]));
      // Joined with the retained records, the kept row carries the tree's share in its envelope.
      expect(JSON.stringify(row[0].canonical)).toContain("ADMIN$");
      expect(hits(parse(text, { filename: "eve.json" }).events, "PSEXESVC.exe")).toHaveLength(0);
    },
    SLOW,
  );
});

describe("TLS graph nodes past 8,192 per kind are graded before they fold (#3770)", () => {
  it(
    "the name node of a bad SNI last among 9,000 names is kept High",
    async () => {
      const text = lines([...manyNamed(9000), ...named(9000, "bad-tls.example.test")]);
      const r = await under(RULES, () => parse(text, { maxEvents: 40_000 }));
      const node = hits(r.events, "TLS-graph").filter((e) => e.description.includes("bad-tls.example.test"));
      expect(node.map((e) => e.severity)).toEqual(["High"]);
      // Unscoped the node folds, as before.
      const bare = hits(parse(text, { maxEvents: 40_000 }).events, "TLS-graph");
      expect(bare.filter((e) => e.description.includes("bad-tls.example.test"))).toHaveLength(0);
    },
    SLOW,
  );

  it(
    "past 8,192 raised nodes of a kind the overflow row carries the worst raise",
    async () => {
      const r = await under(BROAD, () => parse(lines(manyNamed(9000)), { maxEvents: 40_000 }));
      const nodes = r.events.filter((e) => e.description.startsWith("TLS-graph name"));
      expect(nodes.length).toBeLessThanOrEqual(TLS_NODES_MAX);
      const over = r.events.filter(
        (e) => e.description.startsWith("[overflow:") && e.description.includes("name node"),
      );
      expect(over).toHaveLength(1);
      expect(over[0].severity).toBe("Medium");
      expect(over[0].taggerRaisedFrom).toBe("Info");
    },
    SLOW,
  );
});

describe("the late-record raiser keeps raised shapes bounded, worst first (#3770)", () => {
  const row = (d: string): MappedEvent => ({
    timestamp: "",
    description: d,
    severity: "Info",
    mitre: [],
    aggKey: d,
  });
  const SEV = compileRuleset({
    hi: { any: [{ field: "description", contains: "hi-" }], severity: "High" },
    lo: { any: [{ field: "description", contains: "lo-" }], severity: "Low" },
  });

  it("keeps one record per raised shape, evicts the least severe when full, carries the raise", () => {
    const folded: string[] = [];
    const late = createLateRecordRaiser<string>(
      createPreGrader(SEV),
      { shape: (s) => ({ key: s, probe: () => row(s) }), source: () => "src", onFold: (s) => folded.push(s) },
      2,
      100,
    );
    expect(late.offer("plain")).toBe(false);
    expect(late.offer("lo-1")).toBe(true);
    expect(late.offer("lo-1")).toBe(false); // a repeat of a kept shape: counted, not stored
    expect(late.offer("lo-2")).toBe(true);
    expect(late.offer("lo-3")).toBe(false); // full, not worse: folds with its raise
    expect(late.overflowRaise.get("src")?.severity).toBe("Low");
    expect(late.offer("hi-1")).toBe(true); // worse: evicts the oldest Low
    expect(folded).toEqual(["lo-1"]);
    expect(late.kept).toEqual(["lo-2", "hi-1"]);
    expect(late.ungraded).toBe(0);
  });

  it("stops grading at its cap and counts the records it did not grade", () => {
    const late = createLateRecordRaiser<string>(
      createPreGrader(SEV),
      { shape: (s) => ({ key: s, probe: () => row(s) }), source: () => "src", onFold: () => {} },
      10,
      1,
    );
    expect(late.offer("plain")).toBe(false);
    expect(late.offer("hi-1")).toBe(false);
    expect(late.offer("hi-1")).toBe(false);
    expect(late.ungraded).toBe(2);
  });

  it("names every family's unchecked count in the import note", () => {
    expect(ungradedNote({ flowsUngraded: 3 })).toBe("3 flow(s) not checked against the tagger rules");
    expect(
      ungradedNote({ flowsUngraded: 1, dnsRecordsUngraded: 2, webRecordsUngraded: 3, smbRecordsUngraded: 4 }),
    ).toBe(
      "1 flow(s), 2 DNS record(s), 3 web record(s) and 4 SMB record(s) not checked against the tagger rules",
    );
    expect(ungradedNote({ tlsNodesUngraded: 5 })).toBe(
      "5 TLS graph node(s) not checked against the tagger rules",
    );
  });
});

describe("the Socrates import carries the unchecked counts (#3770)", () => {
  it("absent when every row was checked", async () => {
    const eve = JSON.stringify([
      {
        timestamp: "2026-01-01T00:00:00Z",
        event_type: "dns",
        src_ip: "10.0.0.5",
        dns: { rrname: "a.example.test" },
      },
    ]);
    const r = await under(RULES, () => parseSocrates(eve));
    expect(ungradedNote(r)).toBe("");
  });
});

describe("no scope and a grader that matches nothing give the same output past the read bounds (#3770)", () => {
  it(
    "byte-identical for DNS, web, SMB and TLS graph",
    async () => {
      const cases: [string, NetworkImportOptions][] = [
        [DNS_PAST, {}],
        [WEB_PAST, {}],
        [SMB_PAST, { filename: "eve.json" }],
        [lines(manyNamed(9000)), { maxEvents: 40_000 }],
      ];
      for (const [text, opts] of cases) {
        const bare = parse(text, opts);
        const graded = await under(NOTHING, () => parse(text, opts));
        expect(JSON.stringify(graded) === JSON.stringify(bare), text.slice(0, 40)).toBe(true);
      }
    },
    SLOW * 2,
  );
});
