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

// The same gap for web and SMB (review of #3770): a late record's probe is a solo join, so every
// partner it names is "not among the records read" (web) or absent (SMB, no CREATE). Once admitted it
// joins its retained partner and those words change; a rule that needs them raised the probe only.
const WEB_SMB_PROBE_ONLY = compileRuleset({
  web_body: {
    any: [{ field: "description", regex: "late3770\\.php.*body: not among the records read" }],
    severity: "High",
    mitre: ["T1071.001"],
    tags: ["bad"],
  },
  web_request: {
    any: [{ field: "description", regex: "late3770\\.exe.*request: not among the records read" }],
    severity: "High",
    mitre: ["T1105"],
    tags: ["bad"],
  },
  smb_create: {
    any: [
      {
        field: "description",
        regex: "late3770\\.dll.*\\[create: no matching file record in this upload\\]",
      },
    ],
    severity: "High",
    mitre: ["T1021.002"],
    tags: ["bad"],
  },
});
const NOTHING = compileRuleset({
  none: { any: [{ field: "description", contains: "no-such-text-3770" }], severity: "High" },
});
const scoped = <T>(rules: ReturnType<typeof compileRuleset>, fn: () => T): Promise<T> =>
  runInImportPreGrade(createPreGrader(rules), async () => fn());

const http = (i: number, uri = `/p/${i % 100}.html`, extra: object = {}): object => ({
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
  ...extra,
});
const file = (i: number, fuid: string, filename = `f${i % 100}.bin`, extra: object = {}): object => ({
  ts: T0 + i,
  _path: "files",
  fuid,
  source: "HTTP",
  mime_type: "application/octet-stream",
  filename,
  seen_bytes: 4096,
  total_bytes: 4096,
  ...extra,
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
    filename,
    fuid: `F${i % 100}`,
    ...extra,
  },
});
const SLOW = 120_000;
const named = (events: SiemEvent[], needle: string): SiemEvent[] =>
  events.filter((e) => e.description.includes(needle));

// A late request whose response body is a retained files record.
const WEB_REQUEST = lines([
  file(1, "FBODY3770", "payload.bin"),
  ...Array.from({ length: READ_BOUND }, (_, i) => http(i)),
  http(READ_BOUND + 10, "/late3770.php", { resp_fuids: ["FBODY3770"] }),
]);
// The same request inside the bound and past it: one shape, the retained row no rule raised.
const WEB_REPEAT = lines([
  file(1, "FBODY3770", "payload.bin"),
  http(0, "/late3770.php", { resp_fuids: ["FBODY3770"] }),
  ...Array.from({ length: READ_BOUND - 1 }, (_, i) => http(i + 1)),
  http(READ_BOUND + 10, "/late3770.php", { resp_fuids: ["FBODY3770"] }),
]);
// A late files record whose carrier request is retained.
const WEB_TRANSFER = lines([
  http(1, "/dl/tool.html", { uid: "HCARRY", resp_fuids: ["FLATE3770"] }),
  ...Array.from({ length: READ_BOUND }, (_, i) => file(i, `F${i}`)),
  file(READ_BOUND + 10, "FLATE3770", "late3770.exe", { conn_uids: ["HCARRY"] }),
]);
// A late READ of a file whose CREATE is retained.
const SMB_READ = lines(
  [
    smb(1, "tools\\late3770.dll", {
      command: "SMB2_COMMAND_CREATE",
      disposition: "FILE_OPEN",
      fuid: "FLATE3770",
    }),
    ...Array.from({ length: READ_BOUND }, (_, i) => smb(i + 2)),
    smb(READ_BOUND + 10, "tools\\late3770.dll", { fuid: "FLATE3770" }),
  ].map((r, i) => (i === 0 || i === READ_BOUND + 1 ? { ...r, flow_id: 9999 } : r)),
);

describe("a late web or SMB record keeps its probe's raise after the join (review of #3770)", () => {
  it(
    "a late request joined to its retained body: the joined words miss the rule, the raise stays",
    async () => {
      const { events } = await scoped(WEB_SMB_PROBE_ONLY, () => parse(WEB_REQUEST, { maxEvents: 40 }));
      const [row] = named(events, "late3770.php");
      expect(row?.description).toContain("body: ");
      expect(row?.description).not.toContain("body: not among the records read");
      expect(row?.severity).toBe("High");
      expect(row?.mitreTechniques).toContain("T1071.001");
    },
    SLOW,
  );

  it(
    "a late request repeating a retained shape moves that row up with the raise",
    async () => {
      const { events } = await scoped(WEB_SMB_PROBE_ONLY, () => parse(WEB_REPEAT, { maxEvents: 40 }));
      const [row] = named(events, "late3770.php");
      expect(row?.description).toContain("2 records");
      expect(row?.severity).toBe("High");
    },
    SLOW,
  );

  it(
    "a late transfer joined to its retained request: the raise stays",
    async () => {
      const { events } = await scoped(WEB_SMB_PROBE_ONLY, () => parse(WEB_TRANSFER, { maxEvents: 40 }));
      const [row] = named(events, "late3770.exe").filter((e) => e.description.startsWith("Transfer"));
      expect(row?.description).toContain("request: GET");
      expect(row?.severity).toBe("High");
      expect(row?.mitreTechniques).toContain("T1105");
    },
    SLOW,
  );

  it(
    "a late SMB read joined to its retained CREATE: the raise stays",
    async () => {
      const { events } = await scoped(WEB_SMB_PROBE_ONLY, () =>
        parse(SMB_READ, { filename: "eve.json", maxEvents: 40 }),
      );
      const [row] = named(events, "SMB SMB2_COMMAND_READ tools\\late3770.dll");
      expect(row?.description).not.toContain("[create: no matching file record");
      expect(row?.severity).toBe("High");
      expect(row?.mitreTechniques).toContain("T1021.002");
    },
    SLOW,
  );

  it(
    "with a match-nothing grader every upload maps exactly as unscoped",
    async () => {
      for (const [text, filename] of [
        [WEB_REQUEST, "mixed.json"],
        [WEB_REPEAT, "mixed.json"],
        [WEB_TRANSFER, "mixed.json"],
        [SMB_READ, "eve.json"],
      ] as const) {
        const bare = parse(text, { filename, maxEvents: 40 });
        const none = await scoped(NOTHING, () => parse(text, { filename, maxEvents: 40 }));
        expect(none.events).toEqual(bare.events);
      }
    },
    4 * SLOW,
  );
});
