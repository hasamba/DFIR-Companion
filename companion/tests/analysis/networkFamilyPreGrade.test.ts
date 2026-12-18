import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { createPreGrader } from "../../src/analysis/cloudStreamPreGrade.js";
import { runInImportPreGrade } from "../../src/analysis/importPreGradeScope.js";
import { compileRuleset } from "../../src/analysis/taggerRules.js";
import { compileText } from "../../src/analysis/taggerStore.js";
import { parseNetworkLogs, type NetworkImportOptions } from "../../src/analysis/networkImport.js";
import { selectFlows, ungradedNote } from "../../src/analysis/networkImportDecisions.js";
import { tallyFlow, type FlowAgg } from "../../src/analysis/zeekConnFlows.js";
import { TLS_SHAPES_MAX, readZeekSsl, type TlsTally } from "../../src/analysis/tlsSession.js";
import { createTlsShapeRaiser, mergeLateShape } from "../../src/analysis/tlsShapeRaise.js";
import { createShapeRaiser } from "../../src/analysis/rowRaiser.js";
import { WEB_SHAPES_MAX } from "../../src/analysis/webChainRows.js";
import type { SiemEvent } from "../../src/analysis/siemImport.js";

// #3770 part A: the flow, TLS, web and SMB rows of a Zeek/Suricata upload were cut before the
// import's tagger pre-grade (#3727) — by each family's budget cut (flows by bytes, TLS most seen, web
// file identity first, SMB in arrival order), by the TLS/web 8,192-shape folds, and by the telemetry
// round-robin. A row a rule grades never met its rule. Synthetic data only: .example.test names,
// 10.x, 198.51.100.x and 203.0.113.x addresses.

const RULES = compileRuleset({
  bad: {
    any: [
      {
        field: "description",
        contains: ["203.0.113.70", "bad-tls.example.test", "/evil-3770.php", "evil3770.exe"],
      },
    ],
    severity: "High",
    mitre: ["T1071"],
    tags: ["bad"],
  },
});
const BROAD = compileRuleset({
  every_test_name: {
    any: [{ field: "description", contains: [".example.test", "/p/"] }],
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
const client = (i: number): string => `10.0.${i % 50}.${(i % 200) + 2}`;
const far = (i: number): string => `198.51.${100 + (Math.floor(i / 250) % 100)}.${i % 250}`;
const conn = (i: number, dst = far(i), bytes = 1000 + i, port = 443): object => ({
  ts: T0 + i,
  _path: "conn",
  uid: `C${i}`,
  "id.orig_h": client(i),
  "id.orig_p": 40000 + (i % 1000),
  "id.resp_h": dst,
  "id.resp_p": port,
  proto: "tcp",
  orig_bytes: bytes,
  resp_bytes: bytes * 3,
  conn_state: "SF",
});
const ssl = (i: number, sni = `h${i}.svc.example.test`): object => ({
  ts: T0 + i,
  _path: "ssl",
  uid: `S${i}`,
  "id.orig_h": client(i),
  "id.orig_p": 40000 + (i % 1000),
  "id.resp_h": `198.51.100.${i % 250}`,
  "id.resp_p": 443,
  version: "TLSv13",
  cipher: "TLS_AES_128_GCM_SHA256",
  server_name: sni,
  established: true,
});
const x509 = (i: number, subject = `CN=h${i}.svc.example.test`): object => ({
  ts: T0 + i,
  _path: "x509",
  id: `F${i}`,
  "certificate.serial": `0A${i.toString(16).padStart(6, "0")}`,
  "certificate.subject": subject,
  "certificate.issuer": "CN=Test CA,O=Example Test",
  "certificate.not_valid_before": T0 - 1_000_000,
  "certificate.not_valid_after": T0 + 6_000_000,
  host_cert: true,
  client_cert: false,
});
const http = (i: number, uri = `/p/${i}.html`): object => ({
  ts: T0 + i,
  _path: "http",
  uid: `H${i}`,
  "id.orig_h": client(i),
  "id.orig_p": 40000 + (i % 1000),
  "id.resp_h": `198.51.100.${i % 250}`,
  "id.resp_p": 80,
  method: "GET",
  host: `www${i % 50}.example.test`,
  uri,
  status_code: 200,
  user_agent: "Mozilla/5.0",
});
const smb = (i: number, filename = `docs\\f${i}.docx`, share = `\\\\fs01\\share${i % 20}`): object => ({
  timestamp: new Date((T0 + i) * 1000).toISOString(),
  event_type: "smb",
  flow_id: 1000 + i,
  src_ip: client(i),
  dest_ip: "10.0.1.5",
  dest_port: 445,
  smb: {
    id: i,
    command: "SMB2_COMMAND_CREATE",
    status: "STATUS_SUCCESS",
    share,
    filename,
    disposition: "FILE_OPEN",
    fuid: `F${i}`,
  },
});
const notice = (i: number): object => ({
  ts: T0 + i,
  _path: "notice",
  note: "Scan::Port_Scan",
  msg: `203.0.113.9 scanned ${i} ports of 10.0.0.5`,
  src: "203.0.113.9",
  dst: "10.0.0.5",
});
const many = (n: number, f: (i: number) => object): object[] => Array.from({ length: n }, (_, i) => f(i));
const lines = (rows: object[]): string => rows.map((r) => JSON.stringify(r)).join("\n");
const parse = (text: string, opts: NetworkImportOptions = {}) =>
  parseNetworkLogs(text, { filename: "mixed.json", ...opts });
const hits = (events: SiemEvent[], needle: string): SiemEvent[] =>
  events.filter((e) => e.description.includes(needle));
const overflow = (events: SiemEvent[], what: string): SiemEvent[] =>
  events.filter((e) => e.description.startsWith("[overflow:") && e.description.includes(what));

const SLOW = 60_000;
const FLOW_LATE = lines([...many(5000, (i) => conn(i)), conn(5000, "203.0.113.70", 100)]);
const TLS_LATE = lines([...many(5000, (i) => ssl(i)), ssl(5000, "bad-tls.example.test")]);
const TLS_PAST = lines([...many(9000, (i) => ssl(i)), ssl(9000, "bad-tls.example.test")]);
const WEB_LATE = lines([...many(5000, (i) => http(i)), http(5000, "/evil-3770.php")]);
const WEB_PAST = lines([...many(9000, (i) => http(i)), http(9000, "/evil-3770.php")]);
const SMB_LATE = lines([...many(5000, (i) => smb(i)), smb(5000, "tools\\evil3770.exe")]);

describe("network flow rows are graded before the byte-order budget cut (#3770)", () => {
  it("a small flow to a bad address after 5,000 bigger flows is kept High at the default budget", async () => {
    const r = await under(RULES, () => parse(FLOW_LATE));
    expect(hits(r.events, "203.0.113.70").map((e) => e.severity)).toEqual(["High"]);
    expect(hits(r.events, "203.0.113.70")[0].canonical?.event?.type).toBe("flow");
  });

  it("outside a pre-grade scope the byte-order cut is unchanged: the small flow is still cut", () => {
    expect(hits(parse(FLOW_LATE).events, "203.0.113.70")).toHaveLength(0);
  });

  it("a raised flow survives the telemetry round-robin when notices fill the budget", async () => {
    const text = lines([...many(2100, notice), ...many(500, (i) => conn(i)), conn(9999, "203.0.113.70", 1)]);
    const r = await under(RULES, () => parse(text));
    expect(hits(r.events, "203.0.113.70").map((e) => e.severity)).toEqual(["High"]);
  });

  it("past the grading cap the rest of the flows are counted as ungraded and stay in byte order", () => {
    const sink = new Map<string, FlowAgg>();
    for (let i = 0; i < 30; i++) tallyFlow(conn(i) as Record<string, unknown>, `t${i}`, sink);
    tallyFlow(conn(30, "203.0.113.70", 1) as Record<string, unknown>, "t30", sink);
    const grader = createPreGrader(RULES);
    const capped = selectFlows(sink, "", 5, grader, 10);
    expect(capped.ungraded).toBe(21);
    expect(capped.raised).toHaveLength(0); // the bad flow is past the cap
    expect(capped.ranked).toHaveLength(5);
    const full = selectFlows(sink, "", 5, grader, 100);
    expect(full.ungraded).toBe(0);
    expect(full.raised.map((r) => r.dstIp)).toEqual(["203.0.113.70"]);
    expect(ungradedNote({ flowsUngraded: 21 })).toBe("21 flow(s) not checked against the tagger rules");
    expect(ungradedNote({})).toBe("");
  });

  it("the raised flows are bounded by the event budget", () => {
    const sink = new Map<string, FlowAgg>();
    for (let i = 0; i < 30; i++)
      tallyFlow(conn(i, "203.0.113.70", 1000 + i, 1000 + i) as Record<string, unknown>, `t${i}`, sink);
    const r = selectFlows(sink, "", 7, createPreGrader(RULES));
    expect(r.raised).toHaveLength(7);
    // Ties on severity keep the biggest flows.
    expect(r.raised[0].description).toContain(":1029");
  });
});

describe("network TLS rows are graded before the shape bound and the family budget (#3770)", () => {
  it("a bad SNI last among 5,000 is kept High at the default budget", async () => {
    const r = await under(RULES, () => parse(TLS_LATE));
    expect(hits(r.events, "bad-tls.example.test").some((e) => e.severity === "High")).toBe(true);
  });

  it(
    "a bad SNI last among 9,000 is kept High past the 8,192-shape bound",
    async () => {
      const r = await under(RULES, () => parse(TLS_PAST, { maxEvents: 20_000 }));
      const bad = hits(r.events, "bad-tls.example.test").filter((e) => e.description.startsWith("TLS "));
      expect(bad.map((e) => e.severity)).toEqual(["High"]);
      expect(overflow(r.events, "TLS record")).toHaveLength(1);
    },
    SLOW,
  );

  it(
    "past 8,192 raised shapes the overflow row carries the worst raise",
    async () => {
      const r = await under(BROAD, () => parse(lines(many(9000, (i) => ssl(i))), { maxEvents: 20_000 }));
      const over = overflow(r.events, "TLS record");
      expect(over).toHaveLength(1);
      expect(over[0].severity).toBe("Medium");
      expect(over[0].mitreTechniques).toContain("T1071");
      expect(over[0].taggerRaisedFrom).toBe("Info");
      const sessions = r.events.filter((e) => e.description.startsWith("TLS "));
      expect(sessions.length).toBeLessThanOrEqual(TLS_SHAPES_MAX);
    },
    SLOW,
  );
});

describe("TLS certificate and late-session tallies keep raised shapes (#3770)", () => {
  it(
    "a bad certificate subject last among 9,000 certificates is kept High past the 8,192-shape bound",
    async () => {
      const text = lines([...many(9000, (i) => x509(i)), x509(9000, "CN=bad-tls.example.test")]);
      const r = await under(RULES, () => parse(text, { maxEvents: 20_000 }));
      const bad = hits(r.events, "bad-tls.example.test");
      expect(bad.map((e) => e.severity)).toEqual(["High"]);
      expect(overflow(r.events, "certificate record")).toHaveLength(1);
    },
    SLOW,
  );

  it("a raised late shape evicts an unraised one; a late overflow row carries its raise", () => {
    const sink = new Map<string, TlsTally>();
    const raiser = createTlsShapeRaiser(sink, createPreGrader(RULES))!;
    const obs = (i: number, sni: string) => readZeekSsl(ssl(i, sni) as Record<string, unknown>, "");
    const plain: TlsTally = { first: obs(1, "a.example.test"), count: 1, firstTs: "t1" };
    sink.set("plain", plain);
    raiser.track(sink, "plain", undefined);
    const raise = { severity: "High" as const, mitre: ["T1071"], taggerRaisedFrom: "Info" as const };
    mergeLateShape(
      sink,
      "bad",
      { first: obs(2, "bad-tls.example.test"), count: 2, firstTs: "t2", raise },
      1,
      raiser,
    );
    expect(sink.has("bad")).toBe(true);
    expect(sink.has("plain")).toBe(false);
    const over = [...sink.values()].find((t) => t.overflow)!;
    expect(over.count).toBe(1); // the evicted shape's record
    // A late overflow row merging in carries its raise.
    const lateOver: TlsTally = {
      first: obs(3, "x.example.test"),
      count: 4,
      firstTs: "t3",
      overflow: true,
      raise,
    };
    mergeLateShape(sink, "late-overflow", lateOver, 1, raiser);
    expect(over.count).toBe(5);
    expect(over.raise?.severity).toBe("High");
  });

  it("the shape raiser stops grading at its cap and counts what it did not grade", () => {
    const shapes = createShapeRaiser(createPreGrader(RULES), 2);
    const row = (d: string) => ({
      timestamp: "",
      description: d,
      severity: "Info" as const,
      mitre: [],
      aggKey: d,
    });
    expect(shapes.raise("a", () => row("a"))).toBeNull();
    expect(shapes.raise("b", () => row("bad-tls.example.test"))?.severity).toBe("High");
    expect(shapes.raise("c", () => row("bad-tls.example.test"))).toBeUndefined();
    expect(shapes.raise("c", () => row("bad-tls.example.test"))).toBeUndefined();
    expect(shapes.ungraded).toBe(2);
    expect(shapes.raise("b", () => row("x"))?.severity).toBe("High"); // cached, not regraded
    expect(shapes.raise("d", () => row("bad-tls.example.test"), false)?.severity).toBe("High"); // uncapped
  });
});

describe("network web rows are graded before the shape bound and the family budget (#3770)", () => {
  it("a bad URI last among 5,000 is kept High at the default budget", async () => {
    const r = await under(RULES, () => parse(WEB_LATE));
    expect(hits(r.events, "/evil-3770.php").map((e) => e.severity)).toEqual(["High"]);
  });

  it(
    "a bad URI last among 9,000 is kept High past the 8,192-shape bound",
    async () => {
      const r = await under(RULES, () => parse(WEB_PAST, { maxEvents: 20_000 }));
      expect(hits(r.events, "/evil-3770.php").map((e) => e.severity)).toEqual(["High"]);
      expect(overflow(r.events, "request record")).toHaveLength(1);
    },
    SLOW,
  );

  it(
    "past 8,192 raised shapes the overflow row carries the worst raise",
    async () => {
      const r = await under(BROAD, () => parse(lines(many(9000, (i) => http(i))), { maxEvents: 20_000 }));
      const over = overflow(r.events, "request record");
      expect(over).toHaveLength(1);
      expect(over[0].severity).toBe("Medium");
      expect(over[0].taggerRaisedFrom).toBe("Info");
      const requests = r.events.filter((e) => e.description.includes("GET "));
      expect(requests.length).toBeLessThanOrEqual(WEB_SHAPES_MAX);
    },
    SLOW,
  );
});

describe("network SMB rows are graded before the arrival-order budget cut (#3770)", () => {
  it("a bad file last among 5,000 operations is kept High at the default budget", async () => {
    const r = await under(RULES, () => parse(SMB_LATE, { filename: "eve.json" }));
    expect(hits(r.events, "evil3770.exe").map((e) => e.severity)).toEqual(["High"]);
  });

  it("a late PSEXESVC.exe write on ADMIN$ keeps its bundled-rule Medium row at the default budget", async () => {
    const text = lines([...many(5000, (i) => smb(i)), smb(5000, "PSEXESVC.exe", "\\\\srv07\\ADMIN$")]);
    const r = await under(BUNDLED, () => parse(text, { filename: "eve.json" }));
    const psexec = hits(r.events, "PSEXESVC.exe");
    expect(psexec).toHaveLength(1);
    expect(psexec[0].severity).toBe("Medium");
    expect(psexec[0].mitreTechniques).toEqual(expect.arrayContaining(["T1021.002", "T1570"]));
    // The pre-grade probe skips the envelope; the kept row is built in full.
    expect(psexec[0].canonical?.event?.type).toBe("smb");
    // Unscoped, the arrival-order cut still drops it — the scope is what keeps it.
    expect(hits(parse(text, { filename: "eve.json" }).events, "PSEXESVC.exe")).toHaveLength(0);
  });
});

describe("no scope and a grader that matches nothing give the same output (#3770)", () => {
  it(
    "byte-identical across every family",
    async () => {
      const mixed = lines([
        ...many(300, (i) => conn(i)),
        ...many(300, (i) => ssl(i)),
        ...many(300, (i) => http(i)),
        ...many(300, (i) => smb(i)),
        ...many(30, notice),
      ]);
      const cases: [string, NetworkImportOptions][] = [
        [mixed, { maxEvents: 100 }],
        [mixed, {}],
        [FLOW_LATE, {}],
        [TLS_PAST, { maxEvents: 20_000 }],
        [WEB_PAST, { maxEvents: 20_000 }],
        [SMB_LATE, { filename: "eve.json" }],
      ];
      for (const [text, opts] of cases) {
        const bare = parse(text, opts);
        const graded = await under(NOTHING, () => parse(text, opts));
        // Compared as one boolean: a diff of two multi-megabyte strings overflows the worker channel.
        expect(JSON.stringify(graded) === JSON.stringify(bare), `${opts.maxEvents ?? "default"}`).toBe(true);
      }
    },
    SLOW,
  );
});
