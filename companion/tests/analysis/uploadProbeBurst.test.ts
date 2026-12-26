import { describe, it, expect } from "vitest";
import {
  buildSiemResult,
  parseSiemExport,
  type SiemImportOptions,
  type SiemParseResult,
} from "../../src/analysis/siemImport.js";
import { WindowsEventBuilder } from "../../src/analysis/siemBuildProgress.js";
import { isExecutableUpload } from "../../src/analysis/uploadProbeBurst.js";

// #3827: a web application's own upload log (a custom Log Analytics table), rejecting script files
// from one client within seconds. Synthetic host, customer and RFC 5737 addresses.
let n = 0;
function upload(at: string, file: string, decision: string, xff: string, over: object = {}): object {
  n += 1;
  const ext = file.slice(file.lastIndexOf("."));
  return {
    TimeGenerated: at,
    Computer: "web-syn-01.corp.example",
    FilePath: "C:\\inetpub\\app\\logs\\upload-20230705.log",
    RawData: `${at} rid=r-${n} ip=10.0.4.5 xff=${xff} customer=CUS-1 file="${file}" ext=${ext} decision=${decision}`,
    ClientIP: n % 2 ? "10.0.4.4" : "10.0.4.5", // the gateway's two instances, not the client
    Xff: xff,
    FileName: `"${file}"`,
    Ext: ext,
    Decision: decision,
    Type: "AppUpload_CL",
    ...over,
  };
}
const rows = (records: object[]) =>
  parseSiemExport(records.map((r) => JSON.stringify(r)).join("\n"), { aggregate: false })
    .events.filter((e) => /upload/i.test(e.description))
    .sort((a, b) => a.timestamp.localeCompare(b.timestamp));

describe("upload-filter probing (#3827)", () => {
  it("three rejected script uploads from one client within a minute are Medium", () => {
    const out = rows([
      upload("2023-07-05T18:46:17Z", "art.aspx", "rejected", "203.0.113.9:57396"),
      upload("2023-07-05T18:46:20Z", "art.asp", "rejected", "203.0.113.9:57440"),
      upload("2023-07-05T18:46:21Z", "art.pdf.aspx", "rejected", "203.0.113.9:57452"),
    ]);
    expect(out.map((e) => e.severity)).toEqual(["Medium", "Medium", "Medium"]);
    expect(out[0].mitreTechniques).toContain("T1505.003");
    expect(out[2].description).toContain("upload filter probing: art.pdf.aspx rejected");
    expect(out[2].description).toContain("from 203.0.113.9 within a minute");
  });

  it("a double extension with the script type first counts too", () => {
    expect(isExecutableUpload("art.aspx.jpg")).toBe(true);
    expect(isExecutableUpload("a..config")).toBe(true);
    expect(isExecutableUpload("statement.pdf")).toBe(false);
    expect(isExecutableUpload("photo.backup.jpg")).toBe(false);
  });

  it("a single rejected upload stays Low", () => {
    const out = rows([upload("2023-07-05T03:40:42Z", "qa-probe.aspx", "rejected", "198.51.100.20:52111")]);
    expect(out.map((e) => e.severity)).toEqual(["Low"]);
  });

  it("rejections spread over minutes, from different clients, or of documents stay Low", () => {
    const spread = rows([
      upload("2023-07-05T15:00:00Z", "t.aspx", "rejected", "198.51.100.20"),
      upload("2023-07-05T15:02:00Z", "t.aspx", "rejected", "198.51.100.20"),
      upload("2023-07-05T15:04:00Z", "t.aspx", "rejected", "198.51.100.20"),
    ]);
    const clients = rows([
      upload("2023-07-05T16:00:00Z", "a.aspx", "rejected", "198.51.100.21"),
      upload("2023-07-05T16:00:01Z", "b.aspx", "rejected", "198.51.100.22"),
      upload("2023-07-05T16:00:02Z", "c.aspx", "rejected", "198.51.100.23"),
    ]);
    const docs = rows([
      upload("2023-07-05T17:00:00Z", "scan.tiff", "rejected", "198.51.100.30"),
      upload("2023-07-05T17:00:01Z", "scan2.tiff", "rejected", "198.51.100.30"),
      upload("2023-07-05T17:00:02Z", "scan3.tiff", "rejected", "198.51.100.30"),
    ]);
    expect([...spread, ...clients, ...docs].every((e) => e.severity === "Low")).toBe(true);
  });

  it("accepted uploads never count", () => {
    const out = rows([
      upload("2023-07-05T18:00:00Z", "a.aspx", "accepted", "203.0.113.9"),
      upload("2023-07-05T18:00:01Z", "b.aspx", "accepted", "203.0.113.9"),
      upload("2023-07-05T18:00:02Z", "c.aspx", "rejected", "203.0.113.9"),
    ]);
    expect(out.every((e) => e.severity === "Low")).toBe(true);
  });

  it("reads a raw log line when the table has no parsed columns", () => {
    const raw = (at: string, file: string) => ({
      TimeGenerated: at,
      Computer: "web-syn-01.corp.example",
      FilePath: "C:\\inetpub\\app\\logs\\upload-20230705.log",
      RawData: `${at} ip=10.0.4.5 xff=203.0.113.9:4000 file="${file}" decision=rejected`,
    });
    const out = rows([
      raw("2023-07-05T18:56:33Z", "art.asmx"),
      raw("2023-07-05T18:56:33Z", "art.config"),
      raw("2023-07-05T18:56:34Z", "art.ashx"),
    ]);
    expect(out.map((e) => e.severity)).toEqual(["Medium", "Medium", "Medium"]);
  });
});

describe("the NTFS suffix ::$DATA in a rejected name (#4179)", () => {
  const burstOf = (names: string[]) =>
    rows(names.map((f, i) => upload(`2023-07-05T18:46:1${i}Z`, f, "rejected", "203.0.113.9")));

  it("counts a script name sent with the suffix", () => {
    const out = burstOf(["x.aspx::$DATA", "y.asp::$data", "z.ashx::$DATA."]);
    expect(out.map((e) => e.severity)).toEqual(["Medium", "Medium", "Medium"]);
    expect(out[0].description).toContain("upload filter probing: x.aspx::$DATA rejected");
  });

  it("does not count a picture sent with the suffix, and keeps an ordinary colon in a name", () => {
    expect(burstOf(["a.jpg::$DATA", "b.jpg::$DATA", "c.jpg::$DATA"]).every((e) => e.severity === "Low")).toBe(
      true,
    );
    expect(isExecutableUpload("::$DATA")).toBe(false);
    expect(isExecutableUpload("shot 12:30.php")).toBe(true);
  });
});

// The streamed import reads a large JSON Lines file one record at a time: same rows as the whole text.
describe("upload-filter probing in a streamed file (#4179)", () => {
  type Rec = Record<string, unknown>;
  const HOST = "web-syn-01.corp.example";
  // No per-record text: names that differ only in a number fold into one row.
  const plain = (at: string, file: string, decision: string, client = "203.0.113.9"): Rec => ({
    TimeGenerated: at,
    Computer: HOST,
    Xff: client,
    FileName: file,
    Decision: decision,
    Type: "AppUpload_CL",
  });
  const at = (m: number, s = 0): string => new Date(Date.UTC(2026, 2, 2, 10, m, s)).toISOString();
  function streamed(records: Rec[], opts: SiemImportOptions = {}): SiemParseResult {
    const builder = new WindowsEventBuilder("ndjson", opts, { osBehaviour: false });
    records.forEach((r, i) => builder.add(r, i));
    return builder.finish();
  }
  const BURST = ["art.aspx", "art.asp", "art.pdf.aspx"].map((f, i) => plain(at(0, i), f, "rejected"));

  it("grades a burst Medium, with the events and indicators of the whole text", () => {
    const out = streamed(BURST);
    expect(out.events.map((e) => e.severity)).toEqual(["Medium", "Medium", "Medium"]);
    expect(out).toEqual(buildSiemResult(BURST, "ndjson"));
  });

  it("keeps the burst under a Medium severity floor", () => {
    const opts: SiemImportOptions = { minSeverity: "Medium" };
    expect(streamed(BURST, opts).events).toHaveLength(3);
    expect(streamed(BURST, opts)).toEqual(buildSiemResult(BURST, "ndjson", opts));
  });

  const FOLDED = [
    plain(at(20), "f2.php", "rejected", "198.51.100.8"),
    plain(at(21), "f10.php", "accepted", "198.51.100.8"),
  ];

  it.each<[string, SiemImportOptions]>([
    ["folding", {}],
    ["no folding", { aggregate: false }],
    ["a small row cap", { maxEvents: 4 }],
    ["a Medium floor", { minSeverity: "Medium" }],
  ])("equals the whole text on a mixed list with %s", (_label, opts) => {
    const records = [
      plain(at(1), "report.pdf", "accepted"),
      plain(at(1, 5), "art.aspx", "accepted", "198.51.100.7"), // folds with a rejected row that comes later
      ...BURST.map((r, i) => ({ ...r, TimeGenerated: at(2, i) })),
      plain(at(3), "web.config.", "accepted"),
      ...FOLDED,
      plain(at(22), "notes.txt", "rejected"),
    ];
    expect(streamed(records, opts)).toEqual(buildSiemResult(records, "ndjson", opts));
  });

  it("keeps the first upload's name on a row that folds a rejected and an accepted one", () => {
    const { events } = streamed(FOLDED);
    expect(events).toHaveLength(1);
    expect(events[0].count).toBe(2);
    expect(events[0].description).toContain("f2.php");
  });

  it("raises uploads the application wrote to the Windows Application log, as the whole text does", () => {
    const records = [0, 1, 2].map((i) => ({
      "@timestamp": at(0, i),
      log_name: "Application",
      computer_name: HOST,
      event_id: 1000,
      message: `Upload ip=203.0.113.9 file="a${i}.aspx" decision=rejected`,
    }));
    const out = streamed(records);
    expect(out.events.map((e) => e.severity)).toEqual(["Medium"]);
    expect(out).toEqual(buildSiemResult(records, "ndjson"));
  });

  it("counts the largest minute each upload of a long fuzzing run belongs to", () => {
    // 5 in the first minute, then 20,000 at 100 a second from the same client.
    const start = Date.UTC(2026, 2, 2, 10);
    const times = [
      ...Array.from({ length: 5 }, (_, i) => start + i * 1000),
      ...Array.from({ length: 20_000 }, (_, i) => start + 600_000 + i * 10),
    ];
    const records = times.map((t) => plain(new Date(t).toISOString(), "a.aspx", "rejected"));
    const { events } = streamed(records, { aggregate: false, maxEvents: 30_000 });
    expect(events).toHaveLength(20_005);
    expect(events.filter((e) => e.description.includes(", 5 rejected script/"))).toHaveLength(5);
    expect(events.filter((e) => e.description.includes(", 6001 rejected script/"))).toHaveLength(20_000);
  });

  it("two rejected uploads, or three from three clients, stay Low", () => {
    const clients = BURST.map((r, i) => ({ ...r, Xff: `198.51.100.${20 + i}` }));
    for (const records of [BURST.slice(0, 2), clients])
      expect(streamed(records).events.every((e) => e.severity === "Low")).toBe(true);
  });
});

// Marking a burst gives its rows a new key, so an indicator is linked to a probe row after the marking.
describe("the indicators of a rejected script upload lead to its own row (#4205)", () => {
  type Rec = Record<string, unknown>;
  const CLIENT = "203.0.113.9";
  const OTHER = "198.51.100.8";
  const at = (m: number, s = 0): string => new Date(Date.UTC(2026, 2, 2, 10, m, s)).toISOString();
  // One text line per upload. The row key folds the numbers, so the client address is not part of it.
  const line = (time: string, file: string, client = CLIENT): Rec => ({
    "@timestamp": time,
    host: { name: "web-syn-01.corp.example" },
    message: `Upload ip=${client} file="${file}" decision=rejected`,
  });
  const BURST = ["art.aspx", "art.asp", "art.pdf.aspx"].map((f, i) => line(at(0, i), f));

  function streamed(records: Rec[]): SiemParseResult {
    const builder = new WindowsEventBuilder("ndjson", {}, { osBehaviour: false });
    records.forEach((r, i) => builder.add(r, i));
    return builder.finish();
  }
  const READERS: [string, (records: Rec[]) => SiemParseResult][] = [
    ["read whole", (records) => buildSiemResult(records, "ndjson")],
    ["read one record at a time", streamed],
  ];
  /** The rows an indicator leads to. */
  function rowsOf({ events, iocs }: SiemParseResult, value: string) {
    const ioc = iocs.find((i) => i.value.toLowerCase() === value.toLowerCase());
    expect(ioc, value).toBeDefined();
    return events.filter((e) => e.aggKey && ioc?.sourceAggKeys?.includes(e.aggKey));
  }

  it.each(READERS)("the client address of a burst leads to its Medium rows, %s", (_label, read) => {
    const found = rowsOf(read(BURST), CLIENT);
    expect(found.map((e) => e.severity)).toEqual(["Medium", "Medium", "Medium"]);
  });

  it.each(READERS)("each address leads only to the rows of its own client, %s", (_label, read) => {
    const result = read([...BURST, line(at(90), "art.aspx", OTHER)]);
    const burst = rowsOf(result, CLIENT);
    expect(burst).toHaveLength(3);
    expect(burst.every((e) => e.description.includes(`ip=${CLIENT}`))).toBe(true);
    const other = rowsOf(result, OTHER);
    expect(other.map((e) => e.severity)).toEqual(["Low"]);
    expect(other[0].description).toContain(`ip=${OTHER}`);
  });

  it.each(READERS)("the log path leads to the burst and to the accepted uploads, %s", (_label, read) => {
    const names = ["report.pdf", "art.aspx", "art.asp", "art.pdf.aspx", "photo.jpg"];
    const table = names.map((f, i) =>
      upload(at(0, i), f, i % 4 ? "rejected" : "accepted", CLIENT, { ClientIP: "10.0.4.5" }),
    );
    const result = read(table.map((r) => ({ ...r })));
    expect(rowsOf(result, "C:\\inetpub\\app\\logs\\upload-20230705.log")).toHaveLength(5);
  });

  it.each(READERS)("two rejected uploads, no burst, keep their links, %s", (_label, read) => {
    const found = rowsOf(read(BURST.slice(0, 2)), CLIENT);
    expect(found.map((e) => e.severity)).toEqual(["Low", "Low"]);
  });

  it("a site name shared with a DNS query has the same links, in the same order, on both paths", () => {
    const SITE = "portal.example.com";
    const dns: Rec = {
      "@timestamp": at(0),
      log_name: "Microsoft-Windows-Sysmon/Operational",
      computer_name: "ws-syn-02.corp.example",
      event_id: 22,
      event_data: { QueryName: SITE, QueryStatus: "0", QueryResults: "::ffff:192.0.2.10;" },
    };
    const probes = [...BURST, line(at(5), "report.aspx", OTHER)];
    const records = [dns, ...probes.map((r) => ({ ...r, message: `${String(r.message)} site=${SITE}` }))];
    const whole = buildSiemResult(records, "ndjson");
    expect(rowsOf(whole, SITE)).toHaveLength(5);
    expect(streamed(records)).toEqual(whole);
  });
});
