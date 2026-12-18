import { describe, it, expect } from "vitest";
import { parseSiemExport } from "../../src/analysis/siemImport.js";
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
