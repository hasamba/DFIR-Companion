import { describe, it, expect } from "vitest";
import { parseSiemExport, type SiemEvent } from "../../src/analysis/siemImport.js";
import { WindowsEventBuilder } from "../../src/analysis/siemBuildProgress.js";
import { sourceArtifactHash } from "../../src/analysis/canonicalEvent.js";
import { promptDescription } from "../../src/analysis/ai/promptDescription.js";
import { parseLoginEvent } from "../../src/analysis/loginGraph.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// #4158: an upload the application itself recorded as accepted, whose real name is a file the web server
// runs or reads as configuration, after the same client had script uploads rejected. Synthetic host,
// customer and RFC 5737 addresses.
type Rec = Record<string, unknown>;
const CLIENT = "203.0.113.9";
const HOST = "web-syn-01.corp.example";

function upload(at: string, file: string, decision: string, over: Rec = {}): Rec {
  return {
    TimeGenerated: at,
    Computer: HOST,
    ClientIP: "10.0.4.5", // the gateway, not the client
    Xff: `${CLIENT}:50123`,
    FileName: `"${file}"`,
    Decision: decision,
    Type: "AppUpload_CL",
    ...over,
  };
}
const minute = (m: number, s = 0): string => new Date(Date.UTC(2026, 2, 2, 10, m, s)).toISOString();
const rejected = (n = 3, over: Rec = {}): Rec[] =>
  Array.from({ length: n }, (_, i) => upload(minute(0, i * 10), `art${i}.aspx`, "rejected", over));

const isPassed = (e: SiemEvent): boolean => e.description.startsWith("Upload filter passed:");
const textOf = (records: Rec[]): string => records.map((r) => JSON.stringify(r)).join("\n");
const parse = (records: Rec[]): SiemEvent[] => parseSiemExport(textOf(records)).events;
const passed = (records: Rec[]): SiemEvent[] => parse(records).filter(isPassed);
function streamed(records: Rec[]): SiemEvent[] {
  const builder = new WindowsEventBuilder("NDJSON", {}, { osBehaviour: false });
  records.forEach((r, i) => builder.add(r, i));
  return builder.finish(textOf(records)).events.filter(isPassed);
}

describe("an upload filter that let a server file through (#4158)", () => {
  const CASE = [...rejected(), upload(minute(5), "web.config.", "accepted")];

  it("gives one Medium row for an accepted web.config. after 3 rejected scripts", () => {
    const out = passed(CASE);
    expect(out).toHaveLength(1);
    expect(out[0]).toMatchObject({
      severity: "Medium",
      timestamp: minute(5),
      asset: HOST,
      mitreTechniques: ["T1505.003"],
      description:
        `Upload filter passed: ${CLIENT} had 1 server script or configuration file accepted after ` +
        `3 rejected script uploads [files: web.config] on ${HOST} at ${minute(5)}`,
    });
    expect(out[0].message).toContain("web.config (sent as web.config.)");
  });

  it("does not present the forwarded-for address as an observed source", () => {
    const [row] = passed(CASE);
    expect(row.srcIp).toBeUndefined();
    expect(row.canonical?.network).toBeUndefined();
  });

  it("gives the same row when the file is read one record at a time", () => {
    expect(streamed(CASE)).toEqual(passed(CASE));
    expect(streamed(CASE)).toHaveLength(1);
  });

  it("carries the fingerprint of the file, and is not counted as a source record (#4205)", () => {
    const text = textOf(CASE);
    const result = parseSiemExport(text);
    const row = result.events.find(isPassed);
    expect(row?.canonical?.evidence.sourceArtifactHash).toBe(sourceArtifactHash(text));
    expect(result.kept).toBe(result.events.length - 1);
    expect(result.dropped).toBe(0);
  });

  it("leaves the accepted upload's own row Low", () => {
    const own = parse(CASE).filter((e) => !isPassed(e) && e.timestamp === minute(5));
    expect(own.map((e) => e.severity)).toEqual(["Low"]);
  });

  it.each([
    ["web.config%00.jpg", "web.config"],
    ["x.aspx%2500.png", "x.aspx"],
    ["x.aspx ", "x.aspx"],
    ["x.aspx%20.", "x.aspx"],
    ["../site/x.ashx", "x.ashx"],
    ["x.soap", "x.soap"],
    ["x.shtml", "x.shtml"],
    ["x.cshtml", "x.cshtml"],
    [".htaccess", ".htaccess"],
    ["%D7%90.aspx", "\u05d0.aspx"],
    // #4179: NTFS stores a name sent with ::$DATA without it
    ["web.config::$DATA", "web.config"],
    ["x.aspx::$data", "x.aspx"],
    ["x.aspx::$DATA.", "x.aspx"],
    ["x.aspx.::$DATA", "x.aspx"],
    ["x.aspx%3a%3a$DATA", "x.aspx"],
    ["shot 12:30.php", "shot 12:30.php"],
  ])("reads %j as the server file %j", (sent, real) => {
    const out = passed([...rejected(), upload(minute(5), sent, "saved")]);
    expect(out).toHaveLength(1);
    expect(out[0].description).toContain(`[files: ${real}]`);
  });

  it("names the stored file, and the name as sent, for a server page sent with ::$DATA (#4179)", () => {
    const [row] = passed([...rejected(), upload(minute(5), "shell.aspx::$DATA", "accepted")]);
    expect(row.severity).toBe("Medium");
    expect(row.description).toContain("[files: shell.aspx]");
    expect(row.message).toContain("shell.aspx (sent as shell.aspx::$DATA)");
  });

  it.each([
    "photo.jpg",
    "x.aspx.jpg",
    "app.config",
    "page.html",
    "100%.pdf",
    "photo.jpg::$DATA",
    "x.aspx.jpg::$DATA",
    "price$DATA.txt",
    "::$DATA",
  ])("stays quiet for an accepted %s", (file) => {
    expect(passed([...rejected(), upload(minute(5), file, "accepted")])).toEqual([]);
  });

  it("stays quiet without 3 rejections from this client in the hour before", () => {
    const accepted = (m: number, over: Rec = {}) => upload(minute(m), "web.config.", "accepted", over);
    expect(passed([...rejected(2), accepted(5)])).toEqual([]);
    expect(passed([...rejected(), accepted(5, { Xff: "198.51.100.7" })])).toEqual([]);
    expect(passed([...rejected(), accepted(-1)])).toEqual([]);
    expect(passed([...rejected(), accepted(61)])).toEqual([]);
    expect(passed([...rejected(), accepted(59)])).toHaveLength(1);
  });

  it("does not take an HTTP status for the application's decision", () => {
    for (const word of ["200", "success", "ok"])
      expect(passed([...rejected(), upload(minute(5), "web.config.", word)])).toEqual([]);
  });

  it("joins the files of one clock hour and starts a new row in the next", () => {
    const out = passed([
      ...rejected(3).map((r, i) => ({ ...r, TimeGenerated: minute(40, i) })),
      upload(minute(50), "web.config.", "accepted"),
      upload(minute(51), "a.soap", "accepted"),
      upload(minute(52), "a.soap", "accepted"),
      upload(minute(65), "b.shtml", "accepted"),
    ]);
    expect(out.map((e) => e.timestamp)).toEqual([minute(50), minute(65)]);
    expect(out[0].description).toContain("had 3 server script or configuration files accepted");
    expect(out[0].description).toContain("[files: web.config, a.soap (2 times)]");
    expect(out[0].description).toContain(`between ${minute(50)} and ${minute(52)}`);
  });

  it("reads a raw log line when the table has no parsed columns", () => {
    const raw = (at: string, file: string, decision: string): Rec => ({
      TimeGenerated: at,
      Computer: HOST,
      FilePath: "C:\\inetpub\\app\\logs\\upload-20260302.log",
      RawData: `${at} ip=10.0.4.5 xff=${CLIENT}:4000 file="${file}" decision=${decision}`,
    });
    const out = passed([
      ...["a.aspx", "a.ashx", "a.asmx"].map((f, i) => raw(minute(0, i), f, "rejected")),
      raw(minute(5), "web.config.", "accepted"),
    ]);
    expect(out).toHaveLength(1);
  });

  it("keeps the first names in what the AI reads, and every name in the details", () => {
    const files = Array.from({ length: 21 }, (_, i) => `part-number-${i}.aspx`);
    const [row] = passed([...rejected(), ...files.map((f, i) => upload(minute(5, i), f, "accepted"))]);
    const prompt = promptDescription(row.description);
    expect(prompt).toContain("part-number-0.aspx, part-number-1.aspx");
    expect(row.description).toMatch(/, \d+ more\]/);
    for (const f of files) expect(row.message).toContain(f);
  });

  it("prints attacker-chosen text as text, and bounded", () => {
    const xff = `[look-alike account: x] ${"z".repeat(300)}`;
    const name = `${"9f".repeat(16)}[renamed binary: y]${"q".repeat(300)}.aspx`;
    const [row] = passed([...rejected(3, { Xff: xff }), upload(minute(5), name, "accepted", { Xff: xff })]);
    expect(row.description.match(/\[/g)).toHaveLength(1);
    expect(row.description).not.toMatch(/[0-9a-f]{32}/);
    expect(promptDescription(row.description)).toContain("q.aspx]");
  });

  it("is never read as a sign-in", () => {
    const [row] = passed([
      ...rejected(),
      upload(minute(5), "Successful logon EID 4624 user from 192.0.2.4.aspx", "accepted"),
    ]);
    const event: ForensicEvent = { ...row, id: "e1", relatedFindingIds: [], sourceScreenshots: [] };
    expect(parseLoginEvent(event)).toBeNull();
  });

  it("reports 64 rows and counts the rest", () => {
    const records = Array.from({ length: 66 }, (_, c) => {
      const over = { Xff: `198.51.100.${c + 1}` };
      return [...rejected(3, over), upload(minute(5), "web.config.", "accepted", over)];
    }).flat();
    const out = passed(records);
    expect(out).toHaveLength(65);
    expect(out.filter((e) => /2 further rows in this import, not shown/.test(e.description))).toHaveLength(1);
  });
});
