// #4433: an ASA line whose header states a year, names no host, or uses another documented time form.
import { describe, expect, it } from "vitest";
import { looksLikeCiscoAsa, mapCiscoAsaLine, parseCiscoAsaLog } from "../../src/analysis/ciscoAsaImport.js";
import { detectImportKind } from "../../src/analysis/importDetect.js";

const TAIL =
  '%ASA-4-106023: Deny tcp src outside:203.0.113.7/51542 dst inside:192.0.2.200/22 by access-group "outside_in"';
const line = (header: string): string => `${header}${TAIL}`;
const map = (header: string) => mapCiscoAsaLine(line(header), 2030, new Map());

const ACCEPTED: ReadonlyArray<readonly [name: string, header: string, time: string, host: string]> = [
  ["year, device-id", "May 14 2026 12:05:00 fw01 : ", "2026-05-14T12:05:00.000Z", "fw01"],
  ["year, PRI", "<164>May 14 2026 12:05:00 fw01 : ", "2026-05-14T12:05:00.000Z", "fw01"],
  ["year, no colon", "May 14 2026 12:05:00 fw01 ", "2026-05-14T12:05:00.000Z", "fw01"],
  ["year, no host", "May 14 2026 12:05:00: ", "2026-05-14T12:05:00.000Z", ""],
  ["year, no host, spaced colon", "<164>May 14 2026 12:05:00 : ", "2026-05-14T12:05:00.000Z", ""],
  ["year and zone", "May 14 2026 12:05:00 UTC fw01 : ", "2026-05-14T12:05:00.000Z", "fw01"],
  ["zone, no year", "May 14 12:05:00 GMT: ", "2030-05-14T12:05:00.000Z", ""],
  ["rfc5424", "<164>2026-05-14T12:05:00Z fw01 : ", "2026-05-14T12:05:00.000Z", "fw01"],
  ["rfc5424, no host", "<164>2026-05-14T12:05:00Z: ", "2026-05-14T12:05:00.000Z", ""],
  ["ISO offset", "2026-05-14T15:05:00.250+03:00 fw01 : ", "2026-05-14T12:05:00.250Z", "fw01"],
  ["relay header", "May 14 12:05:01 sender May 14 2026 12:05:00 fw01 : ", "2026-05-14T12:05:00.000Z", "fw01"],
  [
    "relay, ASA names none",
    "May 14 12:05:01 fw02 May 14 2026 12:05:00: ",
    "2026-05-14T12:05:00.000Z",
    "fw02",
  ],
  [
    "relay PRI twice",
    "<13>May 14 12:05:01 sender <164>May 14 2026 12:05:00 fw01 : ",
    "2026-05-14T12:05:00.000Z",
    "fw01",
  ],
  // The relay's year is not the ASA's: a replayed record keeps an assumed year.
  [
    "ISO relay, yearless ASA",
    "2027-01-02T00:00:00Z sender May 14 12:05:00 fw01 : ",
    "2030-05-14T12:05:00.000Z",
    "fw01",
  ],
  ["yearless, device-id", "May 14 12:05:00 fw01 : ", "2030-05-14T12:05:00.000Z", "fw01"],
  ["yearless, host then colon", "May 14 12:05:00 fw01: ", "2030-05-14T12:05:00.000Z", "fw01"],
];

describe("Cisco ASA header forms (#4433)", () => {
  it.each(ACCEPTED)("reads %s", (_name, header, time, host) => {
    const event = map(header)!;
    expect(event.timestamp).toBe(time);
    expect(event.description).toBe(
      `ASA: Denied TCP connection 203.0.113.7:51542 → 192.0.2.200:22${host ? ` @ ${host}` : ""}`,
    );
    expect(event.yearInferred ?? false).toBe(time.startsWith("2030"));
  });

  it.each(ACCEPTED)("is detected as ASA: %s", (_name, header) => {
    expect(detectImportKind("asa.log", line(header))).toBe("asa");
  });

  it("leaves the yearless form's grouping key as it was", () => {
    expect(map("<164>May 14 12:05:00 fw01 ")!.aggKey).toBe("asa|fw01|106023|203.0.113.7|192.0.2.200|22");
  });

  it("keeps the one-word host of the old yearless form, even when it looks like a zone", () => {
    expect(map("May 14 12:05:00 CST ")!.description).toContain("@ CST");
  });

  it.each([
    ["a zone with an unknown offset", "May 14 2026 12:05:00 CST fw01 : "],
    ["a zone with no host", "May 14 12:05:00 CST: "],
    ["a year and an unknown zone", "May 14 2026 12:05:00 CST "],
    ["no time", "<164>: "],
    ["two words where the host belongs", "May 14 12:05:00 first second : "],
    ["text before the header", "note May 14 2026 12:05:00 fw01 : "],
  ])("does not read %s", (_name, header) => {
    expect(map(header)).toBeNull();
  });

  it.each([
    "Feb 30 2026 12:05:00 fw01 : ",
    "Feb 29 2026 12:05:00 fw01 : ",
    "May 14 2026 24:00:00 fw01 : ",
    "2026-02-30T12:05:00Z fw01 : ",
    "2026-05-14T24:00:00Z fw01 : ",
    "2026-05-14T12:05:00+03:99 fw01 : ",
  ])("keeps an impossible date undated, never rolled over: %s", (header) => {
    const result = parseCiscoAsaLog([line("May 14 2026 12:05:00 fw01 : "), line(header)].join("\n"), {
      assumeYear: 2030,
    });
    expect(result.events.map((e) => e.timestamp).sort()).toEqual(["", "2026-05-14T12:05:00.000Z"]);
    expect(result.undatedLines).toBe(1);
  });

  it("keeps a stated year and an assumed year apart for the same flow", () => {
    const result = parseCiscoAsaLog(
      [line("May 14 2026 12:05:00 fw01 : "), line("May 14 12:05:00 fw01 ")].join("\n"),
      { assumeYear: 2030 },
    );
    expect(result.events.map((e) => [e.timestamp.slice(0, 4), e.yearInferred ?? false])).toEqual([
      ["2026", false],
      ["2030", true],
    ]);
  });

  it("detects a file with mostly EMBLEM lines as ASA, and one with only them as before", () => {
    const emblem = "<166>:May 14 12:05:00 UTC: %ASA-session-6-302013: Built outbound TCP connection 1";
    const mixed = [emblem, emblem, line("May 14 2026 12:05:00 fw01 : ")].join("\n");
    expect(detectImportKind("asa.log", mixed)).toBe("asa");
    expect(looksLikeCiscoAsa([emblem, emblem].join("\n"))).toBe(false);
  });

  it("counts the lines it cannot read, and not the NAT lines it drops on purpose", () => {
    const result = parseCiscoAsaLog(
      [
        line("May 14 2026 12:05:00 fw01 : "),
        line("May 14 2026 12:05:00 CST fw01 : "),
        "<166>May 14 12:05:00 fw01 %ASA-6-305011: Built dynamic TCP translation from inside:10.30.20.30/42449 to outside:203.0.113.7/34951",
        "<166>:May 14 12:05:00 UTC: %ASA-session-6-302013: Built outbound TCP connection 1",
      ].join("\n"),
      { assumeYear: 2030 },
    );
    expect(result.events).toHaveLength(1);
    expect(result.unreadLines).toBe(2);
    expect(result.total).toBe(4);
  });
});
