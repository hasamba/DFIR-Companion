import { describe, expect, it } from "vitest";
import { parseSiemExport } from "../../src/analysis/siemImport.js";
import { WindowsEventBuilder } from "../../src/analysis/siemBuildProgress.js";
import { tempCase } from "../helpers/cloudCollectFakes.js";

// #3858: the generic SIEM / EDR import kept the SQL zero date, an impossible ISO date and free text
// as the event time. It now follows the #3783/#3844 rule: the row is kept, its time is left empty,
// and the import note counts it. Synthetic values only.

type Row = Record<string, unknown>;
const rec = (time: string | undefined, n: number): Row => ({
  ...(time === undefined ? {} : { "@timestamp": time }),
  message: `synthetic generic event ${n}`,
  "host.name": "host-a.example.test",
  "event.module": "endpoint",
});
const RECORDS = [
  rec("0000-00-00 00:00:00", 1),
  rec("2026-13-45T10:00:00Z", 2),
  rec("2026-05-01T10:00:00Z", 3),
  rec(undefined, 4),
  rec("yesterday-ish", 5),
  rec("18/12/2026 10:00", 6),
];
const timeOf = (events: { description: string; timestamp: string }[], n: number) =>
  events.find((e) => e.description.includes(`synthetic generic event ${n}`))?.timestamp;

describe("SIEM import: unreadable record times (#3858)", () => {
  it("leaves the zero date, a month-13 date and free text undated, kept and counted", () => {
    const r = parseSiemExport(JSON.stringify(RECORDS), { aggregate: false });
    expect(r.events).toHaveLength(6);
    expect(timeOf(r.events, 1)).toBe("");
    expect(timeOf(r.events, 2)).toBe("");
    expect(timeOf(r.events, 5)).toBe("");
    expect(timeOf(r.events, 3)).toBe("2026-05-01T10:00:00Z");
    expect(timeOf(r.events, 4)).toBe(""); // no time field at all: undated, but not counted
    expect(timeOf(r.events, 6)).toBe("18/12/2026 10:00"); // a day-first display date stays (#3750)
    expect(r.undatedTimes).toBe(3);
  });

  it("the streaming builder counts the same records", () => {
    const b = new WindowsEventBuilder("ndjson", { aggregate: false }, { osBehaviour: false });
    RECORDS.forEach((row, i) => b.add(row, i));
    expect(b.finish().undatedTimes).toBe(3);
  });

  it("a readable export counts nothing", () => {
    expect(parseSiemExport(JSON.stringify([rec("2026-05-01T10:00:00Z", 1)])).undatedTimes ?? 0).toBe(0);
  });

  it("the SIEM import note names the records kept undated", async () => {
    const { pipeline } = await tempCase();
    const state = await pipeline.importSiem("c1", JSON.stringify(RECORDS), {
      label: "elastic.json",
      idPrefix: "su1",
      importedAt: "2026-12-18T00:00:00Z",
      siem: { aggregate: false },
    });
    const note = state.timeline.map((t) => t.description).find((d) => d.startsWith("SIEM import")) ?? "";
    expect(note).toContain("3 record(s) with an unreadable time, kept undated");
  });

  it("the Windows Event Log (XML) import note counts a zero-date record too", async () => {
    const event = (time: string, user: string) =>
      `<Event><System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4624</EventID>` +
      `<TimeCreated SystemTime="${time}"/><Channel>Security</Channel><Computer>host-a.example.test</Computer>` +
      `</System><EventData><Data Name="TargetUserName">${user}</Data><Data Name="LogonType">3</Data>` +
      `</EventData></Event>`;
    const xml = `<Events>${event("0000-00-00 00:00:00", "user1")}${event("2026-05-01T10:00:00Z", "user2")}</Events>`;
    const { pipeline } = await tempCase();
    const state = await pipeline.importEvtxXml("c1", xml, {
      label: "Security.xml",
      idPrefix: "ex1",
      importedAt: "2026-12-18T00:00:00Z",
      siem: { aggregate: false },
    });
    const note =
      state.timeline.map((t) => t.description).find((d) => d.startsWith("Windows Event Log (XML)")) ?? "";
    expect(note).toContain("1 record(s) with an unreadable time, kept undated");
  });
});
