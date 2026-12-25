import { describe, expect, it } from "vitest";
import { parseSiemExport } from "../../src/analysis/siemImport.js";
import { channelTable, WIN_EVENTS } from "../../src/analysis/winEventTables.js";

// Windows numbers events per log. The Security / System table is keyed by number alone, so another
// log's 1102 or 104 read as a cleared log.

const only = (channel: string, eid: number, message: string) => {
  const rec = {
    "@timestamp": "2026-03-04T10:15:01Z",
    computer_name: "ws01.example.test",
    channel,
    event_id: eid,
    message,
    event_data: {},
  };
  const { events } = parseSiemExport(JSON.stringify([rec]), { minSeverity: "Info" });
  expect(events).toHaveLength(1);
  return events[0];
};

describe("event numbers belong to their log", () => {
  it.each([
    [
      "Microsoft-Windows-TerminalServices-RDPClient/Operational",
      1102,
      "The client has initiated a multi-transport connection",
    ],
    ["Microsoft-Windows-TaskScheduler/Operational", 104, "Task Scheduler failed to log on"],
    [
      "Microsoft-Windows-VolumeSnapshot-Driver/Operational",
      104,
      "Activation of discovered snapshots completed.",
    ],
    ["Application", 1102, "Compilation finished"],
    ["TaskSch", 104, "Task Scheduler failed to log on"], // the short names some tools write
    ["App", 1102, "Compilation finished"],
    ["C:/logs/Application.evtx", 1102, "Compilation finished"],
  ])("%s %i shows its own message at Info", (channel, eid, message) => {
    const e = only(channel, eid, message);
    expect(e.severity).toBe("Info");
    expect(e.description).toContain(message);
    expect(e.description).not.toMatch(/log cleared/i);
    expect(e.mitreTechniques).not.toContain("T1070.001");
  });

  it.each([
    ["Security", 1102],
    ["security", 1102],
    ["Security.evtx", 1102],
    ["Sec", 1102],
    ["C:/Windows/System32/winevt/Logs/Security.evtx", 1102],
    ["C:\\Windows\\System32\\winevt\\Logs\\Security.evtx", 1102],
    ["/evidence/ws01/System.evtx", 104],
    ["Microsoft-Windows-Security-Auditing", 1102], // an export that names the provider, not the log
    ["System", 104],
    ["Sys", 104],
    ["ForwardedEvents", 1102],
  ])("%s %i is still a cleared log", (channel, eid) => {
    const e = only(channel, eid, "The audit log was cleared.");
    expect(e.severity).toBe("High");
    expect(e.mitreTechniques).toContain("T1070.001");
  });

  it("leaves the logs with a table of their own alone", () => {
    expect(channelTable("Microsoft-Windows-Sysmon/Operational")[1]?.label).toBe("Process create");
    expect(channelTable("Microsoft-Windows-PowerShell/Operational")[4104]?.label).toBe("Script block logged");
    expect(channelTable("System")).toBe(WIN_EVENTS);
  });
});
