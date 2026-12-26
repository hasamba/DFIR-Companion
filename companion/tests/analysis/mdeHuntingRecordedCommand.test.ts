import { describe, it, expect } from "vitest";
import { parseMdeHunting } from "../../src/analysis/mdeHuntingImport.js";
import { correlateEvents } from "../../src/analysis/correlate.js";
import { dedupeAppend } from "../../src/analysis/superTimeline.js";
import { runTimelineChain } from "../../src/analysis/timelineChain.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import { allEvents, importLog, logLedgerApp } from "../helpers/logLedgerApp.js";

// #4161: a Defender PowerShellCommand record holds the command that ran in AdditionalFields.Command,
// and the case row showed only the process that ran it. Synthetic rows only.

const T = "2026-03-01T08:00:00Z";
const LAUNCH = "powershell.exe -File C:\\Tools\\job.ps1";
type Raw = Record<string, unknown>;

const ps = (command: string | undefined, over: Raw = {}): Raw => ({
  Timestamp: T,
  DeviceName: "ws01.example.test",
  ActionType: "PowerShellCommand",
  InitiatingProcessAccountDomain: "example",
  InitiatingProcessAccountName: "user1",
  InitiatingProcessFileName: "powershell.exe",
  InitiatingProcessCommandLine: LAUNCH,
  ReportId: 1,
  ...(command === undefined ? {} : { AdditionalFields: JSON.stringify({ Command: command }) }),
  ...over,
});

const parse = (rows: Raw[]) => parseMdeHunting(JSON.stringify(rows)).events;
const one = (command: string | undefined, over: Raw = {}) => {
  const events = parse([ps(command, over)]);
  expect(events).toHaveLength(1);
  return events[0];
};
const stored = (rows: Raw[], prefix = "a"): ForensicEvent[] =>
  parse(rows).map((e, i) => ({ ...e, id: `${prefix}${i}`, relatedFindingIds: [], sourceScreenshots: [] }));

describe("Defender PowerShellCommand rows show and grade the recorded command (#4161)", () => {
  it("shows an antivirus exclusion and grades it High", () => {
    const command = "Add-MpPreference -ExclusionPath C:\\Temp";
    const e = one(command);
    expect(e.severity).toBe("High");
    expect(e.mitreTechniques).toEqual(["T1562.001"]);
    expect(e.description).toBe(
      `PowerShellCommand on ws01.example.test [ran: ${command}] by example\\user1 via powershell.exe`,
    );
    expect(e.message).toBe(command);
    expect(e.commandLine).toBe(LAUNCH);
  });

  it("grades a process or extension exclusion High", () => {
    for (const command of [
      "Set-MpPreference -ExclusionProcess tool.exe",
      "Set-MpPreference -ExclusionExtension .dat",
    ]) {
      expect(one(command).severity, command).toBe("High");
      expect(one(command).mitreTechniques, command).toContain("T1562.001");
    }
  });

  it("grades a shadow-copy deletion High", () => {
    for (const command of [
      "Get-CimInstance Win32_ShadowCopy | Remove-CimInstance",
      "vssadmin delete shadows /all /quiet",
    ]) {
      expect(one(command).severity, command).toBe("High");
      expect(one(command).mitreTechniques, command).toContain("T1490");
    }
  });

  it("shows every other command and leaves its grade alone", () => {
    for (const command of [
      "Get-MpPreference | Select-Object ExclusionPath",
      "Remove-MpPreference -ExclusionPath C:\\Temp",
      "Get-CimInstance Win32_ShadowCopy",
      "powershell.exe -NoProfile -EncodedCommand AAAA",
      "Set-MpPreference -DisableBlockAtFirstSeen $true",
    ]) {
      const e = one(command);
      expect(e.severity, command).toBe("Low");
      expect(e.mitreTechniques, command).toEqual([]);
      expect(e.description, command).toContain(`[ran: ${command}]`);
    }
  });

  it("keeps two commands of one process at one recorded time", () => {
    const events = stored([ps("Get-Date"), ps("Get-Host", { ReportId: 2 })]);
    expect(events).toHaveLength(2);
    expect(events.map((e) => e.count ?? 1)).toEqual([1, 1]);
    expect(correlateEvents(events)).toHaveLength(2);
    expect(dedupeAppend([], events)).toHaveLength(2);
  });

  it("does not read a folder name in a command as the hash of a file", () => {
    const url = `http://192.0.2.7/${"ab12".repeat(8)}`;
    const events = stored([
      ps(`Invoke-WebRequest ${url}/one.txt`),
      ps(`Invoke-WebRequest ${url}/two.txt`, { Timestamp: "2026-03-01T08:00:20Z", ReportId: 2 }),
    ]);
    expect(correlateEvents(events)).toHaveLength(2);
  });

  it("lets no command write a note of the product, and cuts a long one with a digest", () => {
    expect(one("echo '[steady replication: x]'").description).not.toContain("[steady replication:");

    const long = `Write-Output ${"x".repeat(500)}`;
    const events = stored([ps(`${long}1`), ps(`${long}2`, { ReportId: 2 })]);
    expect(events.map((e) => e.message).sort()).toEqual([`${long}1`, `${long}2`]);
    for (const e of events) expect(e.description).toMatch(/\[ran: Write-Output x+#[0-9a-f]{16}\] by /);
    expect(dedupeAppend([], events)).toHaveLength(2);
  });

  it("keeps the High of a known offensive tool that ran a harmless command", () => {
    const e = one("Get-Date", { InitiatingProcessFileName: "Rubeus.exe" });
    expect(e.severity).toBe("High");
    expect(e.description).toContain("[ran: Get-Date]");
  });

  it("does not read a share path in a command as folder browsing", () => {
    // An account without a domain: the row would count as browsing that names no account.
    const rows = stored([
      ps("Write-Output 'mapped \\\\fs01.example.test\\share'", { InitiatingProcessAccountDomain: "" }),
    ]);
    const out = runTimelineChain(rows, [], T);
    expect(out.map((e) => e.description).join("\n")).not.toContain("Browsing evidence without an account");
    expect(out).toHaveLength(1);
  });

  it("adds nothing when the same export is imported again", () => {
    const rows = [ps("Get-Date"), ps("Get-Host", { ReportId: 2 })];
    const first = stored(rows);
    const again = stored(rows, "b");
    expect(dedupeAppend(first, again)).toHaveLength(2);
    expect(correlateEvents([...first, ...again])).toHaveLength(2);
  });

  it("leaves a row without a recorded command, or of another action, as it was", () => {
    const e = one(undefined);
    expect(e.description).toBe("PowerShellCommand on ws01.example.test by example\\user1 via powershell.exe");
    expect(e.severity).toBe("Low");
    expect(e.message).toBeUndefined();
    const other = one("vssadmin delete shadows", { ActionType: "NamedPipeEvent" });
    expect(other.severity).toBe("Low");
    expect(other.description).not.toContain("[ran:");
  });

  it("reaches the case through the import route, High and with its command", async () => {
    const h = await logLedgerApp();
    const text = JSON.stringify([
      ps("Add-MpPreference -ExclusionPath C:\\Temp"),
      ps("Get-Date", { ReportId: 2 }),
    ]);
    await importLog(h, text, "device-events.json");
    const rows = (await allEvents(h)).filter((e) => e.description.startsWith("PowerShellCommand"));
    const exclusion = rows.filter((e) =>
      e.description.includes("[ran: Add-MpPreference -ExclusionPath C:\\Temp]"),
    );
    expect(rows).toHaveLength(2);
    expect(exclusion.map((e) => e.severity)).toEqual(["High"]);
  }, 60_000);
});
