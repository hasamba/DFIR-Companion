import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { OS_BEHAVIOUR_MARKER } from "../../src/analysis/benignOsActivity.js";
import { parseSiemExport, type SiemEvent } from "../../src/analysis/siemImport.js";
import { applyToForensicEvent, runTagger } from "../../src/analysis/tagger.js";
import { compileText } from "../../src/analysis/taggerStore.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// #4141: Windows logs "explicit credentials" (Security 4648) for its own display accounts at every
// start and desktop sign-in. Lowering a grade needs every fact; the negatives are the important half.

type Fields = Record<string, string | undefined>;
const WINLOGON = "C:\\Windows\\System32\\winlogon.exe";
const FONT: Fields = {
  SubjectUserSid: "S-1-5-18",
  SubjectUserName: "ws01$",
  SubjectDomainName: "EXAMPLE",
  SubjectLogonId: "0x3e7",
  TargetUserName: "UMFD-1",
  TargetDomainName: "Font Driver Host",
  TargetServerName: "localhost",
  TargetInfo: "localhost",
  ProcessName: WINLOGON,
  IpAddress: "-",
  IpPort: "-",
};
const SYSTEM = {
  TimeGenerated: "2026-03-01T08:00:00.0000000Z",
  Computer: "ws01.example.test",
  EventSourceName: "Microsoft-Windows-Security-Auditing",
  Channel: "Security",
  EventID: 4648,
  Activity: "4648 - A logon was attempted using explicit credentials.",
};
const given = (over: Fields): [string, string][] =>
  Object.entries({ ...FONT, ...over }).filter((e): e is [string, string] => e[1] !== undefined);
/** Azure's SecurityEvent table: every field is a column. */
const flat = (over: Fields = {}) => ({ ...SYSTEM, ...Object.fromEntries(given(over)) });
/** The same record with its fields in one XML column. */
const xml = (over: Fields = {}) => ({
  ...SYSTEM,
  EventData: `<EventData xmlns="http://schemas.microsoft.com/win/2004/08/events/event">${given(over)
    .map(([k, v]) => `<Data Name="${k}">${v}</Data>`)
    .join("")}</EventData>`,
});
const only = (record: object): SiemEvent => {
  const { events } = parseSiemExport(JSON.stringify([record]));
  expect(events).toHaveLength(1);
  return events[0];
};
const RULES = compileText(readFileSync(new URL("../../data/tags.yaml", import.meta.url), "utf8"));
const afterTagger = (event: SiemEvent): string => {
  const row = { ...event, relatedFindingIds: [], sourceScreenshots: [] } as ForensicEvent;
  const [match] = runTagger([row], RULES).perEvent;
  return match ? applyToForensicEvent(row, match).severity : row.severity;
};

describe("Windows' own logons for its display accounts (#4141)", () => {
  it.each([
    ["font driver at a sign-in", {}],
    [
      "font driver at a start",
      { TargetUserName: "UMFD-0", ProcessName: "C:\\Windows\\System32\\wininit.exe" },
    ],
    ["window manager", { TargetUserName: "DWM-12", TargetDomainName: "Window Manager" }],
    ["a long logon id and no address column", { SubjectLogonId: "0x00000000000003E7", IpAddress: undefined }],
  ])("are Info with a note and no technique: %s", (_name, over: Fields) => {
    for (const record of [flat(over), xml(over)]) {
      const event = only(record);
      expect(event.severity).toBe("Info");
      expect(event.mitreTechniques).toEqual([]);
      expect(event.description).toContain("(EID 4648)");
      expect(event.description).toContain(OS_BEHAVIOUR_MARKER);
      expect(afterTagger(event)).toBe("Info");
    }
  });

  it.each([
    ["a real user", { TargetUserName: "svc-app", TargetDomainName: "EXAMPLE" }],
    ["a real account with the name", { TargetDomainName: "EXAMPLE" }],
    ["the window manager's name in the font driver's domain", { TargetUserName: "DWM-1" }],
    ["a name that only starts like one", { TargetUserName: "UMFD-1a" }],
    ["another server", { TargetServerName: "fs01.example.test" }],
    ["another server in the target info", { TargetInfo: "cifs/fs01.example.test" }],
    ["an address", { IpAddress: "192.0.2.9" }],
    ["a caller that is not SYSTEM", { SubjectUserSid: "S-1-5-21-1111111111-2222222222-3333333333-1105" }],
    ["no caller in the record", { SubjectUserSid: undefined }],
    ["another logon session", { SubjectLogonId: "0x5f3a1" }],
    ["another program", { ProcessName: "C:\\Windows\\System32\\runas.exe" }],
    ["the program outside System32", { ProcessName: "C:\\Users\\Public\\winlogon.exe" }],
    ["a path that climbs out of System32", { ProcessName: "C:\\Windows\\System32\\..\\Temp\\winlogon.exe" }],
    ["no program in the record", { ProcessName: undefined }],
    ["no target server in the record", { TargetServerName: undefined }],
  ])("stay Medium: %s", (_name, over: Fields) => {
    for (const record of [flat(over), xml(over)]) {
      const event = only(record);
      expect(event.severity).toBe("Medium");
      expect(event.mitreTechniques).toContain("T1078");
      expect(event.description).not.toContain(OS_BEHAVIOUR_MARKER);
    }
  });
});
