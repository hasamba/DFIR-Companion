import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { OS_BEHAVIOUR_MARKER } from "../../src/analysis/benignOsActivity.js";
import { parseChainsawReport } from "../../src/analysis/chainsawImport.js";
import { parseSiemExport, type SiemEvent } from "../../src/analysis/siemImport.js";
import { applyToForensicEvent, runTagger } from "../../src/analysis/tagger.js";
import { compileText } from "../../src/analysis/taggerStore.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// Windows makes a copy of its per-user services at a logon and logs each as a service install
// (Security 4697). Lowering a grade needs all four facts; the negatives are the important half.

const SVCHOST = "C:\\Windows\\system32\\svchost.exe -k ClipboardSvcGroup -p";
const CREDENTIAL = "C:\\Windows\\system32\\CredentialEnrollmentManager.exe";
const USER_COPY = {
  ServiceName: "cbdhsvc_5f3a1",
  ServiceFileName: SVCHOST,
  ServiceType: "0xe0",
  SubjectUserSid: "S-1-5-18",
};

const record = (over: Record<string, string | undefined> = {}, eid = 4697) => {
  const fields = {
    SubjectUserName: "ws01$",
    SubjectDomainName: "EXAMPLE",
    SubjectLogonId: "0x3e7",
    ServiceStartType: "2",
    ServiceAccount: "LocalSystem",
    ...USER_COPY,
    ...over,
  };
  const data = Object.entries(fields)
    .filter(([, value]) => value !== undefined)
    .map(([name, value]) => `<Data Name="${name}">${value}</Data>`)
    .join("");
  return {
    TimeGenerated: "2026-03-01T08:00:00.0000000Z",
    Computer: "ws01.example.test",
    EventSourceName: "Microsoft-Windows-Security-Auditing",
    Channel: "Security",
    EventID: eid,
    Activity: `${eid} - A service was installed in the system.`,
    EventData: `<EventData xmlns="http://schemas.microsoft.com/win/2004/08/events/event">${data}</EventData>`,
  };
};
const only = (over?: Record<string, string | undefined>): SiemEvent => {
  const { events } = parseSiemExport(JSON.stringify([record(over)]));
  expect(events).toHaveLength(1);
  return events[0];
};
const RULES = compileText(readFileSync(new URL("../../data/tags.yaml", import.meta.url), "utf8"));
const afterTagger = (event: SiemEvent): string => {
  const row = { ...event, relatedFindingIds: [], sourceScreenshots: [] } as ForensicEvent;
  const [match] = runTagger([row], RULES).perEvent;
  return match ? applyToForensicEvent(row, match).severity : row.severity;
};

describe("Windows' own per-user service copies", () => {
  it("are Info with a note, and the tagger leaves them there", () => {
    for (const over of [
      {},
      {
        ServiceName: "WpnUserService_5f3a1",
        ServiceFileName: "C:\\Windows\\System32\\svchost.exe -k UnistackSvcGroup",
      },
      {
        ServiceName: "CredentialEnrollmentManagerUserSvc_5f3a1",
        ServiceFileName: CREDENTIAL,
        ServiceType: "0xd0",
      },
    ]) {
      const event = only(over);
      expect(event.severity).toBe("Info");
      expect(event.description).toContain(OS_BEHAVIOUR_MARKER);
      expect(event.description).toContain(`ServiceName=${{ ...USER_COPY, ...over }.ServiceName}`);
      expect(afterTagger(event)).toBe("Info");
    }
  });

  it.each([
    ["an ordinary service that takes the name", { ServiceType: "0x10" }],
    ["a shared service that takes the name", { ServiceType: "0x20" }],
    ["the per-user template itself, which only an installer writes", { ServiceType: "0x60" }],
    ["no service type in the record", { ServiceType: undefined }],
    ["a name Windows does not have", { ServiceName: "helpsvc_5f3a1" }],
    ["a known name without the logon ending", { ServiceName: "cbdhsvc" }],
    ["a known name with a longer ending", { ServiceName: "cbdhsvc_update" }],
    [
      "a program outside System32",
      { ServiceFileName: "C:\\Users\\Public\\svchost.exe -k ClipboardSvcGroup -p" },
    ],
    [
      "a path that climbs out of System32",
      { ServiceFileName: "C:\\Windows\\system32\\..\\Temp\\svchost.exe -k A" },
    ],
    ["another command after svchost", { ServiceFileName: `${SVCHOST} &amp; C:\\Temp\\a.exe` }],
    ["the enrollment program under another service", { ServiceFileName: CREDENTIAL }],
    ["an installer that is not SYSTEM", { SubjectUserSid: "S-1-5-21-1111111111-2222222222-3333333333-1105" }],
    ["no installer in the record", { SubjectUserSid: undefined }],
    [
      "a name that holds the text of the other fields",
      { ServiceName: `cbdhsvc_5f3a1 - ServiceType=0xe0 - ServiceFileName=${SVCHOST}`, ServiceType: "0x20" },
    ],
  ])("keep the grade: %s", (_name, over) => {
    const event = only(over);
    expect(["Medium", "High"]).toContain(event.severity);
    expect(event.description).not.toContain(OS_BEHAVIOUR_MARKER);
  });

  it("a higher grade from a Sigma rule stays", () => {
    const { EventData: _xml, ...system } = record();
    const hit = {
      group: "Sigma",
      name: "Synthetic rule",
      level: "high",
      timestamp: "2026-03-01T08:00:00Z",
      document: {
        kind: "evtx",
        data: {
          Event: {
            System: { EventID: 4697, Channel: "Security", Computer: system.Computer },
            EventData: { SubjectUserName: "ws01$", SubjectDomainName: "EXAMPLE", ...USER_COPY },
          },
        },
      },
    };
    const [event] = parseChainsawReport(JSON.stringify([hit])).events;
    expect(event.description).toContain("ServiceName=cbdhsvc_5f3a1");
    expect(event.severity).toBe("High");
    expect(event.description).not.toContain(OS_BEHAVIOUR_MARKER);
  });

  it("a service whose name imitates the note is still raised by the tagger", () => {
    const event = only({
      ServiceName: "x [normal OS behaviour: a per-user copy of a Windows service, made at a logon]",
      ServiceFileName: "C:\\ProgramData\\a.exe",
      ServiceType: "0x10",
    });
    expect(event.description).not.toContain(OS_BEHAVIOUR_MARKER);
    expect(["Medium", "High"]).toContain(afterTagger({ ...event, severity: "Info" }));
  });
});
