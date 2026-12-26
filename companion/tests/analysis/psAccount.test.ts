import { describe, expect, it } from "vitest";
import { canonicalConformanceIssues } from "../../src/analysis/canonicalEvent.js";
import { parseChainsawReport } from "../../src/analysis/chainsawImport.js";
import { correlateEvents } from "../../src/analysis/correlate.js";
import { parseEvtxXml } from "../../src/analysis/evtxXmlImport.js";
import { powerShellAccount } from "../../src/analysis/psAccount.js";
import { parseSiemExport, type SiemEvent } from "../../src/analysis/siemImport.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import { parseVelociraptorJson } from "../../src/analysis/velociraptorImport.js";

// #4212: a PowerShell record says who ran the script in its System block (a SID), or in the user
// fields the shipper wrote. The importers dropped both, so the same script run by two accounts was one
// counted row with no account.

const PS_OP = "Microsoft-Windows-PowerShell/Operational";
const HOST = "SRV-DEMO.example.com";
// Two accounts of one domain: only the last number differs.
const ADMIN = "S-1-5-21-1000000001-1000000002-1000000003-1104";
const INTRUDER = "S-1-5-21-1000000001-1000000002-1000000003-1105";
const SCRIPT = "nltest /dclist:lab.example.com; Get-ADUser -Filter *; IEX $loader";

const context = (...users: string[]): string =>
  [
    "        Severity = Informational",
    "        Host Name = ConsoleHost",
    "        Command Name = Get-ADUser",
    ...users.map((u) => `        User = ${u}`),
    "        Connected User = ",
    "        Shell ID = Microsoft.PowerShell",
  ].join("\r\n");

describe("powerShellAccount", () => {
  it.each([
    ["the key the EVTX readers write", { SecurityUserID: ADMIN }],
    ["Winlogbeat", { winlog: { user: { identifier: ADMIN } } }],
    ["Winlogbeat 6", { user: { identifier: ADMIN } }],
    ["ECS", { user: { id: ADMIN } }],
    ["NXLog", { UserID: ADMIN }],
    ["a DetectRaptor row", { UserSID: ADMIN }],
    ["a flat Chainsaw row", { SystemData: { Security_attributes: { UserID: ADMIN } } }],
    ["a System block", { System: { Security: { UserID: ADMIN } } }],
    [
      "the evtx crate's System block",
      { Event: { System: { Security: { "#attributes": { UserID: ADMIN } } } } },
    ],
  ])("reads the SID of %s, and never as a name", (_label, rec) => {
    const who = powerShellAccount(rec, {});
    expect(who.account).toEqual({ id: ADMIN });
    expect(who.actor).toBeUndefined();
  });

  it("reads a recorded name as the actor and the account, with the SID beside it", () => {
    const user = { identifier: ADMIN, domain: "CORP", name: "demo-a" };
    const who = powerShellAccount({ winlog: { user } }, {});
    expect(who.actor).toEqual({ kind: "account", name: "CORP\\demo-a", domain: "CORP" });
    expect(who.account).toEqual({ id: ADMIN, name: "CORP\\demo-a", domain: "CORP" });
  });

  it("reads the user of a pipeline record's context when the record holds no SID", () => {
    const who = powerShellAccount({}, { ContextInfo: context("CORP\\demo-a") });
    expect(who.account).toEqual({ name: "CORP\\demo-a", domain: "CORP" });
    expect(powerShellAccount({ UserSID: ADMIN }, { ContextInfo: context("CORP\\demo-b") }).account).toEqual({
      id: ADMIN,
    });
  });

  it.each([
    [
      "two User lines, of which one can be forged",
      {},
      { ContextInfo: context("CORP\\demo-a", "CORP\\demo-b") },
    ],
    ["an empty User line", {}, { ContextInfo: context("") }],
    ["no user at all", { user: { name: "-" } }, {}],
    ["the nobody SID", { SecurityUserID: "S-1-0-0" }, {}],
    ["text that is no SID", { SecurityUserID: "S-1-5-21-x" }, {}],
  ])("records nothing for %s", (_label, rec, data) => {
    expect(powerShellAccount(rec, data)).toEqual({});
  });

  it("does not write a SID that stands in a name field as a name", () => {
    expect(powerShellAccount({ user: { name: ADMIN } }, {})).toEqual({});
  });
});

// ── through each parser ─────────────────────────────────────────────────────────────────────────

interface Run {
  sid?: string;
  minute: number;
}
type Parsed = { events: SiemEvent[] };
const at = (minute: number): string => new Date(Date.UTC(2026, 0, 10, 8, minute)).toISOString();

const evtxXml = (runs: Run[]): Parsed =>
  parseEvtxXml(
    `<Events>${runs
      .map(
        ({ sid, minute }) => `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System><Provider Name="Microsoft-Windows-PowerShell"/><EventID>4104</EventID>
<TimeCreated SystemTime="${at(minute)}"/><EventRecordID>${900 + minute}</EventRecordID>
<Execution ProcessID="5150" ThreadID="12"/><Channel>${PS_OP}</Channel><Computer>${HOST}</Computer>
<Security${sid ? ` UserID="${sid}"` : ""}/></System>
<EventData><Data Name="MessageNumber">1</Data><Data Name="MessageTotal">1</Data>
<Data Name="ScriptBlockText">${SCRIPT}</Data></EventData></Event>`,
      )
      .join("")}</Events>`,
  );

const chainsawNested = (runs: Run[]): Parsed =>
  parseChainsawReport(
    JSON.stringify(
      runs.map(({ sid, minute }) => ({
        group: "Sigma",
        kind: "individual",
        document: {
          kind: "evtx",
          data: {
            Event: {
              System: {
                Provider: { "#attributes": { Name: "Microsoft-Windows-PowerShell" } },
                EventID: 4104,
                Channel: PS_OP,
                Computer: HOST,
                Security: sid ? { "#attributes": { UserID: sid } } : null,
                TimeCreated: { "#attributes": { SystemTime: at(minute) } },
              },
              EventData: { ScriptBlockText: SCRIPT },
            },
          },
        },
        rule: { name: "Demo discovery rule", level: "medium", tags: [] },
        timestamp: at(minute),
      })),
    ),
  );

const chainsawFlat = (runs: Run[]): Parsed =>
  parseChainsawReport(
    JSON.stringify(
      runs.map(({ sid, minute }) => ({
        EventTime: at(minute),
        Detection: "Demo discovery rule",
        Severity: "medium",
        "Rule Group": "Sigma",
        Computer: HOST,
        Channel: PS_OP,
        EventID: 4104,
        SystemData: {
          EventID: 4104,
          Channel: PS_OP,
          Computer: HOST,
          ...(sid ? { Security_attributes: { UserID: sid } } : {}),
          TimeCreated_attributes: { SystemTime: at(minute) },
        },
        EventData: { ScriptBlockText: SCRIPT },
      })),
    ),
  );

const veloNested = (runs: Run[]): Parsed =>
  parseVelociraptorJson(
    JSON.stringify(
      runs.map(({ sid, minute }) => ({
        System: {
          EventID: { Value: 4104 },
          Channel: PS_OP,
          Computer: HOST,
          ...(sid ? { Security: { UserID: sid } } : {}),
          TimeCreated: { SystemTime: Date.parse(at(minute)) / 1000 },
        },
        EventData: { ScriptBlockText: SCRIPT },
      })),
    ),
  );

const veloFlat = (runs: Run[]): Parsed =>
  parseVelociraptorJson(
    JSON.stringify(
      runs.map(({ sid, minute }) => ({
        EventTime: at(minute),
        Detection: "Demo discovery rule",
        Computer: HOST,
        Channel: PS_OP,
        EventID: 4104,
        ...(sid ? { UserSID: sid } : {}),
        EventData: { ScriptBlockText: SCRIPT },
      })),
    ),
    { artifact: "DetectRaptor.Windows.Detection.Evtx" },
  );

// The same collection exported from Elasticsearch: every column is one dotted key.
const veloDotted = (runs: Run[]): Parsed =>
  parseVelociraptorJson(
    JSON.stringify(
      runs.map(({ sid, minute }) => ({
        _index: "artifact_detectraptor_windows_detection_evtx",
        "@timestamp": at(minute),
        "Detection.Name": "Demo discovery rule",
        Computer: HOST,
        "System.EventID.Value": 4104,
        "System.Channel": PS_OP,
        ...(sid ? { "System.Security.UserID": sid } : {}),
        "EventData.ScriptBlockText": SCRIPT,
        "Artifact.keyword": "DetectRaptor.Windows.Detection.Evtx",
      })),
    ),
  );

const winlogbeat = (runs: Run[]): Parsed =>
  parseSiemExport(
    JSON.stringify(
      runs.map(({ sid, minute }) => ({
        "@timestamp": at(minute),
        winlog: {
          channel: PS_OP,
          event_id: 4104,
          computer_name: HOST,
          ...(sid ? { user: { identifier: sid } } : {}),
          event_data: { ScriptBlockText: SCRIPT },
        },
      })),
    ),
  );

const nxlog = (runs: Run[]): Parsed =>
  parseSiemExport(
    JSON.stringify(
      runs.map(({ sid, minute }) => ({
        EventID: 4104,
        Channel: PS_OP,
        Hostname: HOST,
        "@timestamp": at(minute),
        ScriptBlockText: SCRIPT,
        ...(sid ? { UserID: sid } : {}),
      })),
    ),
  );

/** A row as the case holds it. */
const stored = (e: SiemEvent, i: number): ForensicEvent => ({
  ...e,
  id: `e${i}`,
  relatedFindingIds: [],
  sourceScreenshots: [],
});
const scriptRows = (r: Parsed): SiemEvent[] => r.events.filter((e) => /EID 4104/.test(e.description));

describe.each([
  ["Windows event XML", evtxXml],
  ["Chainsaw, embedded event", chainsawNested],
  ["Chainsaw, flat row", chainsawFlat],
  ["Velociraptor, parsed event", veloNested],
  ["Velociraptor, DetectRaptor row", veloFlat],
  ["Velociraptor, exported from Elasticsearch", veloDotted],
  ["Winlogbeat", winlogbeat],
  ["NXLog", nxlog],
])("the same script by two accounts: %s", (_label, parse) => {
  it("gives one row per account", () => {
    const rows = scriptRows(
      parse([
        { sid: ADMIN, minute: 0 },
        { sid: INTRUDER, minute: 1 },
      ]),
    );
    expect(rows.map((e) => e.canonical?.account?.id)).toEqual([ADMIN, INTRUDER]);
    expect(rows.every((e) => e.canonical?.actor === undefined)).toBe(true);
    for (const e of rows) expect(canonicalConformanceIssues(e.canonical)).toEqual([]);
    expect(correlateEvents(rows.map(stored))).toHaveLength(2);
  });

  it("counts a repeat by one account on one row, and changes nothing but the account", () => {
    const [mine, ...others] = scriptRows(
      parse([
        { sid: ADMIN, minute: 0 },
        { sid: ADMIN, minute: 1 },
      ]),
    );
    expect(others).toEqual([]);
    expect(mine.count).toBe(2);
    const [plain] = scriptRows(parse([{ minute: 0 }, { minute: 1 }]));
    expect(plain.canonical?.account).toBeUndefined();
    expect([mine.description, mine.severity, mine.mitreTechniques]).toEqual([
      plain.description,
      plain.severity,
      plain.mitreTechniques,
    ]);
  });
});

describe("pipeline records (event 4103)", () => {
  const pipeline = (user: string, minute: number, channel = PS_OP) => ({
    "@timestamp": at(minute),
    log_name: channel,
    computer_name: HOST,
    event_id: 4103,
    event_data: {
      ContextInfo: context(user),
      Payload: 'CommandInvocation(Get-ADUser): "Get-ADUser"',
    },
  });

  it("gives one row per user named in the record's context", () => {
    const r = parseSiemExport(
      JSON.stringify([pipeline("CORP\\demo-a", 0), pipeline("CORP\\demo-b", 1), pipeline("CORP\\demo-a", 2)]),
    );
    expect(r.events.map((e) => [e.canonical?.actor?.name, e.count ?? 1])).toEqual([
      ["CORP\\demo-a", 2],
      ["CORP\\demo-b", 1],
    ]);
  });

  it("reads no account on a channel that is not PowerShell's", () => {
    const rec = { ...pipeline("CORP\\demo-a", 0, "Application"), user: { identifier: ADMIN } };
    const r = parseSiemExport(JSON.stringify([rec]));
    expect(r.events[0].canonical?.account).toBeUndefined();
    expect(r.events[0].canonical?.actor).toBeUndefined();
  });
});
