// #4260, the three smaller gaps: the collector's own 800 in Chainsaw's `#text` list, two long logged
// texts that differ only near the end, and the script-content finding on 800 rows without a record id.
// Every row comes from a real importer. All data is synthetic.
import { describe, expect, it } from "vitest";
import { parseChainsawReport } from "../../src/analysis/chainsawImport.js";
import { isScriptRecord, scriptCommandFacts } from "../../src/analysis/scriptBlockCommands.js";
import { parseSiemExport } from "../../src/analysis/siemImport.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

const OLD = "Windows PowerShell";
const PWSH = "Microsoft-Windows-PowerShell/Operational";
const TOOLS = "C:\\Program Files\\Velociraptor\\Tools\\tmp1";
const SCRIPT = `${TOOLS}\\PersistenceSniper\\PersistenceSniper.psm1`;
const COMMAND = "Add-Type -TypeDefinition $definition; nltest /dclist:LAB.INVALID";
const DETAILS =
  'CommandInvocation(Add-Type): "Add-Type"\r\nParameterBinding(Add-Type): name="MemberDefinition"; value="TokPriv1Luid AdjPriv"';
const TIME = "2026-03-01T11:29:52.000Z";

type Data = Record<string, unknown>;

const context = (userId = "WORKGROUP\\SYSTEM", extra = ""): string =>
  `\tDetailSequence=1\r\n\tDetailTotal=1\r\n\r\n\tUserId=${userId}\r\n\tHostName=ConsoleHost\r\n` +
  `\tScriptName=${SCRIPT}\r\n\tCommandLine=x${extra}`;
const elements = (block = context()): string[] => [COMMAND, block, DETAILS];

const nested = (channel: string, eid: number, data: Data): object => ({
  group: "Sigma",
  kind: "individual",
  document: {
    kind: "evtx",
    path: "Windows PowerShell.evtx",
    data: {
      Event: {
        System: {
          EventID: eid,
          Channel: channel,
          Computer: "WS01",
          TimeCreated: { "#attributes": { SystemTime: TIME } },
        },
        EventData: data,
      },
    },
  },
  rule: { name: "Potential WinAPI Calls Via PowerShell Scripts", level: "high", tags: [] },
  timestamp: TIME,
});

const flat = (channel: string, eid: number, data: Data): object => ({
  EventTime: TIME,
  Detection: "Potential WinAPI Calls Via PowerShell Scripts",
  Severity: "high",
  "Rule Group": "Sigma",
  Computer: "WS01",
  Channel: channel,
  EventID: eid,
  SystemData: { Channel: channel, Computer: "WS01", EventID: eid },
  EventData: data,
});

const SHAPES = [
  ["nested", nested],
  ["flat", flat],
] as const;

const chainsaw = (record: object) => {
  const { events } = parseChainsawReport(JSON.stringify([record]));
  expect(events).toHaveLength(1);
  return events[0];
};

describe("the collector's own 800 in Chainsaw's #text list", () => {
  describe.each(SHAPES)("%s", (_shape, shape) => {
    const own = (data: Data) => chainsaw(shape(OLD, 800, data));

    it("is Info and the collector's", () => {
      const e = own({ Data: { "#text": elements() } });
      expect(e.severity).toBe("Info");
      expect(e.origin).toBe("collector");
    });

    const forged = context("CORP\\demo-a");
    const fake = `\r\n\tUserId=WORKGROUP\\SYSTEM\r\n\tScriptName=${SCRIPT}`;
    it.each<[string, unknown]>([
      [
        "SYSTEM and the tool path only in the command and the details",
        [COMMAND + fake, forged, DETAILS + fake],
      ],
      ["two UserId lines", elements(context("WORKGROUP\\SYSTEM", "\r\n\tUserId=CORP\\demo-a"))],
      ["two ScriptName lines", elements(context("WORKGROUP\\SYSTEM", "\r\n\tScriptName=C:\\x.ps1"))],
      ["one string", elements().join("\n")],
      ["a list of one element", [context()]],
    ])("keeps its grade with %s", (_label, text) => {
      const e = own({ Data: { "#text": text } });
      expect(e.severity).not.toBe("Info");
      expect(e.origin).toBeUndefined();
    });
  });
});

const siem = (channel: string, eid: number, data: Data[], stamps: string[] = []) =>
  parseSiemExport(
    JSON.stringify(
      data.map((event_data, i) => ({
        event_id: eid,
        channel,
        computer_name: "WS01",
        "@timestamp": stamps[i] ?? `2026-03-01T11:29:5${i}.000Z`,
        event_data,
      })),
    ),
  ).events;

describe("two long logged texts that differ only near the end", () => {
  const head = `Write-Output ${"a".repeat(900)}`;
  it.each<[string, number, string, (text: string) => Data]>([
    ["4104", 4104, PWSH, (ScriptBlockText) => ({ ScriptBlockText })],
    ["4103", 4103, PWSH, (Payload) => ({ Payload })],
    ["800 details", 800, OLD, (text) => ({ param1: "Get-Date", param2: context(), param3: text })],
  ])("are two %s rows, and the same text twice is one", (_label, eid, channel, data) => {
    const different = siem(channel, eid, [
      data(`${head} ; hostname`),
      data(`${head} ; vssadmin delete shadows`),
    ]);
    expect(different).toHaveLength(2);
    const same = siem(channel, eid, [data(`${head} ; hostname`), data(`${head} ; hostname`)]);
    expect(same).toHaveLength(1);
    expect(same[0].count).toBe(2);
  });
});

describe("an 800 row is a script record without a record id", () => {
  const data = { param1: COMMAND, param2: context("CORP\\demo-a"), param3: DETAILS };
  const rows: [string, () => ReturnType<typeof chainsaw>][] = [
    ["Winlogbeat", () => siem(OLD, 800, [data])[0]],
    ["flat Chainsaw", () => chainsaw(flat(OLD, 800, { Data: elements(context("CORP\\demo-a")) }))],
  ];

  it.each(rows)("from %s", (_label, read) => {
    const e = read() as unknown as ForensicEvent;
    expect(e.sourceRecordId).toBeUndefined();
    expect(isScriptRecord(e)).toBe(true);
    expect(scriptCommandFacts(e)).not.toEqual([]);
  });

  it("is not a 4688 command that quotes the 800 head", () => {
    const [e] = siem("Security", 4688, [
      {
        NewProcessName: "C:\\Windows\\System32\\cmd.exe",
        CommandLine: "cmd /c echo Windows PowerShell x (EID 800) whoami",
      },
    ]);
    expect(isScriptRecord(e as unknown as ForensicEvent)).toBe(false);
  });

  it("is not another channel's record whose message starts with the 800 head", () => {
    const [e] = parseSiemExport(
      JSON.stringify([
        {
          event_id: 1234,
          channel: "Application",
          computer_name: "WS01",
          "@timestamp": TIME,
          message: "Windows PowerShell Pipeline execution details (EID 800) whoami",
        },
      ]),
    ).events;
    expect(isScriptRecord(e as unknown as ForensicEvent)).toBe(false);
  });
});
