import { readFileSync } from "node:fs";
import { describe, it, expect } from "vitest";
import { parseEvtxXml } from "../../src/analysis/evtxXmlImport.js";
import { parseSiemExport } from "../../src/analysis/siemImport.js";
import { runTagger } from "../../src/analysis/tagger.js";
import { compileText } from "../../src/analysis/taggerStore.js";

// The Azure Log Analytics `SecurityEvent` export writes a Security record's fields as XML text in
// `EventData`, and a 4663 / 4656 row never showed which file it was about. Synthetic rows only.

const FILE = "C:\\Shares\\Finance\\plan & budget.xlsx";

const xml = (fields: Record<string, string>): string =>
  `<EventData xmlns="http://schemas.microsoft.com/win/2004/08/events/event">\r\n${Object.entries(fields)
    .map(([k, v]) => `  <Data Name="${k}">${v.replace(/&/g, "&amp;")}</Data>`)
    .join("\r\n")}\r\n</EventData>`;

const access = (over: Record<string, string> = {}): Record<string, string> => ({
  SubjectUserName: "acting.admin",
  SubjectDomainName: "EXAMPLE",
  SubjectLogonId: "0x3e7a21",
  ObjectServer: "Security",
  ObjectType: "File",
  ObjectName: FILE,
  HandleId: "0xa0c",
  AccessMask: "0x1",
  ProcessId: "0x1d20",
  ProcessName: "C:\\Windows\\explorer.exe",
  ...over,
});

const azure = (eid: number, fields: Record<string, string>, second = 1) => ({
  TimeGenerated: `2026-03-04T10:15:0${second}.1234567Z`,
  Computer: "files-01.example.test",
  EventSourceName: "Microsoft-Windows-Security-Auditing",
  Channel: "Security",
  EventData: xml(fields),
  EventID: eid,
  Type: "SecurityEvent",
});

const plain = (eid: number, fields: Record<string, string>) => ({
  "@timestamp": "2026-03-04T10:15:01Z",
  channel: "Security",
  computer_name: "files-01.example.test",
  event_id: eid,
  event_data: fields,
});

const parse = (...rows: object[]) => parseSiemExport(JSON.stringify(rows)).events;

describe("Azure SecurityEvent rows", () => {
  it("reads the fields of the XML text", () => {
    const [e] = parse(azure(4663, access()));
    expect(e.description).toContain("EXAMPLE\\acting.admin");
    expect(e.canonical?.file?.path).toBe(FILE);
    expect(e.canonical?.process?.name).toBe("explorer.exe");
  });

  it("keeps reads of two files as two events", () => {
    const rows = parse(
      azure(4663, access()),
      azure(4663, access({ ObjectName: "C:\\Shares\\HR\\list.csv" }), 2),
    );
    expect(rows).toHaveLength(2);
  });

  it.each(['<Data Name="Empty" />', '<Data Name="Empty"/>', '<Data Name="Empty"></Data>'])(
    "keeps the field after an empty one written as %s",
    (empty) => {
      const row = azure(4663, access());
      const [e] = parse({ ...row, EventData: row.EventData.replace("<Data", `${empty}${empty}<Data`) });
      expect(e.description).toContain("EXAMPLE\\acting.admin");
    },
  );

  it("goes on after a character number that does not exist", () => {
    const row = azure(4663, access());
    const broken = { ...row, EventData: row.EventData.replace("explorer.exe", "a&#x110000;b.exe") };
    expect(parse(broken, azure(4663, access({ ObjectName: "C:\\Shares\\b.txt" }), 2))).toHaveLength(2);
  });

  it("keeps a row whose EventData is not event XML", () => {
    const [e] = parse({ ...azure(4663, {}), EventData: "text <Data" });
    expect(e.description).toContain("(EID 4663)");
  });
});

describe("Azure SecurityEvent rows with their fields in columns and an empty EventData", () => {
  const columns = (eid: number, fields: Record<string, unknown>, second = 1) => ({
    ...azure(eid, {}, second),
    ...fields,
    EventData: "",
  });

  it("reads a process start", () => {
    const [e] = parse(
      columns(4688, {
        SubjectUserName: "acting.admin",
        SubjectDomainName: "EXAMPLE",
        NewProcessName: "C:\\Windows\\System32\\whoami.exe",
        ParentProcessName: "C:\\Windows\\System32\\cmd.exe",
        CommandLine: "whoami /all",
      }),
    );
    expect(e.description).toContain("EXAMPLE\\acting.admin");
    expect(e.commandLine).toBe("whoami /all");
    expect(e.parentName).toMatch(/cmd\.exe$/);
  });

  it("reads a sign-in, and keeps two accounts apart", () => {
    const logon = { TargetDomainName: "EXAMPLE", LogonType: 3, IpAddress: "192.0.2.10" };
    const rows = parse(
      columns(4624, { ...logon, TargetUserName: "alice" }),
      columns(4624, { ...logon, TargetUserName: "bob" }),
    );
    expect(rows.map((e) => e.description).join("\n")).toMatch(/EXAMPLE\\alice[^\n]*192\.0\.2\.10/);
    expect(rows).toHaveLength(2);
  });
});

describe("object access rows name the file", () => {
  it.each([4663, 4656])("shows the file of a %i after the account", (eid) => {
    for (const row of [plain(eid, access()), azure(eid, access())]) {
      const [e] = parse(row);
      expect(e.description).toMatch(new RegExp(`\\(EID ${eid}\\) - EXAMPLE\\\\acting\\.admin - `));
      expect(e.description).toContain(`ObjectName=${FILE}`);
      expect(e.path).toBeUndefined(); // the event's own binary, which the file is not
    }
  });

  it("does not show a registry key or a process: the key rules read a written key only", () => {
    const run = "\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run";
    for (const over of [
      { ObjectType: "Key", ObjectName: run },
      { ObjectType: "", ObjectName: run },
      { ObjectType: "Process", ObjectName: "\\Device\\HarddiskVolume2\\Windows\\System32\\lsass.exe" },
    ]) {
      expect(parse(plain(4663, access(over)))[0].description).not.toContain("ObjectName");
    }
  });
});

describe("Windows event log saved as XML", () => {
  it("keeps the account that follows an empty field", () => {
    const [e] = parseEvtxXml(
      `<Events><Event><System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4624</EventID>` +
        `<TimeCreated SystemTime="2026-03-04T10:15:01Z"/><Channel>Security</Channel>` +
        `<Computer>files-01.example.test</Computer></System><EventData><Data Name="Empty" />` +
        `<Data Name="TargetUserName">alice</Data><Data Name="LogonType">3</Data></EventData></Event></Events>`,
    ).events;
    expect(e.description).toContain("alice");
  });
});

describe("the rules and the file a record names", () => {
  const RULES = compileText(readFileSync(new URL("../../data/tags.yaml", import.meta.url), "utf8"));
  const rulesOf = (description: string): string[] => {
    const event = { ...parse(plain(4663, access()))[0], id: "e1", description };
    return runTagger([event] as never, RULES).perEvent.flatMap((m) => m.ruleIds);
  };
  const FILES = [
    "C:\\Tools\\SilentProcessExit\\notes.txt",
    "C:\\Windows\\NTDS\\ntds.dit",
    "C:\\Windows\\System32\\config\\SAM",
    "C:\\Shares\\IT\\psexec.exe",
  ];

  it("shows an opened file without reading it as an attack: the record alone does not tell", () => {
    for (const eid of [4656, 4663])
      for (const file of FILES) {
        const [e] = parse(plain(eid, access({ ObjectName: file })));
        expect(e.description).toContain(file);
        expect(rulesOf(e.description)).toEqual([]);
      }
  });

  it("still reads the same names in any other record", () => {
    expect(rulesOf("copy C:\\Windows\\NTDS\\ntds.dit D:\\out")).toContain("win_ntds_shadow");
    expect(rulesOf("Remote service PSEXESVC installed")).toContain("win_smb_admin_share");
    expect(rulesOf("Registry value set HKLM\\X\\SilentProcessExit\\a.exe")).toContain("win_ifeo_persistence");
  });
});
