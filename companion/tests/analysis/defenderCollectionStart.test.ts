import { describe, it, expect } from "vitest";
import { parseMdeHunting } from "../../src/analysis/mdeHuntingImport.js";
import { parsePsTranscript } from "../../src/analysis/psTranscriptImport.js";
import { parseSiemExport } from "../../src/analysis/siemImport.js";

// #4165: Defender for Endpoint's response process starts its own collection scripts all day, and
// `-NoProfile` or the ProgramData folder alone graded each start Medium. A start that matches in full
// is Low (never Info); one changed part keeps the old grade. Every "stays" case below is one change
// to a base row that goes Low. Synthetic rows only (example.test hosts, invented ids).

const HOST = "ws01.example.test";
const TIME = "2026-03-01T08:00:00Z";
const DATA = String.raw`C:\ProgramData\Microsoft\Windows Defender Advanced Threat Protection`;
const PLATFORM = String.raw`${DATA}\Platform\Versions\10.1000.10000.1000-0`;
const PROGRAM_FILES = String.raw`C:\Program Files\Windows Defender Advanced Threat Protection`;
const COLLECTION = String.raw`${DATA}\DataCollection\1000.1000000.0.1000000-0123456789abcdef0123456789abcdef01234567`;
const SCRIPT = String.raw`${COLLECTION}\00000000-1111-2222-3333-444444444444.ps1`;
const POWERSHELL = String.raw`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`;
const COLLECTOR = String.raw`${COLLECTION}\OpenHandleCollector.exe`;
const LAUNCH =
  "powershell.exe -ExecutionPolicy AllSigned -NoProfile -NonInteractive -Command " +
  "\"& {if ($ExecutionContext.SessionState.LanguageMode -eq 'FullLanguage') " +
  "{$OutputEncoding = [Console]::OutputEncoding =[System.Text.Encoding]::UTF8}else {chcp 65001}; " +
  `&  '${SCRIPT}' }"`;
const SYSTEM = "S-1-5-18";
const LOCAL_SERVICE = "S-1-5-19";

interface Start {
  image: string;
  command: string;
  parent: string;
  parentCommand: string;
  sid: string;
  user: string;
}

const scriptStart: Start = {
  image: POWERSHELL,
  command: LAUNCH,
  parent: String.raw`${PLATFORM}\SenseIR.exe`,
  parentCommand: '"SenseIR.exe" "OfflineSenseIR" "1000" "AAAA"',
  sid: SYSTEM,
  user: String.raw`NT AUTHORITY\SYSTEM`,
};
const engineStart: Start = {
  ...scriptStart,
  image: String.raw`${PLATFORM}\SenseIR.exe`,
  command: '"SenseIR.exe" "OfflineSenseIR" "1000" "eyJzYW1wbGUiOnRydWV9"',
  parent: String.raw`${PROGRAM_FILES}\MsSense.exe`,
  parentCommand: '"MsSense.exe"',
};
const collectorStart: Start = {
  ...scriptStart,
  image: COLLECTOR,
  command: '"OpenHandleCollector.exe"',
  parent: POWERSHELL,
  parentCommand: LAUNCH,
};

const split = (path: string): { folder: string; file: string } => {
  const cut = path.lastIndexOf("\\");
  return { folder: path.slice(0, Math.max(cut, 0)), file: path.slice(cut + 1) };
};

function defenderEvent(start: Start, over: Record<string, unknown> = {}) {
  const parent = split(start.parent);
  const row = {
    Timestamp: TIME,
    DeviceName: HOST,
    ActionType: "ProcessCreated",
    FileName: split(start.image).file,
    FolderPath: start.image,
    ProcessCommandLine: start.command,
    AccountSid: start.sid,
    // Defender writes the parent's path in lower case.
    InitiatingProcessFileName: parent.file,
    InitiatingProcessFolderPath: parent.folder ? start.parent.toLowerCase() : "",
    InitiatingProcessCommandLine: start.parentCommand,
    ReportId: 1,
    ...over,
  };
  const { events } = parseMdeHunting(JSON.stringify(row));
  expect(events).toHaveLength(1);
  return events[0];
}

function windowsEvent(eventId: number, channel: string, data: Record<string, string>) {
  const { events } = parseSiemExport(
    JSON.stringify({
      "@timestamp": TIME,
      log_name: channel,
      computer_name: HOST,
      event_id: eventId,
      event_data: data,
    }),
  );
  expect(events).toHaveLength(1);
  return events[0];
}

const sysmonEvent = (start: Start) =>
  windowsEvent(1, "Microsoft-Windows-Sysmon/Operational", {
    Image: start.image,
    CommandLine: start.command,
    ParentImage: start.parent,
    ParentCommandLine: start.parentCommand,
    User: start.user,
  });

const securityEvent = (start: Start, targetSid = "S-1-0-0") =>
  windowsEvent(4688, "Security", {
    NewProcessName: start.image,
    CommandLine: start.command,
    ParentProcessName: start.parent,
    SubjectUserSid: start.sid,
    TargetUserSid: targetSid,
  });

const sources = [
  ["a Defender row", (s: Start) => defenderEvent(s)],
  ["a Sysmon 1 record", (s: Start) => sysmonEvent(s)],
  ["a Security 4688 record", (s: Start) => securityEvent(s)],
] as const;

describe("Defender's own collection starts are Low (#4165)", () => {
  it.each(sources)("lowers the script launch in %s", (_name, event) => {
    expect(event(scriptStart).severity).toBe("Low");
    expect(event({ ...scriptStart, parent: String.raw`${PROGRAM_FILES}\SenseIR.exe` }).severity).toBe("Low");
    expect(event({ ...scriptStart, command: LAUNCH.replace("powershell.exe", POWERSHELL) }).severity).toBe(
      "Low",
    );
  });

  it.each(sources)("lowers the response process started by MsSense.exe in %s", (_name, event) => {
    expect(event(engineStart).severity).toBe("Low");
  });

  it("lowers the handle collector started by the script launch", () => {
    expect(defenderEvent(collectorStart).severity).toBe("Low");
    expect(sysmonEvent(collectorStart).severity).toBe("Low");
  });
});

describe("a start with one different part keeps its grade (#4165)", () => {
  const changed: Array<[string, Partial<Start>]> = [
    ["parent cmd.exe", { parent: String.raw`C:\Windows\System32\cmd.exe` }],
    ["a SenseIR.exe in another folder", { parent: String.raw`C:\Temp\SenseIR.exe` }],
    ["a parent name with no path", { parent: "SenseIR.exe" }],
    ["no parent", { parent: "" }],
    ["parent -", { parent: "-" }],
    ["an added switch", { command: LAUNCH.replace("-NoProfile", "-NoProfile -WindowStyle Hidden") }],
    ["another execution policy", { command: LAUNCH.replace("AllSigned", "Bypass") }],
    ["a second command", { command: LAUNCH.replace(".ps1' }", ".ps1'; whoami }") }],
    ["a path that leaves the folder", { command: LAUNCH.replace("\\00000000-", "\\..\\00000000-") }],
    ["a script that is not GUID-named", { command: LAUNCH.replace("00000000-1111", "collect-1111") }],
    ["a script in another folder", { command: LAUNCH.replace(COLLECTION, String.raw`C:\Temp`) }],
    [
      "PowerShell from another folder",
      { image: String.raw`C:\Users\Public\powershell.exe`, command: LAUNCH },
    ],
    ["a named user", { sid: "S-1-5-21-1-2-3-1001", user: String.raw`WS01\alice` }],
    ["LOCAL SERVICE", { sid: LOCAL_SERVICE, user: String.raw`NT AUTHORITY\LOCAL SERVICE` }],
    ["no account", { sid: "", user: "" }],
  ];
  const cases = changed.flatMap(([what, change]) =>
    sources.map(([source, event]) => ({ what, source, event, start: { ...scriptStart, ...change } })),
  );

  it.each(cases)("$what stays Medium in $source", ({ event, start }) => {
    expect(event(start).severity).toBe("Medium");
  });

  it("a 4688 that starts the process as another account stays Medium", () => {
    expect(securityEvent(scriptStart, LOCAL_SERVICE).severity).toBe("Medium");
    expect(securityEvent(scriptStart, SYSTEM).severity).toBe("Low");
  });

  it("the cloud extension handler stays Medium", () => {
    const handler = String.raw`C:\Packages\Plugins\Example.MDE.Windows\1.0\MdeExtensionHandler.ps1`;
    expect(defenderEvent({ ...scriptStart, command: LAUNCH.replace(SCRIPT, handler) }).severity).toBe(
      "Medium",
    );
  });

  it.each([
    ["a plain PowerShell parent command", { parentCommand: "powershell.exe" }],
    ["no parent command", { parentCommand: "" }],
    ["parent cmd.exe", { parent: String.raw`C:\Windows\System32\cmd.exe` }],
  ])("the handle collector with %s stays Medium", (_what, change) => {
    expect(defenderEvent({ ...collectorStart, ...change }).severity).toBe("Medium");
    expect(sysmonEvent({ ...collectorStart, ...change }).severity).toBe("Medium");
  });

  it("the handle collector in a 4688, which records no parent command, stays Medium", () => {
    expect(securityEvent(collectorStart).severity).toBe("Medium");
  });

  it("a transcript of the same launch keeps Medium: it records no parent", () => {
    const sep = "**********************";
    const text = [
      sep,
      "Windows PowerShell transcript start",
      "Start time: 20260301080000",
      String.raw`Username: EXAMPLE\SYSTEM`,
      String.raw`RunAs User: EXAMPLE\SYSTEM`,
      "Configuration Name: ",
      "Machine: WS01 (Microsoft Windows NT 10.0.20348.0)",
      `Host Application: ${LAUNCH}`,
      "Process ID: 4242",
      "PSVersion: 5.1.20348.1",
      sep,
      "Windows PowerShell transcript end",
      "End time: 20260301080010",
      sep,
    ].join("\r\n");
    const { events } = parsePsTranscript(text, "PowerShell_transcript.WS01.AbCdEf12.20260301080000.txt");
    expect(events.map((e) => e.severity)).toContain("Medium");
  });
});

describe("other evidence on a matching row still grades it (#4165)", () => {
  it("a Defender threat name stays High", () => {
    const threat = { AdditionalFields: JSON.stringify({ ThreatName: "HackTool:Win32/Example!pz" }) };
    expect(defenderEvent(scriptStart, threat).severity).toBe("High");
  });

  it.each(sources)("a known attack word in the response process's argument stays High in %s", (_n, event) => {
    const command = '"SenseIR.exe" "OfflineSenseIR" "1000" "AAAA/mimikatz/AAAA"';
    expect(event({ ...engineStart, command }).severity).toBe("High");
  });
});
