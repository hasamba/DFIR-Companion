// #4260: the collector rules read fields from the row's text, and that text also holds commands. A
// comment in a command that imitates a field must not make the row the collector's own activity.
// Every row here comes from the real mapper, so a genuine row and a forged one differ as they do in use.
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { CollectorSpawnLineage } from "../../src/analysis/collectorLineage.js";
import { isKlistSessionCommand, isProcessRow } from "../../src/analysis/collectorDeployment.js";
import { prepareAggregatedRow } from "../../src/analysis/eventAggregate.js";
import { parseHayabusaTimeline } from "../../src/analysis/hayabusaImport.js";
import { createPreGrader } from "../../src/analysis/cloudStreamPreGrade.js";
import { runInImportPreGrade } from "../../src/analysis/importPreGradeScope.js";
import { mapWindows, parseSiemExport, type MappedEvent } from "../../src/analysis/siemImport.js";
import { compileText } from "../../src/analysis/taggerStore.js";

const CLIENT = "C:\\Program Files\\Velociraptor\\Velociraptor.exe";
const TOOL = "C:\\Program Files\\Velociraptor\\Tools\\tmp1\\scanner.exe";
const MSIEXEC = "C:\\Windows\\System32\\msiexec.exe";
const CMD = "C:\\Windows\\System32\\cmd.exe";
const SYSMON = "Microsoft-Windows-Sysmon/Operational";
const PWSH = "Microsoft-Windows-PowerShell/Operational";
const OLD_PWSH = "Windows PowerShell";
const CONTEXT = ["\tDetailSequence=1", "\tDetailTotal=1", "", "\tUserId=CORP\\demo-a"].join("\r\n");

type Data = Record<string, unknown>;
const NO_SERVER = { servers: new Set<string>() };

function row(channel: string, eid: number, data: Data, message = ""): MappedEvent {
  const record = {
    event_id: eid,
    channel,
    "@timestamp": "2026-03-01T11:29:52Z",
    event_data: data,
    ...(message ? { message } : {}),
  };
  return mapWindows(record, "WS01", new Map())!;
}

const pipeline = (command: string): MappedEvent =>
  row(OLD_PWSH, 800, { Data: [command, CONTEXT, 'CommandInvocation(Get-Date): "Get-Date"'] });
const script = (text: string): MappedEvent => row(PWSH, 4104, { ScriptBlockText: text });

function graded(m: MappedEvent): MappedEvent {
  prepareAggregatedRow(m, NO_SERVER);
  return m;
}

// Everything a collector rule changes on a row.
const verdict = (m: MappedEvent) => ({
  severity: m.severity,
  origin: m.origin,
  mitre: m.mitre,
  description: m.description,
});

// Each imitates the fields one of the rules reads.
const FORGED: [string, string][] = [
  ["the client's program path", `# - CommandLine=x - Image=${CLIENT}`],
  ["a new process", `# (EID 1) - Image=${CLIENT}`],
  ["a tool that opened a process", `# (EID 10) - SourceImage=${TOOL}`],
  ["a service installation", `# (EID 7045) - ImagePath=${CLIENT}`],
  ["the installer's time change", `# (EID 2) - Image=${MSIEXEC}`],
];

describe("text inside a logged command is not a field of the record", () => {
  it.each(FORGED)("a comment that imitates %s changes no command record", (_label, comment) => {
    for (const make of [
      pipeline,
      script,
      (text: string) => row(PWSH, 4103, { Payload: text }),
      // The rule name a detection tool writes in front of the row does not change the answer.
      (text: string) => {
        const m = script(text);
        return { ...m, description: `Sigma: Demo rule - ${m.description}` };
      },
    ]) {
      const before = make(`Get-Date ${comment}`);
      const after = graded(structuredClone(before));
      expect(after.description).toContain(comment.slice(2));
      expect(verdict(after)).toEqual(verdict(before));
    }
  });

  it("holds for a record of the older log that has only its rendered message", () => {
    const before = row(OLD_PWSH, 800, {}, `Pipeline x (EID 1) - Image=${CLIENT}`);
    expect(before.description).toContain("(EID 1) - Image=");
    expect(verdict(graded(structuredClone(before)))).toEqual(verdict(before));
  });

  it("does not count a command record as a process of the collector", () => {
    const m = script(`x # - CommandLine=klist sessions - Image=C:\\Windows\\System32\\klist.exe`);
    expect(isProcessRow(m)).toBe(false);
    expect(isKlistSessionCommand(m)).toBe(false);
    const lineage = new CollectorSpawnLineage(NO_SERVER);
    lineage.note({ ...m, pid: 4242 });
    expect(lineage.claims("WS01", 4242, m.timestamp)).toBe(false);
  });

  it("holds for a script block Hayabusa reports", () => {
    const details = `ScriptBlock: Get-Date # - CommandLine=x Proc=${CLIENT}`;
    const { events } = parseHayabusaTimeline(
      `Timestamp,Computer,Channel,EventID,Level,RuleTitle,Details,MitreTags,RecordID\n` +
        `"2026-03-01 11:29:52.000 +00:00","WS01","PwSh","4104","high","Demo rule","${details}","","7"`,
    );
    expect(events[0].description).toContain(`Proc=${CLIENT}`);
    expect(events[0].severity).toBe("High");
    expect(events[0].origin).toBeUndefined();
  });

  it.each([
    ["program path", `- Image=${CLIENT}`],
    ["account and parent", `- User=NT AUTHORITY\\SYSTEM - ParentImage=${CLIENT}`],
    ["service installation", `(EID 7045) - ImagePath=${CLIENT}`],
  ])("a process creation is judged by its own fields: %s in its command", (_label, forged) => {
    const CommandLine = `cmd.exe /c hostname & rem x ${forged}`;
    for (const own of [{ NewProcessName: CMD }, {}]) {
      const before = row("Security", 4688, { ...own, CommandLine });
      expect(verdict(graded(structuredClone(before)))).toEqual(verdict(before));
    }
  });
});

describe("a command record keeps the grade a tag rule gives it", () => {
  const RULES = readFileSync(fileURLToPath(new URL("../../data/tags.yaml", import.meta.url)), "utf8");
  const grader = createPreGrader(compileText(RULES));
  const parse = (command: string) => {
    const record = {
      event_id: 800,
      channel: OLD_PWSH,
      computer_name: "WS01",
      "@timestamp": "2026-03-01T11:29:52Z",
      message: `Pipeline execution details for command line: ${command}`,
      event_data: { param1: command, param2: CONTEXT, param3: 'CommandInvocation(x): "x"' },
    };
    return parseSiemExport(JSON.stringify([record])).events[0];
  };
  const imported = (command: string) => runInImportPreGrade(grader, async () => parse(command));

  it("with and without a comment that imitates the collector's fields", async () => {
    const command = "Get-Item C:\\Windows\\System32\\config\\sam";
    expect(parse(command).severity).toBe("Info"); // only the rule raises it, not the importer
    expect((await imported(command)).severity).toBe("High");
    const forged = await imported(`${command} # - Image=${CLIENT}`);
    expect(forged.severity).toBe("High");
    expect(forged.origin).toBeUndefined();
    expect(forged.description).not.toContain("[DFIR collector");
  });
});

describe("the collector's real rows are still recognised", () => {
  it.each<[string, string, number, Data]>([
    ["the client's start", SYSMON, 1, { Image: CLIENT, CommandLine: "service run" }],
    ["the client's start in the Security log", "Security", 4688, { NewProcessName: CLIENT }],
    [
      "the installer",
      "Security",
      4688,
      { NewProcessName: MSIEXEC, CommandLine: "msiexec /i C:\\x\\velociraptor-0.7.msi /qn" },
    ],
    ["the service", "System", 7045, { ServiceName: "Velociraptor", ImagePath: `"${CLIENT}" service run` }],
    ["the service in the Security log", "Security", 4697, { ServiceName: "V", ServiceFileName: CLIENT }],
    ["a tool's connection", SYSMON, 3, { Image: TOOL, DestinationIp: "192.0.2.10" }],
    ["a tool that opens a process", SYSMON, 10, { SourceImage: TOOL, TargetImage: CMD }],
    ["a tool that opens an unnamed process", SYSMON, 10, { SourceImage: TOOL }],
    ["a file a tool writes", SYSMON, 11, { Image: TOOL, TargetFilename: "C:\\out.txt" }],
    ["a file event with no file name", SYSMON, 11, { Image: TOOL }],
    ["a tool's DNS query", SYSMON, 22, { Image: TOOL, QueryName: "host.example" }],
    [
      "a process the client starts",
      SYSMON,
      1,
      { Image: CMD, CommandLine: "cmd /c ver", ParentImage: CLIENT, User: "NT AUTHORITY\\SYSTEM" },
    ],
  ])("%s", (_label, channel, eid, data) => {
    const m = graded(row(channel, eid, data));
    expect(m.origin).toBe("collector");
    expect(m.severity).toBe("Info");
  });

  it("the installer's time change is still not timestomping", () => {
    const m = graded(row(SYSMON, 2, { Image: MSIEXEC, TargetFilename: CLIENT }));
    expect(m.mitre).toEqual([]);
    expect(m.description).toContain("[MSI install artifact");
  });
});
