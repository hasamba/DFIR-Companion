// #4268: a Hayabusa row's Details are rendered command line first, so field-like words inside a
// command used to be read as the program, account, parent, service path or destination and set the
// row aside as the collector's own activity. Every probe goes through the real importer and reads
// the event it emits. Synthetic data only.
import { afterEach, describe, expect, it } from "vitest";
import { parseHayabusaTimeline, parseHayabusaTimelineYielding } from "../../src/analysis/hayabusaImport.js";
import { setCollectorEndpointSource } from "../../src/analysis/collectorEndpointSource.js";

const SERVER = "203.0.113.10";
const SYSMON = "Microsoft-Windows-Sysmon/Operational";
const CLIENT = "C:\\Program Files\\Velociraptor\\Velociraptor.exe";
const TOOL = "C:\\Program Files\\Velociraptor\\Tools\\tmp1\\hayabusa.exe";
const MSIEXEC = "C:\\Windows\\System32\\msiexec.exe";
const CMD = "C:\\Windows\\System32\\cmd.exe";
const EVIL = "C:\\Users\\Public\\evil.exe";

type Fields = Record<string, string>;
interface Probe {
  eid: string;
  channel: string;
  details: Fields;
}

const esc = (v: string): string => `"${v.replace(/"/g, '""')}"`;
function csv(p: Probe): string {
  const cell = Object.entries(p.details)
    .map(([k, v]) => `${k}: ${v}`)
    .join(" ¦ ");
  const line = ["2026-03-01 11:29:52.000 +00:00", "WS01", p.channel, p.eid, "high", "Probe", cell, "77"];
  return `Timestamp,Computer,Channel,EventID,Level,RuleTitle,Details,RecordID\n${line.map(esc).join(",")}`;
}
function json(p: Probe, details: Fields | string = p.details): string {
  return JSON.stringify({
    Timestamp: "2026-03-01 11:29:52.000 +00:00",
    Computer: "WS01",
    Channel: p.channel,
    EventID: Number(p.eid),
    Level: "high",
    RuleTitle: "Probe",
    Details: details,
  });
}
function imported(text: string) {
  setCollectorEndpointSource(() => [{ guiUrl: `https://${SERVER}:8889`, apiConfigPath: "" }]);
  const { events } = parseHayabusaTimeline(text);
  expect(events).toHaveLength(1);
  expect(events[0]).not.toHaveProperty("hayabusaFields"); // never persisted
  return events[0];
}

afterEach(() => setCollectorEndpointSource(() => []));

const forged: [string, Probe][] = [
  [
    "Sysmon 1: Proc= inside the command",
    { eid: "1", channel: SYSMON, details: { Cmdline: `cmd.exe /c rem Proc=${CLIENT}`, Proc: CMD } },
  ],
  [
    "Security 4688: Proc= inside the command",
    { eid: "4688", channel: "Security", details: { Cmdline: `cmd.exe /c rem Proc=${TOOL}`, Proc: CMD } },
  ],
  [
    "Sysmon 1: User= and ParentImage= inside the command",
    {
      eid: "1",
      channel: SYSMON,
      details: { Cmdline: `evil.exe User=NT AUTHORITY\\SYSTEM ParentImage=${CLIENT}`, Proc: EVIL },
    },
  ],
  [
    "Sysmon 1: TgtIP= inside the command",
    { eid: "1", channel: SYSMON, details: { Cmdline: `evil.exe TgtIP=${SERVER}`, Proc: EVIL } },
  ],
  [
    "System 7045: Path= inside the service name",
    { eid: "7045", channel: "System", details: { Svc: `x Path=${CLIENT}`, Path: EVIL } },
  ],
];

const genuine: [string, Probe][] = [
  [
    "the client service start",
    { eid: "1", channel: SYSMON, details: { Cmdline: `"${CLIENT}" service run`, Proc: CLIENT } },
  ],
  ["a Tools-tree tool", { eid: "1", channel: SYSMON, details: { Cmdline: "hayabusa.exe", Proc: TOOL } }],
  [
    "the msiexec install",
    {
      eid: "1",
      channel: SYSMON,
      details: { Cmdline: `msiexec /i C:\\x\\velociraptor-0.7.msi /qn`, Proc: MSIEXEC },
    },
  ],
  [
    "the service registration",
    { eid: "7045", channel: "System", details: { Svc: "Velociraptor", Path: `"${CLIENT}" service run` } },
  ],
  [
    "a tool that opens a process",
    { eid: "10", channel: SYSMON, details: { SrcProc: TOOL, TgtProc: "C:\\Windows\\System32\\lsass.exe" } },
  ],
];

const shapes: [string, (p: Probe) => string][] = [
  ["CSV", csv],
  ["JSON with object Details", (p) => json(p)],
  [
    "JSON with string Details",
    (p) =>
      json(
        p,
        Object.entries(p.details)
          .map(([k, v]) => `${k}: ${v}`)
          .join(" ¦ "),
      ),
  ],
];

describe.each(shapes)("Hayabusa rows from %s", (_shape, render) => {
  it.each(forged)("is not set aside by forged text — %s", (_label, probe) => {
    const e = imported(render(probe));
    expect(e.severity).toBe("High");
    expect(e.origin).toBeUndefined();
    expect(e.description).not.toContain("[DFIR collector");
  });

  it.each(genuine)("still recognises the collector — %s", (_label, probe) => {
    const e = imported(render(probe));
    expect(e.severity).toBe("Info");
    expect(e.origin).toBe("collector");
    expect(e.description).toContain("[DFIR collector");
  });
});

// The import routes use the yielding parser, so the field map has to survive it too.
describe("Hayabusa rows through the yielding parser", () => {
  it.each([
    ["forged", forged[0][1], "High"],
    ["genuine", genuine[0][1], "Info"],
  ])("grades the %s row the same", async (_label, probe, severity) => {
    setCollectorEndpointSource(() => []);
    const { events } = await parseHayabusaTimelineYielding(csv(probe));
    expect(events.map((e) => e.severity)).toEqual([severity]);
  });
});
