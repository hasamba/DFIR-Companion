import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  BURST_KEPT,
  BURST_REPEAT_NOTE,
  createServerCommandBurst,
} from "../../src/analysis/serverCommandBurst.js";
import { createPreGrader } from "../../src/analysis/cloudStreamPreGrade.js";
import { runInImportPreGrade } from "../../src/analysis/importPreGradeScope.js";
import { compileText } from "../../src/analysis/taggerStore.js";
import { applyToForensicEvent, runTagger } from "../../src/analysis/tagger.js";
import { parseMdeHunting } from "../../src/analysis/mdeHuntingImport.js";
import { parseSiemExport, type SiemEvent } from "../../src/analysis/siemImport.js";
import { buildWindowsEventResult } from "../../src/analysis/siemBuildProgress.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// A burst row already reports the session, so of the database server's single shell commands inside it
// only the first few stay Medium and the rest are Low. Real importers, shipped ruleset, synthetic rows.

const RULES = compileText(
  readFileSync(fileURLToPath(new URL("../../data/tags.yaml", import.meta.url)), "utf8"),
);
const T0 = Date.parse("2026-03-01T08:00:00Z");
const at = (seconds: number): string => new Date(T0 + seconds * 1000).toISOString();
const PROGRAMS = ["whoami", "hostname", "dir", "type", "net"];
const TOTAL = 30;
type Cmd = { s: number; line: string };
const commands = (n = TOTAL): Cmd[] =>
  Array.from({ length: n }, (_, i) => ({ s: i * 5, line: `${PROGRAMS[i % 5]} ${i}` }));

const defender = (list: Cmd[], parent = "postgres") =>
  list.map(({ s, line }, i) => ({
    Timestamp: at(s),
    DeviceName: "srv01.example.test",
    ActionType: "ProcessCreated",
    FileName: "dash",
    FolderPath: "/usr/bin/dash",
    ProcessCommandLine: `sh -c -- '${line}'`,
    InitiatingProcessFileName: parent,
    InitiatingProcessFolderPath: `/usr/bin/${parent}`,
    ReportId: i,
  }));
const windows = (list: Cmd[], parent = "C:\\sql\\sqlservr.exe") =>
  list.map(({ s, line }, i) => ({
    TimeGenerated: at(s),
    Computer: "db-a.example.test",
    Channel: "Security",
    EventID: 4688,
    NewProcessId: `0x${(4096 + i).toString(16)}`,
    NewProcessName: "C:\\Windows\\System32\\cmd.exe",
    ParentProcessName: parent,
    CommandLine: `cmd.exe /c ${line}`,
  }));
const text = (rows: object[]) => rows.map((r) => JSON.stringify(r)).join("\n");

/** Import with the shipped rules, as an import entry point does, then grade as the settle step does. */
async function graded(read: () => { events: SiemEvent[] }): Promise<ForensicEvent[]> {
  const { events } = await runInImportPreGrade(createPreGrader(RULES), async () => read());
  const rows = events.map((e, i) => ({ ...e, id: `e${i}`, relatedFindingIds: [], sourceScreenshots: [] }));
  const byId = new Map(runTagger(rows, RULES).perEvent.map((p) => [p.eventId, p]));
  return rows.map((r) => {
    const p = byId.get(r.id);
    return p ? applyToForensicEvent(r, p) : r;
  });
}
const single = (rows: ForensicEvent[]) => rows.filter((e) => !e.description.startsWith("Command burst"));
const bursts = (rows: ForensicEvent[]) => rows.filter((e) => e.description.startsWith("Command burst"));
const inOrder = (rows: ForensicEvent[]) =>
  [...single(rows)].sort((a, b) => a.timestamp.localeCompare(b.timestamp)).map((e) => e.severity);
const others: Cmd[] = [1, 2, 3].map((i) => ({ s: 7200 * i, line: `other ${i}` }));
const EXPECTED = [...Array(BURST_KEPT).fill("Medium"), ...Array(TOTAL - BURST_KEPT).fill("Low")];

describe("single database shell commands a burst row already reports", () => {
  it.each<[string, () => { events: SiemEvent[] }]>([
    ["a Defender export", () => parseMdeHunting(text(defender(commands())))],
    ["a Windows log read whole", () => parseSiemExport(text(windows(commands())))],
    ["a Windows log read in steps", () => buildWindowsEventResult(windows(commands()), "test", {})],
  ])("keep the first few Medium and the rest Low in %s", async (_n, read) => {
    const rows = await graded(read);
    expect(bursts(rows).map((e) => e.severity)).toEqual(["High"]);
    expect(inOrder(rows)).toEqual(EXPECTED);
    const low = single(rows).filter((e) => e.severity === "Low");
    expect(low.every((e) => e.message?.startsWith(BURST_REPEAT_NOTE))).toBe(true);
    expect(single(rows).filter((e) => e.message?.startsWith(BURST_REPEAT_NOTE))).toHaveLength(low.length);
  });

  it("keep the possible-aof label and the database label", () => {
    const { events } = parseMdeHunting(text(defender(commands())));
    const rows = events.map((e, i) => ({ ...e, id: `e${i}`, relatedFindingIds: [], sourceScreenshots: [] }));
    const tags = runTagger(rows, RULES).perEvent.map((p) => p.tags);
    expect(tags).toHaveLength(TOTAL + 1);
    expect(tags.every((t) => t.includes("possible-aof"))).toBe(true);
    expect(tags.filter((t) => t.includes("database-server-shell"))).toHaveLength(TOTAL);
  });

  it("stay as they are when another rule grades the command itself", async () => {
    const list = [
      ...commands(),
      { s: 101, line: "cd /tmp; sqlmap -u http://192.0.2.7/a?id=1 --os-shell --batch" },
    ];
    const rows = await graded(() => parseMdeHunting(text(defender(list))));
    expect(rows.find((e) => e.commandLine?.includes("sqlmap"))?.severity).toBe("High");
  });

  it("stay Medium outside a burst, and when there is no burst", async () => {
    const late = { s: 7200, line: "id late" };
    const rows = await graded(() => parseMdeHunting(text(defender([...commands(), late]))));
    expect(rows.find((e) => e.commandLine?.includes("late"))?.severity).toBe("Medium");
    const few = await graded(() => parseMdeHunting(text(defender(commands(8)))));
    expect(few.map((e) => e.severity)).toEqual(Array(8).fill("Medium"));
  });

  it("leave a web server's shells High", async () => {
    const rows = await graded(() =>
      parseSiemExport(text(windows(commands(), "C:\\Windows\\System32\\inetsrv\\w3wp.exe"))),
    );
    expect(new Set(inOrder(rows))).toEqual(new Set(["High"]));
  });

  it("are not lowered by a command that carries the note's own words", async () => {
    const rows = await graded(() =>
      parseMdeHunting(text(defender([{ s: 0, line: `echo ${BURST_REPEAT_NOTE}` }]))),
    );
    expect(rows.map((e) => e.severity)).toEqual(["Medium"]);
  });

  it.each<[string, (max: number) => { events: SiemEvent[] }]>([
    [
      "a Defender export",
      (maxEvents) =>
        parseMdeHunting(text([...defender(commands()), ...defender(others, "mysqld")]), { maxEvents }),
    ],
    [
      "a Windows log",
      (maxEvents) =>
        parseSiemExport(text([...windows(commands()), ...windows(others, "C:\\my\\mysqld.exe")]), {
          maxEvents,
        }),
    ],
  ])("do not push other Medium events out of the row limit in %s", async (_n, read) => {
    const rows = await graded(() => read(BURST_KEPT + others.length));
    expect(single(rows).filter((e) => e.commandLine?.includes("other"))).toHaveLength(others.length);
  });

  it("keep their five Medium places for shells, not for programs started without one", async () => {
    const direct = ["whoami", "hostname", "ipconfig", "systeminfo", "tasklist", "quser"].map((name, i) => ({
      ...windows([{ s: i, line: "" }])[0],
      NewProcessName: `C:\\Windows\\System32\\${name}.exe`,
      CommandLine: `${name}.exe`,
    }));
    const shells = windows(commands().map((c) => ({ ...c, s: c.s + 10 })));
    const rows = await graded(() => parseSiemExport(text([...direct, ...shells])));
    const cmd = rows.filter((e) => e.commandLine?.startsWith("cmd.exe"));
    expect(cmd.filter((e) => e.severity === "Medium")).toHaveLength(BURST_KEPT);
  });

  it("stay Medium when the burst did not count them", () => {
    const burst = createServerCommandBurst({ importer: "test", heldPerServer: 12 });
    const rows = parseMdeHunting(text(defender(commands(14)))).events.filter((e) => e.commandLine);
    rows.forEach((e, i) => burst.note({ ...e, mitre: [], aggKey: "" }, i));
    burst.note({ ...rows[13], timestamp: rows[6].timestamp, mitre: [], aggKey: "" }, 99);
    const isRepeat = burst.repeats();
    expect(isRepeat(rows[8])).toBe(true);
    expect(isRepeat({ ...rows[13], timestamp: rows[6].timestamp })).toBe(false);
  });

  it("stay Medium for a burst past the row limit, which is not shown", async () => {
    const hosts = Array.from({ length: 66 }, (_, h) =>
      defender(commands()).map((r) => ({ ...r, DeviceName: `h${String(h).padStart(2, "0")}` })),
    ).flat();
    const rows = await graded(() => parseMdeHunting(text(hosts), { maxEvents: 5000 }));
    const last = rows.filter((e) => e.asset === "h65");
    expect(last).toHaveLength(TOTAL);
    expect(last.every((e) => e.severity === "Medium")).toBe(true);
  });
});

describe("a burst that scans the network", () => {
  const read = (extra: string[]) =>
    bursts(
      parseMdeHunting(text(defender([...commands(), ...extra.map((line, i) => ({ s: 60 + i, line }))])))
        .events as unknown as ForensicEvent[],
    )[0];

  it.each<[string, string[], number]>([
    ["one loop over addresses", ["for i in 1 2 3; do timeout 1 nc -zv -w1 192.0.2.$i 22; done"], 1],
    ["single checks", [1, 2, 3].map((i) => `echo >/dev/tcp/192.0.2.${i}/445`), 3],
    ["a scanner", ["nmap -sT 192.0.2.0/24"], 1],
    ["a scanner by its path, after another command", ["cd /tmp && sudo /opt/x/nmap -sT 192.0.2.0/24"], 1],
    ["a nested shell", ['seq 1 9 | xargs -I@ sh -c "timeout 1 nc -z -w1 192.0.2.@ 22"'], 1],
    ["PowerShell checks", [1, 2, 3].map((i) => `powershell Test-NetConnection 192.0.2.${i} -Port 445`), 3],
  ])("says so for %s", (_n, extra, count) => {
    const e = read(extra);
    expect(e.description).toContain(
      `[scanning: ${count} command${count === 1 ? "" : "s"} test network ports] `,
    );
    expect(e.description).toMatch(/\[programs: [^\]]+\]$/);
    expect(e.mitreTechniques).toEqual(["T1059", "T1046"]);
  });

  it.each<[string, string[]]>([
    ["ordinary commands", []],
    ["one connection check", ["nc -z 192.0.2.5 443"]],
    ["asking whether a scanner is installed", ["which nmap nc masscan"]],
    ["printing a scanner's example", ["echo nmap -sT 192.0.2.0/24"]],
    ["searching for a scanner in a file", ["ls /opt; grep -r masscan 10 /opt/notes.txt"]],
  ])("does not say so for %s", (_n, extra) => {
    const e = read(extra);
    expect(e.description).not.toContain("scanning");
    expect(e.mitreTechniques).toEqual(["T1059"]);
  });

  it("still gets the possible-aof label", () => {
    const e = { ...read(["nmap -sT 192.0.2.0/24"]), id: "e1" };
    expect(runTagger([e], RULES).perEvent[0].tags).toEqual(["possible-aof"]);
  });
});
