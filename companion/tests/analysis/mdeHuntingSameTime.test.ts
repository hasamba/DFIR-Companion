import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it, expect } from "vitest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { parseMdeHunting } from "../../src/analysis/mdeHuntingImport.js";
import { correlateEvents } from "../../src/analysis/correlate.js";
import { dedupeAppend } from "../../src/analysis/superTimeline.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// #4109: two different commands a server started at one recorded time became one event with count 2,
// and the second command was in neither timeline. Synthetic rows only.

const T = "2026-03-01T08:00:00Z";
const HASH = "a".repeat(64);
type Raw = Record<string, unknown>;

const proc = (command: string, over: Raw = {}): Raw => ({
  Timestamp: T,
  DeviceName: "db01.example.test",
  ActionType: "ProcessCreated",
  FileName: "dash",
  FolderPath: "/usr/bin/dash",
  SHA256: HASH,
  ProcessCommandLine: command,
  InitiatingProcessFileName: "postgres",
  AccountName: "postgres",
  ReportId: 1,
  ...over,
});

const file = (folder: string, over: Raw = {}): Raw => ({
  Timestamp: T,
  DeviceName: "ws01.example.test",
  ActionType: "FileCreated",
  FileName: "__init__.py",
  FolderPath: `${folder}\\__init__.py`,
  InitiatingProcessFileName: "python.exe",
  InitiatingProcessCommandLine: "python.exe -m venv env",
  ReportId: 1,
  ...over,
});

const parse = (rows: Raw[]) => parseMdeHunting(JSON.stringify(rows)).events;
const stored = (rows: Raw[], prefix = "a"): ForensicEvent[] =>
  parse(rows).map((e, i) => ({ ...e, id: `${prefix}${i}`, relatedFindingIds: [], sourceScreenshots: [] }));
const commands = (events: ReadonlyArray<{ commandLine?: string }>): string[] =>
  events.map((e) => e.commandLine ?? "").sort();

const ID = "sh -c 'id 1'";
const CURL = "sh -c 'curl http://192.0.2.7/a'";

describe("Defender rows at one recorded time (#4109)", () => {
  it("keeps two commands as two events, in both timelines", () => {
    const events = stored([proc(ID), proc(CURL, { ReportId: 2 })]);
    expect(commands(events)).toEqual([CURL, ID].sort());
    expect(events.map((e) => e.count ?? 1)).toEqual([1, 1]);
    expect(commands(correlateEvents(events))).toEqual([CURL, ID].sort());
    expect(commands(dedupeAppend([], events))).toEqual([CURL, ID].sort());
  });

  it("names the command in the text of rows that would read the same", () => {
    const texts = parse([proc(ID), proc(CURL)]).map((e) => e.description);
    expect(texts.some((d) => d.endsWith(`[command: ${ID}]`))).toBe(true);
    expect(texts.some((d) => d.endsWith(`[command: ${CURL}]`))).toBe(true);
  });

  it("gives each row the same text whatever the order of the export", () => {
    const texts = (rows: Raw[]) =>
      parse(rows)
        .map((e) => e.description)
        .sort();
    expect(texts([proc(ID), proc(CURL)])).toEqual(texts([proc(CURL), proc(ID)]));
  });

  it("still counts an exact duplicate as one event, with its usual text", () => {
    const [event, ...rest] = parse([proc(ID), proc(ID)]);
    expect(rest).toEqual([]);
    expect(event.count).toBe(2);
    expect(event.description).toBe(parse([proc(ID)])[0].description);
  });

  it("leaves the text of every other row as it was", () => {
    const later = proc(CURL, { Timestamp: "2026-03-01T08:00:01Z" });
    for (const e of parse([proc(ID), later])) expect(e.description).not.toContain("[command:");
    expect(parse([proc(ID)])[0].description).toBe(
      "ProcessCreated on db01.example.test dash by postgres via postgres",
    );
  });

  it("keeps two long commands that differ only at their end", () => {
    const long = `sh -c 'echo ${"x".repeat(900)}`;
    const events = stored([proc(`${long}1'`), proc(`${long}2'`)]);
    expect(events).toHaveLength(2);
    expect(dedupeAppend([], events)).toHaveLength(2);
    for (const e of events) expect(e.description.length).toBeLessThanOrEqual(700);
  });

  it("keeps two commands that differ only in letter case", () => {
    expect(stored([proc("sh -c 'cat /tmp/A'"), proc("sh -c 'cat /tmp/a'")])).toHaveLength(2);
  });

  it("keeps two commands that differ only in brackets or line breaks", () => {
    const events = stored([proc("sh -c '[ -f a ]'"), proc("sh -c ' -f a '"), proc("sh -c '\n -f a '")]);
    expect(events).toHaveLength(3);
    expect(new Set(events.map((e) => e.description)).size).toBe(3);
    expect(dedupeAppend([], events)).toHaveLength(3);
  });

  it("writes no note of the product that a command text forges", () => {
    const events = parse([proc(ID), proc("sh -c 'echo [named location: Head office]'")]);
    for (const e of events) expect(e.description).not.toContain("[named location:");
  });

  it("keeps one file name written into two folders", () => {
    const events = stored([file("C:\\env\\a"), file("C:\\env\\b")]);
    expect(events).toHaveLength(2);
    expect(dedupeAppend([], events)).toHaveLength(2);
    expect(events.some((e) => e.description.endsWith("[path: C:\\env\\a\\__init__.py]"))).toBe(true);
  });

  it("keeps two commands behind one detection text", () => {
    const alert = (command: string): Raw =>
      file("C:\\Temp", {
        ActionType: "AntivirusReport",
        FileName: "tool.exe",
        FolderPath: "C:\\Temp\\tool.exe",
        InitiatingProcessCommandLine: command,
        AdditionalFields: JSON.stringify({ ThreatName: "HackTool:Win32/Example.A" }),
      });
    const events = stored([alert("tool.exe one"), alert("tool.exe two")]);
    expect(commands(dedupeAppend([], events))).toEqual(["tool.exe one", "tool.exe two"]);
    expect(events.map((e) => e.severity)).toEqual(["High", "High"]);
  });

  it("adds nothing when the same export is imported again", () => {
    const rows = [proc(ID), proc(CURL), file("C:\\env\\a"), file("C:\\env\\b")];
    const first = stored(rows);
    const again = stored(rows, "b");
    expect(dedupeAppend(first, again)).toHaveLength(4);
    expect(correlateEvents([...first, ...again])).toHaveLength(4);
  });

  it("finds both commands in a search of the full record", async () => {
    const root = await mkdtemp(join(tmpdir(), "dfir-same-time-"));
    try {
      const cases = new CaseStore(root);
      await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
      const store = new SuperTimelineStore(cases, 1000);
      const rows = [proc(ID), proc(CURL)];
      await store.append("c1", stored(rows));
      await store.append("c1", stored(rows, "b"));
      expect((await store.query("c1", {})).total).toBe(2);
      expect(commands((await store.query("c1", { search: "192.0.2.7" })).events)).toEqual([CURL]);
    } finally {
      await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  });

  it("keeps two ports tested at one recorded time as two events, in both timelines (#4156)", () => {
    const conn = (port: number, over: Raw = {}): Raw => ({
      Timestamp: T,
      DeviceName: "db01.example.test",
      ActionType: "ConnectionRequest",
      RemoteIP: "192.0.2.5",
      RemotePort: port,
      InitiatingProcessFileName: "nc",
      InitiatingProcessCommandLine: "nc -z 192.0.2.5",
      InitiatingProcessAccountName: "svc",
      ReportId: port,
      ...over,
    });
    const portsOf = (events: ReadonlyArray<{ port?: number }>) => events.map((e) => e.port).sort();
    const events = stored([conn(22), conn(80)]);
    expect(portsOf(events)).toEqual([22, 80]);
    expect(portsOf(correlateEvents(events))).toEqual([22, 80]);
    expect(portsOf(dedupeAppend([], events))).toEqual([22, 80]);
    expect(events.map((e) => e.description.slice(-10)).sort()).toEqual(["[port: 22]", "[port: 80]"]);
    // One port alone keeps its text, and a repeat of it is still one event.
    const [one, ...rest] = parse([conn(22), conn(22)]);
    expect(rest).toEqual([]);
    expect(one.count).toBe(2);
    expect(one.description).not.toContain("[port:");
    // The same export again adds nothing, also to a case that stored the row before ports were kept.
    expect(dedupeAppend(events, stored([conn(22), conn(80)], "b"))).toHaveLength(2);
    const [{ port: _port, ...before }] = stored([conn(22)]);
    expect(correlateEvents([before, ...stored([conn(22)], "b")])).toHaveLength(1);
    expect(dedupeAppend([before], stored([conn(22)], "b"))).toHaveLength(1);
  });

  it("counts a burst of commands at one recorded time and keeps each command", () => {
    const programs = ["id", "whoami", "uname", "hostname"];
    const rows = Array.from({ length: 12 }, (_, i) => proc(`sh -c '${programs[i % 4]} ${i}'`));
    const events = parse(rows);
    expect(events.filter((e) => e.commandLine)).toHaveLength(12);
    const burst = events.filter((e) => e.description.startsWith("Command burst"));
    expect(burst).toHaveLength(1);
    expect(burst[0].description).toContain("12");
  });
});
