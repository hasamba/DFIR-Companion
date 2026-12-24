import { describe, it, expect } from "vitest";
import { MDE_HUNTING_SOURCE, parseMdeHunting } from "../../src/analysis/mdeHuntingImport.js";
import { DEFENDER_HUNTING_SOURCE } from "../../src/analysis/defenderLaunch.js";
import { correlateEvents } from "../../src/analysis/correlate.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// #4112: launches of one program with the same arguments became one row in the forensic timeline,
// however far apart they were and whoever ran them. Synthetic rows only.

const HASH = "a".repeat(64);
const IMAGE = "C:\\Windows\\System32\\whoami.exe";
const MORNING = "2026-03-01T08:00:00Z";
const EVENING = "2026-03-01T21:00:00Z";
type Raw = Record<string, unknown>;

const launch = (time: string, over: Raw = {}): Raw => ({
  Timestamp: time,
  DeviceName: "ws01.example.test",
  ActionType: "ProcessCreated",
  FileName: "whoami.exe",
  FolderPath: IMAGE,
  SHA256: HASH,
  ProcessId: 100,
  ProcessCommandLine: "whoami /all",
  InitiatingProcessFileName: "cmd.exe",
  InitiatingProcessCommandLine: "cmd.exe",
  AccountName: "svc",
  ReportId: 1,
  ...over,
});

const event = (over: Partial<ForensicEvent>): ForensicEvent =>
  ({
    description: "row",
    severity: "Low",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    asset: "ws01.example.test",
    ...over,
  }) as ForensicEvent;

const stored = (rows: Raw[], prefix = "a"): ForensicEvent[] =>
  parseMdeHunting(JSON.stringify(rows)).events.map((e, i) => event({ ...e, id: `${prefix}${i}` }));
const times = (events: readonly ForensicEvent[]): string[] => events.map((e) => e.timestamp).sort();

describe("repeated launches in a Defender export (#4112)", () => {
  it("keeps the same command run at two times by two users as two rows", () => {
    const rows = correlateEvents(
      stored([launch(MORNING), launch(EVENING, { AccountName: "admin", ProcessId: 200 })]),
    );
    expect(times(rows)).toEqual([MORNING, EVENING]);
    expect(rows.map((e) => e.endTimestamp)).toEqual([undefined, undefined]);
    expect(rows.map((e) => e.description).join("\n")).toMatch(/by svc[\s\S]*by admin/);
  });

  it("does so for an export without the process id column", () => {
    const bare = (time: string) => launch(time, { ProcessId: undefined });
    expect(correlateEvents(stored([bare(MORNING), bare(EVENING)]))).toHaveLength(2);
  });

  it("does so for a process started through WMI", () => {
    const wmi = { ActionType: "ProcessCreatedUsingWmiQuery", ProcessId: {} };
    expect(correlateEvents(stored([launch(MORNING, wmi), launch(EVENING, wmi)]))).toHaveLength(2);
  });

  it("keeps two commands that differ only in letter case", () => {
    const cat = (command: string) => launch(MORNING, { ProcessCommandLine: command });
    expect(correlateEvents(stored([cat("sh -c 'cat /tmp/A'"), cat("sh -c 'cat /tmp/a'")]))).toHaveLength(2);
  });

  it("does not join two launches through another tool's row with the same hash", () => {
    const amcache = event({ id: "x", timestamp: MORNING, sha256: HASH, sources: ["Amcache"], path: IMAGE });
    const rows = correlateEvents([...stored([launch(MORNING), launch(EVENING)]), amcache]);
    expect(rows.filter((e) => e.description.startsWith("ProcessCreated"))).toHaveLength(2);
  });

  it("does not join two launches through two file rows that share the hash", () => {
    const seen = (id: string, timestamp: string) =>
      event({
        id,
        timestamp,
        description: `File seen ${id}`,
        sha256: HASH,
        sources: ["Other EDR"],
        path: IMAGE,
      });
    const launches = stored([launch(MORNING), launch(EVENING, { AccountName: "admin" })]);
    const rows = correlateEvents([
      ...launches,
      seen("x", "2026-03-01T08:00:01Z"),
      seen("y", "2026-03-01T21:00:01Z"),
    ]);
    const texts = rows.map((e) => e.description).join("\n");
    expect(texts).toMatch(/by svc/);
    expect(texts).toMatch(/by admin/);
  });

  it("keeps the write of a file apart from its launch", () => {
    const write = launch("2026-03-01T07:00:00Z", {
      ActionType: "FileCreated",
      InitiatingProcessCommandLine: "",
    });
    expect(correlateEvents(stored([write, launch(MORNING)]))).toHaveLength(2);
  });

  it("still joins the Sysmon reading of a launch, once", () => {
    const sysmon = event({
      id: "s",
      timestamp: "2026-03-01T08:00:00.400Z",
      description: "Process Create: whoami.exe",
      sources: ["Windows Event Log"],
      sourceRecordId: "evtx:sysmon:7",
      path: IMAGE,
      processName: IMAGE,
      commandLine: "whoami /all",
      pid: 100,
      sha256: HASH,
    });
    const rows = correlateEvents([...stored([launch(MORNING), launch(EVENING)]), sysmon]);
    expect(rows).toHaveLength(2);
    expect(rows.map((e) => e.sources?.length).sort()).toEqual([1, 2]);
    const again = correlateEvents([...rows, ...stored([launch(MORNING), launch(EVENING)], "b")]);
    expect(again).toHaveLength(2);
  });

  it("adds nothing when the same export is imported again", () => {
    const rows = [launch(MORNING), launch(EVENING)];
    const first = correlateEvents(stored(rows));
    expect(correlateEvents([...first, ...stored(rows, "b")])).toHaveLength(2);
  });

  it("adds the missing launch to a case that holds the joined row", () => {
    const [joined] = stored([launch(MORNING)]);
    const old = { ...joined, endTimestamp: EVENING };
    const rows = correlateEvents([old, ...stored([launch(MORNING), launch(EVENING)], "b")]);
    expect(times(rows)).toEqual([MORNING, EVENING]);
  });

  it("still joins two writes of one file by its hash", () => {
    const write = (time: string) => launch(time, { ActionType: "FileCreated" });
    expect(correlateEvents(stored([write(MORNING), write(EVENING)]))).toHaveLength(1);
  });

  it("knows the source name the importer writes", () => {
    expect(DEFENDER_HUNTING_SOURCE).toBe(MDE_HUNTING_SOURCE);
  });
});
