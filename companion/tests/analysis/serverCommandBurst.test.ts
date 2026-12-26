import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { BURST_HELD_PER_SERVER, createServerCommandBurst } from "../../src/analysis/serverCommandBurst.js";
import { sourceArtifactHash } from "../../src/analysis/canonicalEvent.js";
import { compileText } from "../../src/analysis/taggerStore.js";
import { runTagger } from "../../src/analysis/tagger.js";
import { parseMdeHunting } from "../../src/analysis/mdeHuntingImport.js";
import { parseSiemExport, type MappedEvent } from "../../src/analysis/siemImport.js";
import { buildWindowsEventResult } from "../../src/analysis/siemBuildProgress.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// Many different commands in a few minutes, all started by one web or database server: someone (or an
// agent) is working through that server. Each single row can look dull; the pace is the signal.
// Synthetic rows only.

const T0 = Date.parse("2026-03-01T08:00:00Z");
const at = (seconds: number): string => new Date(T0 + seconds * 1000).toISOString();
const W3WP = "C:\\Windows\\System32\\inetsrv\\w3wp.exe";
const CMD = "C:\\Windows\\System32\\cmd.exe";
const POSTGRES = "/usr/lib/postgresql/16/bin/postgres";
const PROGRAMS = ["whoami", "hostname", "dir", "type", "net"];

function row(seconds: number, over: Partial<MappedEvent> = {}): MappedEvent {
  return {
    timestamp: at(seconds),
    description: "Process created",
    severity: "Low",
    mitre: [],
    aggKey: `k${seconds}`,
    asset: "srv01.example.test",
    parentName: "postgres",
    processName: "sh",
    commandLine: `sh -c -- '${PROGRAMS[Math.floor(seconds / 10) % PROGRAMS.length]} ${seconds}'`,
    ...over,
  };
}

function burst(rows: MappedEvent[]): MappedEvent[] {
  const b = createServerCommandBurst({ source: "Test log", importer: "test" });
  rows.forEach((r, i) => b.note(r, i));
  return b.rows();
}

const many = (n: number, step = 10, over: Partial<MappedEvent> = {}) =>
  Array.from({ length: n }, (_, i) => row(i * step, over));

describe("server command burst", () => {
  it("reports ten different commands in five minutes as one High row for a database server", () => {
    const out = burst(many(12));
    expect(out).toHaveLength(1);
    expect(out[0].severity).toBe("High");
    expect(out[0].asset).toBe("srv01.example.test");
    expect(out[0].timestamp).toBe(at(0));
    expect(out[0].description).toContain("12 different commands");
    expect(out[0].description).toContain("postgres");
    expect(out[0].description).toContain("whoami");
  });

  it("reports a web server's burst Medium", () => {
    const out = burst(
      many(10).map((r, i) => ({
        ...r,
        parentName: W3WP,
        processName: CMD,
        commandLine: `cmd.exe /c ${PROGRAMS[i % 5]} ${i}`,
      })),
    );
    expect(out.map((e) => e.severity)).toEqual(["Medium"]);
  });

  it.each(["bash.exe", "sh.exe"])("counts commands run through %s on Windows", (shell) => {
    const out = burst(
      many(12).map((r) => ({
        ...r,
        parentName: "sqlservr.exe",
        processName: `C:\\Program Files\\Git\\bin\\${shell}`,
        commandLine: (r.commandLine ?? "").replace(/^sh -c --/, `${shell} -c`),
      })),
    );
    expect(out.map((e) => e.severity)).toEqual(["High"]);
    expect(out[0].description).toContain("whoami");
  });

  it("shows an odd host name on one short line, so it cannot hide the programs", () => {
    const asset = `db01\nSECOND LINE [web-attack: none] ${"A".repeat(700)}`;
    const [out] = burst(many(12, 10, { asset }));
    expect(out.description).not.toContain("\n");
    expect(out.description).not.toContain("[web-attack");
    expect(out.description).toMatch(/\[programs: [^\]]*whoami[^\]]*\]$/);
    expect(out.asset).toBe(asset); // the field the case joins on stays as the log wrote it
  });

  it("ends the program list at a whole name, however long the names and the host are", () => {
    const name = (i: number) => `tool${i % 12}${"x".repeat(33)}`;
    const long = many(24, 10, { asset: `${"h".repeat(60)}.`.repeat(4) }).map((r, i) => ({
      ...r,
      commandLine: `sh -c '${name(i)} ${i}'`,
    }));
    const [out] = burst(long);
    expect(out.description.length).toBeLessThanOrEqual(600);
    const list = /\[programs: ([^\]]+)\]$/.exec(out.description)?.[1].split(", ") ?? [];
    expect(list.length).toBeGreaterThan(2);
    expect(list.at(-1)).toMatch(/^\d+ more$/);
    const names = new Set(long.map((_, i) => name(i)));
    expect(list.slice(0, -1).every((n) => names.has(n))).toBe(true);
    expect(list.length - 1 + Number.parseInt(list.at(-1) ?? "", 10)).toBe(names.size);
  });

  it("stays silent below ten commands, or when they are spread out", () => {
    expect(burst(many(9))).toEqual([]);
    expect(burst(many(30, 60))).toEqual([]);
  });

  it("does not count one command repeated", () => {
    expect(burst(many(40).map((r) => ({ ...r, commandLine: "sh -c 'id'" })))).toEqual([]);
  });

  it("reads rows in any order", () => {
    expect(burst([...many(12)].reverse())).toEqual(
      burst(many(12)).map((r) => ({ ...r, canonical: expect.anything() })),
    );
  });

  it("keeps hosts and servers apart", () => {
    const six = many(6);
    expect(burst([...six, ...six.map((r, i) => ({ ...r, asset: "b", commandLine: `x${i}` }))])).toEqual([]);
  });

  it("joins close bursts and splits distant ones", () => {
    const later = (offset: number) => Array.from({ length: 12 }, (_, i) => row(offset + i * 10));
    expect(burst([...many(12), ...later(600)])).toHaveLength(1);
    expect(burst([...many(12), ...later(7200)])).toHaveLength(2);
  });

  it.each([
    [
      "an image converter run once per upload",
      (i: number) => ({
        parentName: "php-cgi.exe",
        processName: "cmd.exe",
        commandLine: `cmd.exe /c convert in${i}.jpg out${i}.png`,
      }),
    ],
    [
      "ASP.NET compiling pages at start-up",
      (i: number) => ({
        parentName: "w3wp.exe",
        processName: i % 2 ? "csc.exe" : "cvtres.exe",
        commandLine: `csc.exe /t:library @a${i}.cmdline`,
      }),
    ],
    [
      "PostgreSQL archiving its log",
      (i: number) => ({
        commandLine: `sh -c 'pgbackrest --stanza=main archive-push pg_wal/0000000100000000000000${10 + i}'`,
      }),
    ],
    ["a Linux web server's CGI helpers", () => ({ parentName: "/usr/sbin/httpd" })],
    ["an ordinary parent", () => ({ parentName: "explorer.exe" })],
    ["rows with no time", () => ({ timestamp: "" })],
  ])("leaves %s alone", (_name, over) => {
    expect(burst(many(30).map((r, i) => ({ ...r, ...over(i) })))).toEqual([]);
  });

  it("never prints a command's own text, only plain program names", () => {
    const out = burst(many(12).map((r, i) => ({ ...r, commandLine: `sh -c '=cmd${i % 4} secret${i}'` })));
    expect(out).toHaveLength(1);
    expect(out[0].description).not.toMatch(/secret|=cmd/);
  });

  it("names the program behind a quoted Windows path", () => {
    const tools = ["whoami.exe", "hostname.exe", "ipconfig.exe"];
    const out = burst(
      many(12).map((r, i) => ({
        ...r,
        processName: "cmd.exe",
        commandLine: `cmd.exe /c "C:\\Program Files\\Tools\\${tools[i % 3]}" ${i}`,
      })),
    );
    expect(out).toHaveLength(1);
    expect(out[0].description).toContain("[programs: hostname, ipconfig, whoami]");
  });

  it("a flood of one repeated command does not hide a burst on another host", () => {
    const flood = Array.from({ length: BURST_HELD_PER_SERVER + 50 }, (_, i) =>
      row(i, { asset: "noisy", commandLine: "sh -c 'id'" }),
    );
    expect(burst([...flood, ...many(12)])).toHaveLength(1);
  });

  it("says so when one server ran more commands than it can hold", () => {
    const flood = Array.from({ length: BURST_HELD_PER_SERVER + 5 }, (_, i) =>
      row(i * 60, { commandLine: `sh -c 'id ${i}'` }),
    );
    const out = burst(flood);
    expect(out).toHaveLength(1);
    expect(out[0].description).toContain("5 commands were not checked");
  });

  it("chooses the same rows whatever the order of the export", () => {
    const hosts = Array.from({ length: 80 }, (_, h) => many(10, 10, { asset: `h${h}` }));
    const text = (rows: MappedEvent[][]) => burst(rows.flat()).map((r) => r.description);
    expect(text([...hosts].reverse())).toEqual(text(hosts));
  });

  it("bounds what it reports", () => {
    const rows = Array.from({ length: 80 }, (_, h) => many(10, 10, { asset: `h${h}` })).flat();
    const out = burst(rows);
    expect(out).toHaveLength(65);
    expect(out.at(-1)?.description).toContain("16 further");
  });

  it("is not graded again by the tagger's rules", () => {
    const rules = compileText(
      readFileSync(fileURLToPath(new URL("../../data/tags.yaml", import.meta.url)), "utf8"),
    );
    const event = { ...burst(many(12))[0], id: "e1", mitreTechniques: [] } as unknown as ForensicEvent;
    expect(runTagger([event], rules).perEvent).toEqual([]);
  });
});

describe("server command burst, through the importers", () => {
  const defender = Array.from({ length: 12 }, (_, i) => ({
    Timestamp: at(i * 10),
    DeviceName: "srv01.example.test",
    ActionType: "ProcessCreated",
    FileName: "dash",
    FolderPath: "/usr/bin/dash",
    ProcessCommandLine: `sh -c -- '${PROGRAMS[i % 5]} ${i}'`,
    InitiatingProcessFileName: "postgres",
    InitiatingProcessFolderPath: POSTGRES,
    ReportId: i,
  }));
  const security = Array.from({ length: 12 }, (_, i) => ({
    TimeGenerated: at(i * 10),
    Computer: "iis-a.example.test",
    Channel: "Security",
    EventID: 4688,
    NewProcessId: `0x${(4096 + i).toString(16)}`,
    NewProcessName: CMD,
    ParentProcessName: W3WP,
    CommandLine: `cmd.exe /c ${PROGRAMS[i % 5]} ${i}`,
  }));
  const text = (rows: object[]) => rows.map((r) => JSON.stringify(r)).join("\n");
  const found = (events: { description: string }[]) =>
    events.filter((e) => e.description.startsWith("Command burst")).length;

  it("finds it in a Defender export even when the row limit cuts the commands", () => {
    const r = parseMdeHunting(text(defender), { maxEvents: 3 });
    expect(found(r.events)).toBe(1);
    expect(r.kept).toBe(3);
  });

  it("does not read file activity as commands started", () => {
    const files = defender.map((r, i) => ({
      ...r,
      ActionType: "FileCreated",
      FileName: `f${i}.txt`,
      FolderPath: `/tmp/f${i}.txt`,
      InitiatingProcessFileName: "dash",
      InitiatingProcessFolderPath: "/usr/bin/dash",
      InitiatingProcessCommandLine: r.ProcessCommandLine,
      InitiatingProcessParentFileName: "postgres",
    }));
    expect(found(parseMdeHunting(text(files)).events)).toBe(0);
  });

  it("finds it in a Windows log, read whole or streamed", () => {
    const { events } = parseSiemExport(text(security), { maxEvents: 3 });
    expect(found(events)).toBe(1);
    expect(events.at(-1)?.sources).toBeUndefined(); // the import names its own source, as for every row
    expect(found(buildWindowsEventResult(security, "test", { maxEvents: 3 }).events)).toBe(1);
  });

  it("carries the fingerprint of the file it was read from, as every other row does (#4205)", () => {
    const source = text(security);
    for (const { events } of [
      parseSiemExport(source),
      buildWindowsEventResult(security, "test", {}, source),
    ]) {
      expect(found(events)).toBe(1);
      const hashes = events.map((e) => e.canonical?.evidence.sourceArtifactHash);
      expect(new Set(hashes)).toEqual(new Set([sourceArtifactHash(source)]));
    }
  });
});

// Commands run INSIDE containers: the container runtime starts each one, whichever pod it is for.
describe("container command burst", () => {
  const TOOLS = ["id", "cat", "python3", "env", "hostname"];
  const inside = (n: number, step = 10, over: (i: number) => Partial<MappedEvent> = () => ({})) =>
    Array.from({ length: n }, (_, i) =>
      row(i * step, {
        asset: "node-01.example.test",
        parentName: "runc",
        processName: `/usr/bin/${TOOLS[i % TOOLS.length]}`,
        commandLine: `${TOOLS[i % TOOLS.length]} /srv/${i}`,
        ...over(i),
      }),
    );
  const created = (i: number, seconds: number): MappedEvent =>
    row(seconds, {
      asset: "node-01.example.test",
      parentName: "containerd-shim-runc-v2",
      processName: "runc",
      commandLine: `runc --root /run/containerd/runc/pods --log /run/log.json create --bundle /run/b/${i} --pid-file /run/b/${i}/init.pid c0ffee${i}`,
    });

  it("reports many different commands run inside containers as one High row", () => {
    const out = burst(inside(12));
    expect(out).toHaveLength(1);
    expect(out[0].severity).toBe("High");
    expect(out[0].asset).toBe("node-01.example.test");
    expect(out[0].mitre).toEqual(["T1059", "T1609"]);
    expect(out[0].description).toMatch(
      /^Command burst: 12 different commands started inside containers on node-01\.example\.test between /,
    );
    expect(out[0].description).toContain("python3");
  });

  it("is quiet while a node starts many containers: each start is one command", () => {
    const start = inside(14);
    expect(burst([...start, ...start.map((_, i) => created(i, i * 10))])).toEqual([]);
  });

  it("takes out the started program itself, not any other command, when replicas start alike", () => {
    const replicas = Array.from({ length: 6 }, (_, i) => ({
      ...inside(1)[0],
      timestamp: at(60 + i * 3),
      commandLine: "python3 /srv/app.py",
    }));
    const starts = replicas.map((_, i) => created(i, 60 + i * 3));
    const work = inside(10).map((r, i) => ({ ...r, timestamp: at(100 + i * 5) }));
    const out = burst([...replicas, ...starts, ...work]);
    expect(out).toHaveLength(1);
    expect(out[0].description).toContain("10 different commands");
  });

  it("reports a burst although one of its commands comes back now and then on other days", () => {
    const later = [1, 2, 3, 4, 5, 6].map((day) => ({ ...inside(1)[0], timestamp: at(day * 86_400) }));
    expect(burst([...inside(10), ...later])).toHaveLength(1);
  });

  it("knows health checks after a few rounds, in a short capture of a rollout", () => {
    const checks = Array.from({ length: 8 }, (_, round) =>
      inside(12, 1).map((r, i) => ({ ...r, timestamp: at(round * 15 + i) })),
    ).flat();
    expect(burst(checks)).toEqual([]);
  });

  it("reads a month of health checks in seconds", () => {
    const checks = Array.from({ length: 20_000 }, (_, minute) => ({
      ...inside(1)[0],
      timestamp: at(minute * 60),
    }));
    const begun = Date.now();
    expect(burst(checks)).toEqual([]);
    expect(Date.now() - begun).toBeLessThan(8000);
  });

  it("never pushes a web or database server's burst out of the report", () => {
    const nodes = Array.from({ length: 70 }, (_, k) =>
      inside(12).map((r) => ({ ...r, asset: `node-${k}.example.test` })),
    ).flat();
    const database = many(12).map((r, i) => ({ ...r, timestamp: at(7200 + i * 10) }));
    const out = burst([...nodes, ...database]);
    expect(out.filter((r) => r.description.includes("database server postgres"))).toHaveLength(1);
    expect(out.filter((r) => r.description.includes("inside containers"))).toHaveLength(64);
    expect(out.filter((r) => r.description.includes("6 further bursts"))).toHaveLength(1);
  });

  it("still reports commands run on top of a few container starts", () => {
    expect(burst([...inside(14), created(1, 5), created(2, 15)])).toHaveLength(1);
  });

  it("is quiet for health checks, which run the same commands again and again", () => {
    const checks = Array.from({ length: 10 }, (_, minute) =>
      inside(12, 4).map((r, i) => ({ ...r, timestamp: at(minute * 60 + i * 4) })),
    ).flat();
    expect(burst(checks)).toEqual([]);
  });

  it("does not count the runtime's own processes, or one program run many times", () => {
    const own = ["runc", "containerd-shim-runc-v2", "pause", "6"];
    expect(burst(inside(12, 10, (i) => ({ processName: own[i % 4] })))).toEqual([]);
    expect(burst(inside(14, 10, (i) => ({ processName: "perl", commandLine: `perl -e ${i}` })))).toEqual([]);
  });

  it("does not take the Azure run-command extension on Windows for a container runtime", () => {
    expect(burst(inside(12, 10, () => ({ parentName: "C:\\Packages\\runcommandextension.exe" })))).toEqual(
      [],
    );
  });

  it("leaves the single commands as they are", () => {
    const rows = inside(12);
    const b = createServerCommandBurst({ source: "Test log", importer: "test" });
    rows.forEach((r, i) => b.note(r, i));
    expect(rows.some((r) => b.repeats()({ ...r }))).toBe(false);
  });
});
