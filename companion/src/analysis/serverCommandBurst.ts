// Command bursts under a server process: many DIFFERENT commands within a few minutes, all started by
// one web or database server on one host. A person or an agent working through a web shell, or through
// a database's run-a-program feature, looks like this; one row alone often looks dull.
//
// It counts across rows, so it cannot be a tags.yaml rule (those read one row), and it must run before
// the row limit, which may cut the very rows it counts. It adds its own summary rows AFTER the limit
// and under its own bound, so a summary never pushes out a source row (as the spray summary does).
//
// What keeps ordinary servers quiet:
//   - only shells and the usual discovery / download programs count: an ASP.NET site compiling its
//     pages at start-up runs csc.exe a dozen times and is not counted;
//   - at least BURST_PROGRAMS different programs: a site that runs one converter per upload has many
//     command lines and one program;
//   - the database's own archive and replication commands are left out;
//   - web servers on Linux are left out: httpd or php-fpm running helpers through `sh` is plain CGI.
//
// Commands run inside containers are counted the same way, all containers of one node together. There
// every program counts, and two more things are left out (containerCommands.ts): the program a container
// starts with, and commands that keep coming back, such as health checks.

import { createHash } from "node:crypto";
import { aggregateEvents } from "./eventAggregate.js";
import { boundedAggKey, boundedTextTo } from "./aggKey.js";
import { createCanonicalEvent } from "./canonicalEvent.js";
import {
  CONTAINERS,
  createdContainer,
  isContainerRuntime,
  isRuntimeOwnChild,
  RUNS_KEPT,
  typedCommands,
} from "./containerCommands.js";
import { currentImportPreGrader } from "./importPreGradeScope.js";
import { showToken } from "./recordIdentity.js";
import type { MappedEvent, SiemEvent } from "./siemImport.js";
import type { Severity } from "./stateTypes.js";

export const BURST_COMMANDS = 10;
export const BURST_PROGRAMS = 3;
export const BURST_WINDOW_MS = 5 * 60_000;
/** Bursts closer together than this are one working session, reported once. */
export const BURST_JOIN_MS = 10 * 60_000;
export const BURST_ROWS_MAX = 64;
/**
 * Commands held for one server on one host, and for the whole import. One command repeated within a
 * minute is held once, so only a flood of DIFFERENT commands gets here; past it a row says so.
 */
export const BURST_HELD_PER_SERVER = 20_000;
export const BURST_HELD_MAX = 200_000;
/** Single database-server commands of one burst that keep their Medium grade; the rest become Low. */
export const BURST_KEPT = 5;
/** First line of a lowered row's details. The rules in data/tags.yaml read it: keep them in step. */
export const BURST_REPEAT_NOTE = "Repeat inside a command burst: ";
const REPEAT_NOTE = `${BURST_REPEAT_NOTE}the burst row of this server reports the whole session, so only its first ${BURST_KEPT} commands stay Medium.`;
/** Commands that must test ports before the row speaks of scanning; a loop or a scanner is enough alone. */
const SCAN_COMMANDS = 3;
const REPEAT_MS = 60_000;
const PROGRAMS_SHOWN = 12;
const LOCATORS_MAX = 50;
const DESCRIPTION_MAX = 600;
const HOST_SHOWN_MAX = 253; // the longest DNS name

const WEB_SERVER_RE = /^(?:tomcat\d*|w3wp|httpd|apache\d*|nginx|php-cgi|caddy)\.exe$/;
const DATABASE_RE = /^(?:postgres|postmaster|mysqld|mariadbd|mongod|redis-server|sqlservr|oracle)(?:\.exe)?$/;
const COUNTED_CHILD_RE =
  /^(?:(?:(?:ba|da|z|k|a)?sh|pwsh)(?:\.exe)?|(?:cmd|powershell|wscript|cscript|mshta|certutil|bitsadmin|rundll32|regsvr32|whoami|net1?|ipconfig|tasklist|hostname|systeminfo|nltest|quser|query)\.exe)$/;
// The shells database_server_shell_child in data/tags.yaml grades: only these are repeats of it.
const SHELL_CHILD_RE = /^(?:(?:(?:ba|da|z|k|a)?sh|pwsh)(?:\.exe)?|(?:cmd|powershell)\.exe)$/;
// The database server's own jobs. Keep in step with database_server_shell_child in data/tags.yaml.
const MAINTENANCE_RES = [
  /^(?:"[^"\n]*sh(?:\.exe)?"|\S*sh(?:\.exe)?) -c (?:-- )?["']?(?:[\w./-]*\/)?(?:pgbackrest|wal-[eg]|barman-(?:cloud-)?wal-(?:archive|restore)|wsrep_sst_\w+)(?: [^;&|`$<>#\n]*)?$/,
  /^(?:"[^"\n]*sh(?:\.exe)?"|\S*sh(?:\.exe)?) -c (?:-- )?["']?(?:test ! -f (?:[\w./-]+|"[\w ./-]+") && )?(?:cp|rsync)(?: -[\w-]+){0,4} "?(?:[\w./-]*\/)?pg_wal\/[0-9A-F]{8}[\w.]*"? (?:[\w./-]+|"[\w ./-]+")["']?$/,
  /^(?:[\w.:\\]*\\)?cmd(?:\.exe)? \/c "?copy "?(?:[\w.:\\/ -]*[\\/])?pg_wal[\\/][0-9A-F]{8}[\w.]*"? (?:[\w.:\\/-]+|"[\w.:\\/ -]+")"?$/i,
];
const COMMAND_READ = 2000; // characters of a command line the exclusion and the program name read
const WRAPPER_RE =
  /^(?:[^\s"']*[\\/])?(?:(?:ba|da|z|k|a)?sh|cmd|powershell|pwsh)(?:\.exe)?["']?\s+(?:(?:--|[-/]\w+)\s+)*/i;
const WRAPPER_LAYERS = 4;
// A quoted path to a program: its folder may hold spaces (`"C:\Program Files\x\tool.exe" -a`).
const QUOTED_PROGRAM_RE = /^[\s(]*["'][^"']*[\\/]([^"'\\/\s]+\.(?:exe|com|bat|cmd))["']/i;
const PLAIN_PROGRAM_RE = /^[a-z0-9_][a-z0-9_.-]{0,39}$/;

const NETCAT_TEST_RE = /\bnc(?:at)?(?:\.exe)?\s(?:[^|;&]*\s)?-\w*z/i;
const POWERSHELL_TEST_RE = /\bTest-NetConnection\b|\bNet\.Sockets\.TcpClient\b/i;
const SOCKET_FILE_RE = /[<>]\s*["']?\/dev\/(?:tcp|udp)\//i; // `echo >/dev/tcp/host/port`
const SCANNER_RE =
  /(?:^|\bxargs\s(?:[^;]*\s)?)(?:[^\s"']*[\\/])?(?:nmap|masscan|zmap|rustscan|fscan|naabu)(?:\.exe)?\s+(?:-|\d)/i;
const COMMAND_SPLIT_RE = /[;&|\n]+|\b(?:do|then|else)\b/;
const RUN_BY_RE = /^(?:sudo|nohup|time|timeout(?:\s+-\S+)*\s+[\d.]+[smh]?)\s+/i;
// Programs that print or look for text: a scanner's name behind one of them was not run.
const TEXT_PROGRAM_RE = /^(?:echo|printf|write-(?:host|output)|which|type|man|e?grep|findstr|cat|ls|dir)\b/i;
const LOOP_RE = /\bfor\b|\bforeach\b|\bxargs\b|\bseq\b/i;

type ServerKind = "web" | "database" | "container";
type ScanSign = "none" | "port-test" | "scan";

interface Command {
  time: number;
  runs: readonly number[]; // inside containers, each run in this minute; elsewhere the first one
  command: string; // a digest: enough to tell commands apart, and small
  program: string;
  scan: ScanSign;
  shell: boolean; // started as a shell, so the database rule grades it on its own
  index: number;
}

interface Server {
  host: string;
  name: string;
  kind: ServerKind;
  commands: Map<string, Command>; // by command and minute
  starts: Map<string, number>; // containers created on this node, by id
}

interface Burst {
  key: string;
  server: Server;
  members: Command[];
}

export interface ServerCommandBurstMeta {
  source?: string; // stamped on the row's `sources`; unset, the import names its own
  importer: string; // canonical.producer.importer
  heldPerServer?: number;
}

type CommandRow = Pick<
  SiemEvent,
  "timestamp" | "endTimestamp" | "asset" | "parentName" | "processName" | "commandLine"
>;

export interface ServerCommandBurst {
  /** Look at one mapped row; `index` is its record's position in the source. */
  note(row: MappedEvent, index: number): void;
  /** The summary rows, earliest first, bounded by BURST_ROWS_MAX for servers, the same for containers, plus two notes. */
  rows(): MappedEvent[];
  /** Tells a single database-server command that a reported burst covers, past its first few. */
  repeats(): (event: CommandRow) => boolean;
}

const baseName = (path: string): string => (path.split(/[\\/]/).pop() ?? "").toLowerCase();

function serverKind(name: string): ServerKind | null {
  if (isContainerRuntime(name)) return "container";
  if (WEB_SERVER_RE.test(name)) return "web";
  return DATABASE_RE.test(name) ? "database" : null;
}

const oneSpaced = (commandLine: string): string => commandLine.trim().replace(/\s+/g, " ");

/** True for the shells a database server opens for its own log archiving and replication. */
export function isServerMaintenance(commandLine: string): boolean {
  const command = oneSpaced(commandLine);
  return command.length <= COMMAND_READ && MAINTENANCE_RES.some((re) => re.test(command));
}

/** A command line without its `sh -c` / `cmd /c` layers, from the first program on. */
function unwrapped(command: string): string {
  let rest = command.slice(0, COMMAND_READ);
  for (let i = 0; i < WRAPPER_LAYERS; i += 1) {
    const unquoted = rest.replace(QUOTED_PROGRAM_RE, "$1").replace(/^[\s"'(]+/, "");
    const inner = unquoted.replace(WRAPPER_RE, "");
    rest = inner;
    if (inner === unquoted) break;
  }
  return rest;
}

/** The program a command line really runs, behind any `sh -c` / `cmd /c` layers. */
const programOf = (command: string): string =>
  baseName(/^[^\s;&|"')]+/.exec(unwrapped(command))?.[0] ?? "").replace(/\.exe$/, "");

/** What one part of a command line says about scanning. */
function partSign(part: string): ScanSign {
  const run = unwrapped(part.trim()).replace(RUN_BY_RE, "");
  if (SOCKET_FILE_RE.test(run)) return "port-test";
  if (TEXT_PROGRAM_RE.test(run)) return "none";
  if (SCANNER_RE.test(run)) return "scan";
  return NETCAT_TEST_RE.test(run) || POWERSHELL_TEST_RE.test(run) ? "port-test" : "none";
}

/** A scanner or a loop of port tests, one port test, or nothing. */
function scanSign(line: string): ScanSign {
  const command = line.slice(0, COMMAND_READ);
  const signs = unwrapped(command).split(COMMAND_SPLIT_RE).map(partSign);
  if (signs.includes("scan")) return "scan";
  if (!signs.includes("port-test")) return "none";
  return LOOP_RE.test(command) ? "scan" : "port-test";
}

/** Different commands of the burst that test network ports, or 0 when there is too little to call it scanning. */
function scanCommands(members: readonly Command[]): number {
  const signs = new Map(members.filter((m) => m.scan !== "none").map((m) => [m.command, m.scan]));
  return signs.size >= SCAN_COMMANDS || [...signs.values()].includes("scan") ? signs.size : 0;
}

const digestOf = (line: string): string => createHash("sha256").update(line).digest("base64").slice(0, 22);
const serverKey = (host: string, name: string): string => `${host.toLowerCase()}|${name}`;

const countsChild = (kind: ServerKind, child: string): boolean =>
  kind === "container" ? !isRuntimeOwnChild(child) : COUNTED_CHILD_RE.test(child);

/** The members of every window that qualifies, joined into sessions. `commands` is in time order. */
function sessions(commands: readonly Command[]): Command[][] {
  const lines = new Map<string, number>();
  const programs = new Map<string, number>();
  const bump = (m: Map<string, number>, key: string, by: 1 | -1): void => {
    const n = (m.get(key) ?? 0) + by;
    if (n > 0) m.set(key, n);
    else m.delete(key);
  };
  const spans: Array<{ from: number; to: number }> = [];
  let from = 0;
  commands.forEach((c, to) => {
    bump(lines, c.command, 1);
    bump(programs, c.program, 1);
    for (; c.time - commands[from].time > BURST_WINDOW_MS; from += 1) {
      bump(lines, commands[from].command, -1);
      bump(programs, commands[from].program, -1);
    }
    if (lines.size < BURST_COMMANDS || programs.size < BURST_PROGRAMS) return;
    const last = spans.at(-1);
    if (last && commands[from].time - commands[last.to].time <= BURST_JOIN_MS) last.to = to;
    else spans.push({ from, to });
  });
  return spans.map((s) => commands.slice(s.from, s.to + 1));
}

/** The sessions of one server, from the commands that can count for its kind. */
function serverSessions(server: Server): Command[][] {
  const all = [...server.commands.values()];
  const counted = server.kind === "container" ? typedCommands(all, server.starts.values()) : all;
  const inOrder = [...counted].sort((a, b) => a.time - b.time || a.command.localeCompare(b.command));
  return sessions(inOrder);
}

/** The programs, most used first, as whole names within `room` characters; the rest are counted. */
function programList(members: readonly Command[], room: number): string {
  const counts = new Map<string, number>();
  for (const m of members) counts.set(m.program, (counts.get(m.program) ?? 0) + 1);
  const names = [...counts].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).map(([name]) => name);
  // A program name is attacker-chosen text, so only a plain one is printed.
  const plain = names.filter((n) => PLAIN_PROGRAM_RE.test(n)).slice(0, PROGRAMS_SHOWN);
  const list = (shown: number): string => {
    const more = names.length - shown;
    return [...plain.slice(0, shown), ...(more > 0 ? [`${more} more`] : [])].join(", ");
  };
  let shown = plain.length;
  while (shown > 0 && list(shown).length > room) shown -= 1;
  return list(shown);
}

function burstRow({ server, members }: Burst, meta: ServerCommandBurstMeta): MappedEvent {
  const start = new Date(members[0].time).toISOString();
  const end = new Date(members[members.length - 1].time).toISOString();
  const distinct = new Set(members.map((m) => m.command)).size;
  // A database server needs no shell to do its work, and people rarely work inside containers by hand;
  // a web application sometimes runs commands itself.
  const severity: Severity = server.kind === "web" ? "Medium" : "High";
  const where =
    server.kind === "container" ? "inside containers" : `under ${server.kind} server ${server.name}`;
  // The host is a log field, so it may hold anything: shown on one line, without tag brackets, bounded.
  const host = boundedTextTo(showToken(server.host), HOST_SHOWN_MAX);
  const scans = scanCommands(members);
  const lead =
    `Command burst: ${distinct} different commands started ${where}` +
    `${host ? ` on ${host}` : ""} between ${start} and ${end} ` +
    (scans ? `[scanning: ${scans} command${scans === 1 ? "" : "s"} test network ports] ` : "");
  const programs = programList(members, DESCRIPTION_MAX - lead.length - "[programs: ]".length);
  return {
    timestamp: start,
    description: boundedTextTo(`${lead}[programs: ${programs}]`, DESCRIPTION_MAX),
    severity,
    mitre: ["T1059", ...(server.kind === "container" ? ["T1609"] : []), ...(scans ? ["T1046"] : [])],
    // No processName / parentName: this row is a count, not a process, and the per-row rules that read
    // those fields already graded the commands themselves.
    ...(server.host ? { asset: server.host } : {}),
    aggKey: boundedAggKey(`server-command-burst|${server.host}|${server.name}|${start}`.toLowerCase()),
    ...(meta.source ? { sources: [meta.source] } : {}),
    canonical: createCanonicalEvent({
      event: { category: "process", type: "server-command-burst", outcome: "pattern" },
      target: { kind: "host", name: server.host },
      time: { observed: start, normalized: start },
      evidence: {
        rawRecords: members
          .slice(0, LOCATORS_MAX)
          .map((m) => ({ source: meta.importer, locator: `record:${m.index}` })),
      },
      producer: {
        importer: meta.importer,
        parserVersion: "1",
        mappingVersion: "server-command-burst-v1",
        ruleVersions: ["server-command-burst-v1"],
      },
    }),
  };
}

function overflowRow(count: number, shown: number, meta: ServerCommandBurstMeta): MappedEvent {
  return {
    timestamp: "",
    description: `Command burst: ${count} further burst${count === 1 ? "" : "s"} in this import beyond the ${shown} reported, not shown`,
    severity: "Medium",
    mitre: [],
    aggKey: `server-command-burst|omitted|${count}`,
    ...(meta.source ? { sources: [meta.source] } : {}),
  };
}

/** A flood past the holding limits is said, never silent: a burst among those commands is not reported. */
function uncheckedRow(count: number, meta: ServerCommandBurstMeta): MappedEvent {
  return {
    timestamp: "",
    description:
      `Command burst check: ${count} command${count === 1 ? " was" : "s were"} not checked for bursts, ` +
      `because this import holds too many different commands under one server`,
    severity: "Low",
    mitre: [],
    aggKey: `server-command-burst|unchecked|${count}`,
    ...(meta.source ? { sources: [meta.source] } : {}),
  };
}

export function createServerCommandBurst(meta: ServerCommandBurstMeta): ServerCommandBurst {
  const servers = new Map<string, Server>();
  const heldPerServer = meta.heldPerServer ?? BURST_HELD_PER_SERVER;
  const held = { servers: 0, containers: 0 };
  let unchecked = 0;
  let sorted: Burst[] | undefined; // built once, when the import has no more rows
  const serverOf = (host: string, name: string, kind: ServerKind): Server => {
    const key = serverKey(host, name);
    const server = servers.get(key) ?? { host, name, kind, commands: new Map(), starts: new Map() };
    servers.set(key, server);
    return server;
  };
  const found = (): Burst[] => {
    sorted ??= [...servers.entries()]
      .flatMap(([key, server]) => serverSessions(server).map((members) => ({ key, server, members })))
      .sort((a, b) => a.members[0].time - b.members[0].time || a.key.localeCompare(b.key));
    return sorted;
  };
  // Containers have their own bound, so a busy node never pushes out a web or database server's burst.
  const reported = (): Burst[] => {
    const of = (containers: boolean): Burst[] =>
      found()
        .filter((b) => (b.server.kind === "container") === containers)
        .slice(0, BURST_ROWS_MAX);
    const shown = new Set([...of(false), ...of(true)]);
    return found().filter((b) => shown.has(b));
  };
  return {
    note(row, index) {
      sorted = undefined;
      if (!row.parentName || !row.processName || !row.commandLine) return;
      const child = baseName(row.processName);
      const time = Date.parse(row.timestamp);
      const host = row.asset ?? "";
      const container = createdContainer(child, row.commandLine);
      if (container && Number.isFinite(time)) {
        const { starts } = serverOf(host, CONTAINERS, "container");
        if (starts.size < heldPerServer) starts.set(container, time);
        return;
      }
      const parent = baseName(row.parentName);
      const kind = serverKind(parent);
      if (!kind || !countsChild(kind, child)) return;
      if (!Number.isFinite(time) || isServerMaintenance(row.commandLine)) return;
      const line = oneSpaced(row.commandLine);
      const command = digestOf(line);
      const pool = kind === "container" ? "containers" : "servers";
      const server = serverOf(host, kind === "container" ? CONTAINERS : parent, kind);
      const slot = `${command}|${Math.floor(time / REPEAT_MS)}`;
      const same = server.commands.get(slot);
      if (same) {
        // The earliest of the repeats, whatever order the export lists them in.
        const runs = kind === "container" && same.runs.length < RUNS_KEPT ? [...same.runs, time] : same.runs;
        const first = time < same.time ? { time, index } : {};
        if (runs !== same.runs || time < same.time) server.commands.set(slot, { ...same, ...first, runs });
        return;
      }
      if (server.commands.size >= heldPerServer || held[pool] >= BURST_HELD_MAX) {
        unchecked += 1;
        return;
      }
      held[pool] += 1;
      server.commands.set(slot, {
        time,
        runs: [time],
        command,
        program: programOf(line),
        scan: scanSign(line),
        shell: SHELL_CHILD_RE.test(child),
        index,
      });
    },
    rows() {
      const shown = reported();
      const more = found().length - shown.length;
      return [
        ...shown.map((b) => burstRow(b, meta)),
        ...(more ? [overflowRow(more, shown.length, meta)] : []),
        ...(unchecked ? [uncheckedRow(unchecked, meta)] : []),
      ];
    },
    repeats() {
      const covered = new Map<string, Array<{ start: number; end: number; repeats: ReadonlySet<string> }>>();
      for (const { key, server, members } of reported()) {
        if (server.kind !== "database") continue;
        const shells = [...new Set(members.filter((m) => m.shell).map((m) => m.command))];
        const repeats = new Set(shells.slice(BURST_KEPT));
        const span = { start: members[0].time, end: members[members.length - 1].time, repeats };
        covered.set(key, [...(covered.get(key) ?? []), span]);
      }
      return (event) => {
        if (!covered.size || !event.parentName || !event.processName || !event.commandLine) return false;
        const spans = covered.get(serverKey(event.asset ?? "", baseName(event.parentName)));
        if (!spans || !SHELL_CHILD_RE.test(baseName(event.processName))) return false;
        const from = Date.parse(event.timestamp);
        const to = event.endTimestamp ? Date.parse(event.endTimestamp) : from;
        const span = spans.find((x) => from >= x.start && to <= x.end);
        return !!span && span.repeats.has(digestOf(oneSpaced(event.commandLine)));
      };
    },
  };
}

const isMarked = (row: { message?: string }): boolean => !!row.message?.startsWith(REPEAT_NOTE);
const withNote = (message: string | undefined): string =>
  message ? `${REPEAT_NOTE}\n${message}` : REPEAT_NOTE;

/**
 * The mapped rows with the repeats marked, for an import that holds them all: done before the row
 * limit, so repeats are graded Low there too and never push out another server's Medium event.
 */
export function markRepeats(rows: readonly MappedEvent[], burst: ServerCommandBurst): MappedEvent[] {
  const isRepeat = burst.repeats();
  return rows.map((r) => (isRepeat(r) ? { ...r, message: withNote(r.message) } : r));
}

/**
 * A repeat found after the row limit, by an import that reads its rows one at a time. The import's
 * rules raised the row before the burst was known: it goes back to its own grade and is graded again
 * with the note on it, so any other rule that matches the command still raises it.
 */
function asRepeat(event: SiemEvent): SiemEvent {
  const { taggerRaisedFrom, ...own } = event;
  const noted: SiemEvent = {
    ...own,
    severity: taggerRaisedFrom ?? event.severity,
    message: withNote(event.message),
  };
  const again = currentImportPreGrader()?.gradeOne({ ...noted, mitre: noted.mitreTechniques, aggKey: "" });
  return again?.taggerRaisedFrom
    ? { ...noted, severity: again.severity, taggerRaisedFrom: again.taggerRaisedFrom }
    : noted;
}

/**
 * The import's events with their burst rows: the repeats a burst row covers are marked, and the burst
 * rows come last, under their own bound, so they never push out an event of the source.
 */
export function withBursts(
  events: readonly SiemEvent[],
  burst: ServerCommandBurst,
  opts: { aggregate?: boolean; minSeverity?: Severity },
): SiemEvent[] {
  const rows = burst.rows();
  if (!rows.length) return [...events];
  const isRepeat = burst.repeats();
  const summary = aggregateEvents(rows, {
    aggregate: opts.aggregate,
    minSeverity: opts.minSeverity,
    maxEvents: 2 * BURST_ROWS_MAX + 2,
  }).events;
  return [...events.map((e) => (!isMarked(e) && isRepeat(e) ? asRepeat(e) : e)), ...summary];
}
