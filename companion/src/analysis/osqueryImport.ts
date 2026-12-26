// Deterministic importer for **osquery** scheduled-query result logs — endpoint telemetry; no AI
// call. Sourced from the Anthropic-Cybersecurity-Skills `deploying-osquery-for-endpoint-monitoring`
// (Apache-2.0) result-log format; consumed as evidence, NOT re-implemented as a detection engine.
//
// osqueryd writes its scheduled-query results as JSON-lines, in two shapes:
//   • differential — one row per line: `{ name, hostIdentifier, unixTime, columns:{…}, action }`
//     (`action` = "added" | "removed").
//   • snapshot     — a full result set per line: `{ name, hostIdentifier, unixTime,
//     snapshot:[{…},…], action:"snapshot" }`.
// A result row carries no maliciousness verdict, so severity is **Info by default** (like the ECAR /
// auditd raw-telemetry importers) with a CONSERVATIVE bump only when a row's command line matches
// the shared tradecraft grader (process_events / process rows carry `cmdline`). Each row's structured
// columns become IOCs (path/hash → file/hash, remote address → ip, cmdline → scraped indicators) and
// the query's own `unixTime` is the event time. A shell history row is a line somebody typed: it is
// graded like a history file and uses its own time when the shell kept one (#4242). An audit event row
// and a sign-in row use their own time too, and a remote shell is High in every command row (#4262).
// Tagged osquery.

import { boundedAggKey, boundedDescription, cutFed } from "./aggKey.js";
import { heredocFollower } from "./anonSecretHeredoc.js";
import { foldRunNumbers } from "./auditCommandRules.js";
import { withLoggedSecret } from "./loggedSecrets.js";
import { epochToIso, isHistoryTimeLine, shellHistoryGrade, typedCommand } from "./bashHistoryImport.js";
import { isRemoteShell } from "./linuxPayload.js";
import type { LabelAddress } from "./canonicalLabelAddresses.js";
import type { Severity } from "./stateTypes.js";
import {
  extractRecords,
  aggregateEvents,
  cleanIp,
  addIoc,
  baseName,
  worst,
  str,
  isObject,
  getCI,
  oneLine,
  normalizeTime,
  textIocs,
  isSuspiciousCmd,
  parsePid,
  type MappedEvent,
  type SiemEvent,
  type SiemIoc,
  maxEventsDefault,
} from "./siemImport.js";
import { tradecraftSignal } from "./tradecraftRules.js";
import { reconTechniques } from "./reconTechniques.js";
import type { ImportDebugRecorder } from "./importDebug.js";

type Row = Record<string, unknown>;

export interface OsqueryImportOptions {
  aggregate?: boolean;
  minSeverity?: Severity;
  maxEvents?: number;
  maxIocs?: number;
  /** This attempt's import debug recorder (#1736): decisions and counts only, never row content. */
  debug?: ImportDebugRecorder;
}

export interface OsqueryParseResult {
  events: SiemEvent[];
  iocs: SiemIoc[];
  total: number;
  kept: number;
  dropped: number;
  groups: number;
  format: string; // "osquery" | "empty"
}

// Cap how many rows a single snapshot line expands to, so a full-table snapshot (thousands of rows)
// can't blow up the timeline before aggregation/caps run.
const MAX_SNAPSHOT_ROWS = 500;

// Salient column keys rendered into the description (first present wins order), plus the keys that
// carry a command line to grade / an indicator to extract.
const CMD_KEYS = ["cmdline", "command_line", "cmd", "arguments"];
const PATH_KEYS = ["path", "target_path", "binary_path", "exe", "executable", "source"];
const HASH_KEYS = ["sha256", "sha1", "md5"];
const IP_KEYS = ["remote_address", "address", "destination", "remote_ip", "src_ip", "dst_ip"];
// What a socket column means (#4029). A bare `address` is this host's own on many tables, so it is left out.
const FAR_END_KEYS = ["remote_address", "remote_ip", "destination", "dst_ip"];
const NEAR_END_KEYS = ["src_ip"];
const SUMMARY_KEYS = [
  "name",
  "path",
  "cmdline",
  "command_line",
  "command",
  "remote_address",
  "address",
  "username",
  "user",
  "uid",
  "pid",
  "port",
  "key",
  "value",
];
// A sign-in row is told apart by who, on which terminal and from where.
const SIGN_IN_KEYS = ["username", "user", "tty", "host", "pid"];

// `onKey` hears which key supplied the time (#1736) — the key name, never the value.
function timeOf(rec: Row, onKey?: (key: string) => void): string {
  const unix = Number(getCI(rec, "unixTime"));
  if (Number.isFinite(unix) && unix > 0) {
    onKey?.("unixTime");
    return new Date(unix * 1000).toISOString();
  }
  const cal = str(getCI(rec, "calendarTime")).trim();
  if (cal) {
    const d = new Date(cal); // "Tue Aug 1 12:00:00 2024 UTC"
    if (!Number.isNaN(d.getTime())) {
      onKey?.("calendarTime");
      return d.toISOString();
    }
  }
  onKey?.("time");
  return normalizeTime(str(getCI(rec, "time")));
}

function firstCol(cols: Row, keys: string[]): string {
  for (const k of keys) {
    const v = str(getCI(cols, k)).trim();
    if (v && v !== "-") return v;
  }
  return "";
}

// Longest column value a row shows whole. A longer one shows 120 characters, `#` and a 16-character digest.
const SHOWN_MAX = 137;

const RUN_NUMBER_KEYS = new Set(["path", "cmdline", "command_line", "command"]);

/** A shown column's value without the numbers that change on each run. Call it before lower-casing. */
function foldColumn(key: string, value: string): string {
  if (key === "pid") return value.replace(/\b\d{3,}\b/g, "#");
  return RUN_NUMBER_KEYS.has(key) ? foldRunNumbers(value) : value;
}

// A row's own `time`: an epoch, or 0 when a shell kept none.
const EPOCH_RE = /^(?:0|\d{9,13})$/;

/** True for a row whose `command` was typed. The columns decide: the operator chooses the query name. */
function isTypedLine(cols: Row): boolean {
  if (firstCol(cols, CMD_KEYS) || !firstCol(cols, ["command"])) return false;
  return firstCol(cols, ["history_file"]) !== "" || EPOCH_RE.test(firstCol(cols, ["time"]));
}

type Documents = Map<string, ReturnType<typeof heredocFollower>>;

/**
 * The label of a typed line that a here-document gives to chpasswd, or "" (#4290). Rows are read in the
 * order of the export; each computer, query, action, history file and account is followed apart. A
 * snapshot row carries the time of its run, so that one run does not continue into the next.
 */
function historyInput(documents: Documents, origin: readonly string[], cols: Row): string {
  // First, so that an ordinary row of a large export costs one look at one column.
  if (!documents.size && !str(getCI(cols, "command")).includes("chpasswd")) return "";
  if (!isTypedLine(cols)) return "";
  const command = typedCommand(oneLine(firstCol(cols, ["command"])));
  if (isHistoryTimeLine(command)) return "";
  const key = [...origin, ...["history_file", "uid", "username"].map((k) => firstCol(cols, [k]))].join("\n");
  const follow = documents.get(key) ?? heredocFollower();
  documents.set(key, follow);
  return follow(command);
}

// The two checks below ask whether a column is there, not what it holds: a logout entry has no name,
// and one query must not split its rows between two clocks.
const hasColumn = (cols: Row, keys: string[]): boolean => keys.some((k) => getCI(cols, k) !== undefined);

/** A row of an audit event table (process_events, socket_events, user_events, process_file_events). */
function isAuditEvent(cols: Row): boolean {
  return hasColumn(cols, ["time"]) && hasColumn(cols, ["auid", "uptime"]);
}

/** A row of `last` or `logged_in_users`. Joined with a command line, `time` is not the process start. */
function isSignIn(cols: Row): boolean {
  return (
    hasColumn(cols, ["time"]) &&
    hasColumn(cols, ["tty"]) &&
    hasColumn(cols, ["username", "user"]) &&
    !hasColumn(cols, CMD_KEYS)
  );
}

/** The row's own time, else the query time. A removed row says when the entry left the table. */
function ownTime(cols: Row, action: string, queryTime: string): string {
  const time = firstCol(cols, ["time"]);
  if (action === "removed" || time === "0" || !EPOCH_RE.test(time)) return queryTime;
  const own = epochToIso(time);
  return !own || Date.parse(own) > Date.parse(queryTime) ? queryTime : own;
}

/**
 * A labelled command stands last, because the AI mask hides it up to " @ " and the account must stay. It
 * takes the room the row has left, so that a password line is shown whole and needs no second copy (#4290).
 */
function showLabelled(parts: string[], command: string, room: number): void {
  const at = parts.findIndex((p) => p.startsWith("command="));
  if (at < 0) return;
  const [part] = parts.splice(at, 1);
  const label = part.slice(0, part.length - boundedDescription(command, SHOWN_MAX).length);
  const others = [...parts, label].join(", ").length + " — ".length;
  parts.push(`${label}${boundedDescription(command, Math.max(SHOWN_MAX, room - others))}`);
}

/**
 * The full command, only when the row cannot show it: on a short row it would change the identity of rows
 * already stored. A labelled copy keeps its label, which the AI mask needs (#4290).
 */
function storedCommand(cmd: string, inputOf: string, description: string): Partial<MappedEvent> {
  const line = oneLine(cmd);
  const shown = inputOf ? description.includes(`${inputOf}${line}`) : line.length <= SHOWN_MAX;
  return shown ? {} : { commandLine: `${inputOf}${cmd}` };
}

// Map ONE result row (a `columns` object or one element of a `snapshot`) to a forensic event.
function mapRow(
  name: string,
  host: string,
  action: string,
  ts: string,
  cols: Row,
  sink: Map<string, SiemIoc>,
  inputOf: string,
): MappedEvent {
  const path = firstCol(cols, PATH_KEYS);
  const recorded = firstCol(cols, CMD_KEYS);
  // Shell history, crontab and container tables name the column `command` (#4221). It is a typed line, so
  // its first word (`cd`, `NAME=value`) is not a program.
  const cmd = recorded || firstCol(cols, ["command"]);
  const image = path || baseName(recorded.split(/\s+/)[0] || "");
  const typed = isTypedLine(cols);
  const signIn = isSignIn(cols);

  let severity: Severity = "Info";
  const mitre: string[] = [];
  // Conservative tradecraft grading on a command-line column (process_events / process rows).
  if (cmd) {
    const susp = isSuspiciousCmd(image, cmd);
    if (susp === "strong") {
      severity = worst(severity, "High");
      if (!mitre.includes("T1003")) mitre.push("T1003");
    } else if (susp === "weak") severity = worst(severity, "Medium");
    const tc = tradecraftSignal(image, cmd);
    if (tc) {
      severity = worst(severity, tc.weight === "strong" ? "High" : "Medium");
      for (const t of tc.mitre) if (!mitre.includes(t)) mitre.push(t);
    }
    for (const t of reconTechniques(image, cmd)) if (!mitre.includes(t)) mitre.push(t);
    // Typed lines only: on process, crontab and container rows these rules raise the system's own jobs.
    if (typed) {
      const grade = shellHistoryGrade(cmd);
      severity = worst(severity, grade.severity);
      for (const t of grade.mitre) if (!mitre.includes(t)) mitre.push(t);
    }
    if (isRemoteShell(cmd)) {
      severity = worst(severity, "High");
      for (const t of ["T1059.004", "T1071"]) if (!mitre.includes(t)) mitre.push(t);
    }
    textIocs(cmd, sink);
  }

  // IOCs from structured columns.
  for (const hk of HASH_KEYS) {
    const h = str(getCI(cols, hk)).trim();
    if (/^[a-f0-9]{32,64}$/i.test(h)) {
      addIoc(sink, "hash", h.toLowerCase());
      break;
    }
  }
  if (path && /[\\/]/.test(path)) addIoc(sink, "file", path.slice(0, 300));
  const procName = baseName(image) || undefined;
  if (procName) addIoc(sink, "process", procName);
  const ip = cleanIp(firstCol(cols, IP_KEYS));
  if (ip) addIoc(sink, "ip", ip);
  const farEnd = cleanIp(firstCol(cols, FAR_END_KEYS));
  const nearEnd = cleanIp(firstCol(cols, NEAR_END_KEYS));
  const labelAddresses: LabelAddress[] = [
    ...(farEnd ? [{ address: farEnd, role: "destination" as const }] : []),
    ...(nearEnd ? [{ address: nearEnd, role: "source" as const }] : []),
  ];
  const pid = parsePid(str(getCI(cols, "pid")));

  // Compact description: the query name + action + a few salient columns.
  const parts: string[] = [];
  // Another machine, address, account or port is another row; only numbers that change on each run are
  // ignored (#4194). The whole value is compared, and the shown text of a long one ends in its digest:
  // correlation joins two rows of one time and host that read the same (#4216).
  const keyParts: string[] = [];
  for (const k of signIn ? SIGN_IN_KEYS : SUMMARY_KEYS) {
    const v = str(getCI(cols, k)).trim();
    if (v && v !== "-") {
      const whole = oneLine(v);
      // The label stands outside the cut of the command (#4290).
      parts.push(`${k}=${k === "command" ? inputOf : ""}${boundedDescription(whole, SHOWN_MAX)}`);
      keyParts.push(`${k}=${foldColumn(k, whole)}`);
    }
    if (parts.length >= 5) break;
  }
  const head = `osquery ${name}${action ? ` [${action}]` : ""}`;
  const tail = host ? ` @ ${host}` : "";
  if (inputOf) showLabelled(parts, oneLine(cmd), 600 + inputOf.length - head.length - tail.length);
  let description = head;
  if (parts.length) description += ` — ${parts.join(", ")}`;
  description = cutFed(description + tail, 600 + inputOf.length);

  const row: MappedEvent = {
    timestamp: typed || signIn || isAuditEvent(cols) ? ownTime(cols, action, ts) : ts,
    description,
    severity,
    mitre,
    aggKey: boundedAggKey(["osquery", host, name, action, ...keyParts].join("|").toLowerCase()),
    sources: ["osquery"],
    ...(labelAddresses.length ? { labelAddresses } : {}),
    ...(host ? { asset: host } : {}),
    ...(path && /[\\/]/.test(path) ? { path } : {}),
    ...(procName ? { processName: procName } : {}),
    ...storedCommand(cmd, inputOf, description),
    ...(pid !== undefined ? { pid } : {}),
  };
  return withLoggedSecret(row, cmd); // a secret in the command (#4263)
}

export function parseOsqueryLog(text: string, opts: OsqueryImportOptions = {}): OsqueryParseResult {
  const maxIocs = opts.maxIocs ?? 5000;
  const { records } = extractRecords(text);
  const total = records.length;
  if (total === 0) {
    return { events: [], iocs: [], total: 0, kept: 0, dropped: 0, groups: 0, format: "empty" };
  }

  const iocSink = new Map<string, SiemIoc>();
  const mapped: MappedEvent[] = [];
  const documents: Documents = new Map();
  for (const rec of records) {
    const name = str(getCI(rec, "name"));
    const columns = getCI(rec, "columns");
    const snapshot = getCI(rec, "snapshot");
    if (!name || (!isObject(columns) && !Array.isArray(snapshot))) {
      opts.debug?.skipped("missing_required_field");
      continue;
    }

    const hostId = str(getCI(rec, "hostIdentifier"));
    const host = hostId || str(getCI(rec, "host_identifier"));
    if (host) opts.debug?.field("host", hostId ? "hostIdentifier" : "host_identifier");
    else opts.debug?.observed("missing_host");
    const action = str(getCI(rec, "action"));
    const ts = timeOf(rec, (k) => opts.debug?.field("timestamp", k));

    if (isObject(columns)) {
      const origin = [host, name, action, action === "snapshot" ? ts : ""];
      const inputOf = historyInput(documents, origin, columns);
      mapped.push(mapRow(name, host, action, ts, columns, iocSink, inputOf));
    } else if (Array.isArray(snapshot)) {
      let n = 0;
      let seen = 0;
      const inSnapshot: Documents = new Map(); // each snapshot starts its histories again
      for (const row of snapshot) {
        seen++;
        if (!isObject(row)) {
          opts.debug?.skipped("not_an_object");
          continue;
        }
        const inputOf = historyInput(inSnapshot, [], row);
        mapped.push(mapRow(name, host, action || "snapshot", ts, row, iocSink, inputOf));
        if (++n >= MAX_SNAPSHOT_ROWS) break;
      }
      // Rows past the per-snapshot bound are never read (#1736).
      if (seen < snapshot.length) opts.debug?.skipped("over_snapshot_cap", snapshot.length - seen);
    }
  }
  if (mapped.length === 0) {
    return { events: [], iocs: [], total, kept: 0, dropped: total, groups: 0, format: "empty" };
  }

  const { events, groups } = aggregateEvents(mapped, {
    aggregate: opts.aggregate,
    minSeverity: opts.minSeverity,
    maxEvents: opts.maxEvents ?? maxEventsDefault(),
  });

  const represented = events.reduce((n, e) => n + (e.count ?? 1), 0);
  return {
    events,
    iocs: [...iocSink.values()].slice(0, maxIocs),
    total,
    kept: events.length,
    dropped: Math.max(0, total - represented),
    groups,
    format: "osquery",
  };
}
