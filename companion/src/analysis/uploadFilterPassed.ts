// An upload filter that let a server file through (#4158): one client whose script uploads the
// application rejected three or more times, and then, within an hour, an upload the application itself
// recorded as accepted, whose REAL name is a type the web server runs or reads as configuration. The
// rejected rows are marked by uploadProbeBurst.ts; this adds one summary row per client and hour, which
// says that the filter was beaten. The accepted upload's own row keeps its grade.
//
// The client is normally a forwarded-for address, which the client can write. It is named in the text
// only: never as the row's source address and never as edge-observed.

import { isIP } from "node:net";
import { aggregateEvents } from "./eventAggregate.js";
import { boundedAggKey, boundedTextTo } from "./aggKey.js";
import { createCanonicalEvent } from "./canonicalEvent.js";
import { breakHashRuns, showToken } from "./recordIdentity.js";
import type { MappedEvent, SiemEvent } from "./siemImport.js";
import type { Severity } from "./stateTypes.js";
import { isExecutableUpload, REJECTED_RE, storedFileName, uploadRecord } from "./uploadProbeBurst.js";

export { isUploadProbe, markUploadProbes } from "./uploadProbeBurst.js"; // one import line for siemImport.ts, which has no spare line

type Row = Record<string, unknown>;

/** Rejected script uploads from one client, and how long before the accepted one they still count. */
export const PASSED_MIN_REJECTED = 3;
export const PASSED_WINDOW_MS = 60 * 60_000;
/** The client can be a forged address, so one attacker can look like many: bound the rows. */
export const PASSED_ROWS_MAX = 64;

const HOUR_MS = 60 * 60_000;
const FILES_LISTED = 200; // in the details
const NAMES_SHOWN = 8; // in the description, as far as they fit in NAMES_ROOM
const NAMES_ROOM = 80;
const NAME_SHOWN_MAX = 40;
const NAME_LISTED_MAX = 260;
const FORGED_CLIENT_MAX = 30; // forwarded-for text that is no address: too short to push the names out of a prompt
const HOST_SHOWN_MAX = 100;
const LOCATORS_MAX = 50;
const DESCRIPTION_MAX = 600;
const DECODE_PASSES = 2;

// The application's own word that it kept the file. Not "success", "ok" or a status code: those can
// speak of the HTTP request alone.
const ACCEPTED_RE = /^(?:accepted|accept|allowed|allow|saved|stored)$/i;
// Read from the LAST extension: `x.aspx.jpg` is stored as a picture, `x.aspx%00.jpg` is not.
const SERVER_TYPE_RE =
  /\.(?:aspx?|ashx|asmx|asax|ascx|asa|cer|cdx|cshtml|vbhtml|svc|soap|rem|php\d?|phtml|phar|jspx?|jspf|cfm|cfc|cgi|pl|py|rb|shtml?|stm)$/;
const CONFIG_NAME_RE = /^(?:web\.config|\.htaccess|\.user\.ini)$/;

function decodeOnce(text: string): string {
  try {
    return decodeURIComponent(text);
  } catch {
    // Not valid UTF-8 as a whole (a lone `%`, a Latin-1 byte): decode the escapes one by one.
    return text.replace(/%([0-9a-f]{2})/gi, (_, hex: string) => String.fromCharCode(parseInt(hex, 16)));
  }
}

/** The name the server ends up with: URL-decoded, cut at a null byte, then as Windows stores it. */
export function realUploadName(fileName: string): string {
  let name = fileName;
  for (let i = 0; i < DECODE_PASSES; i += 1) name = decodeOnce(name);
  return storedFileName(name.split("\0")[0].split(/[\\/]/).pop() ?? "");
}

/** True when the real name is one a web server runs or reads as configuration. */
export function isServerFile(fileName: string): boolean {
  const name = realUploadName(fileName).toLowerCase();
  return CONFIG_NAME_RE.test(name) || SERVER_TYPE_RE.test(name);
}

interface Accepted {
  client: string;
  file: string;
  time: number;
  index: number;
  asset: string;
}

interface Group {
  client: string;
  hour: number;
  rejected: number;
  files: Accepted[];
}

export interface UploadFilterPassed {
  /** Note one record and the row it was mapped to. */
  note(record: Row, row: MappedEvent, index: number): void;
  rows(): MappedEvent[];
}

const iso = (time: number): string => new Date(time).toISOString();
// A long name keeps its end, which holds the extension.
const tail = (text: string, max: number): string =>
  text.length <= max ? text : `…${text.slice(text.length - max + 1)}`;
const shown = (text: string): string => breakHashRuns(showToken(text));

const clientShown = (client: string): string =>
  isIP(client) ? client : boundedTextTo(shown(client), FORGED_CLIENT_MAX);

/** The first real names, cut by whole names, with the number left out. */
function namesShown(files: readonly Accepted[]): string {
  const counts = new Map<string, number>();
  for (const f of files) {
    const name = realUploadName(f.file);
    counts.set(name, (counts.get(name) ?? 0) + 1);
  }
  const names = [...counts].map(([name, n]) => {
    const text = tail(shown(name), NAME_SHOWN_MAX);
    return n > 1 ? `${text} (${n} times)` : text;
  });
  const list = (n: number): string =>
    [...names.slice(0, n), ...(names.length > n ? [`${names.length - n} more`] : [])].join(", ");
  let n = Math.min(names.length, NAMES_SHOWN);
  while (n > 1 && list(n).length > NAMES_ROOM) n -= 1;
  return list(n);
}

/** Every accepted file with its time, and the name as it was sent when that differs. */
function fileList(files: readonly Accepted[]): string {
  const lineOf = (f: Accepted): string => {
    const real = realUploadName(f.file);
    const sent = real === f.file ? "" : ` (sent as ${tail(shown(f.file), NAME_LISTED_MAX)})`;
    return `${iso(f.time).slice(0, 19).replace("T", " ")} ${tail(shown(real), NAME_LISTED_MAX)}${sent}`;
  };
  const more = files.length - FILES_LISTED;
  return [
    "Accepted server script or configuration files, each with its time (UTC):",
    ...files.slice(0, FILES_LISTED).map(lineOf),
    ...(more > 0 ? [`${more} more file${more === 1 ? "" : "s"} not listed`] : []),
  ].join("\n");
}

function passedRow({ client, hour, rejected, files }: Group): MappedEvent {
  const start = iso(files[0].time);
  const end = iso(files[files.length - 1].time);
  const asset = files.every((f) => f.asset === files[0].asset) ? files[0].asset : "";
  // The names come before the host and the times: an AI prompt keeps about the first 200 characters.
  const description =
    `Upload filter passed: ${clientShown(client)} had ${files.length} server ` +
    `script or configuration file${files.length === 1 ? "" : "s"} accepted after ${rejected} rejected ` +
    `script uploads [files: ${namesShown(files)}] ` +
    (asset ? `on ${boundedTextTo(shown(asset), HOST_SHOWN_MAX)} ` : "") +
    (start === end ? `at ${start}` : `between ${start} and ${end}`);
  return {
    timestamp: start,
    description: boundedTextTo(description, DESCRIPTION_MAX),
    severity: "Medium",
    mitre: ["T1505.003"],
    message: fileList(files),
    ...(asset ? { asset } : {}),
    aggKey: boundedAggKey(`upload-filter-passed|${client}|${hour}`),
    canonical: createCanonicalEvent({
      event: { category: "network", type: "upload-filter-passed", outcome: "pattern" },
      time: { observed: start, normalized: start },
      evidence: {
        rawRecords: files
          .slice(0, LOCATORS_MAX)
          .map((f) => ({ source: "upload-log", locator: `record:${f.index}` })),
      },
      producer: {
        importer: "upload-log",
        parserVersion: "1",
        mappingVersion: "upload-filter-passed-v1",
        ruleVersions: ["upload-filter-passed-v1"],
      },
    }),
  };
}

function omittedRow(count: number): MappedEvent {
  return {
    timestamp: "",
    description:
      `Upload filter passed: ${count} further row${count === 1 ? "" : "s"} in this import, not shown ` +
      `beyond the ${PASSED_ROWS_MAX} reported`,
    severity: "Medium",
    mitre: [],
    aggKey: `upload-filter-passed|omitted|${count}`,
  };
}

/** How many of the sorted `times` are at or before `limit`. */
function countUpTo(times: readonly number[], limit: number): number {
  let lo = 0;
  let hi = times.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (times[mid] <= limit) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

/** The accepted files that follow enough rejections, one group per client and clock hour (UTC). */
function groupsOf(accepted: readonly Accepted[], rejected: ReadonlyMap<string, readonly number[]>): Group[] {
  const sorted = new Map([...rejected].map(([client, times]) => [client, [...times].sort((a, b) => a - b)]));
  const groups = new Map<string, Group>();
  for (const a of [...accepted].sort((x, y) => x.time - y.time || x.index - y.index)) {
    const times = sorted.get(a.client) ?? [];
    const before = countUpTo(times, a.time) - countUpTo(times, a.time - PASSED_WINDOW_MS - 1);
    if (before < PASSED_MIN_REJECTED) continue;
    const hour = Math.floor(a.time / HOUR_MS);
    const key = `${hour}|${a.client}`;
    const group = groups.get(key);
    if (group) group.files.push(a);
    else groups.set(key, { client: a.client, hour, rejected: before, files: [a] });
  }
  return [...groups.values()];
}

export function createUploadFilterPassed(): UploadFilterPassed {
  const rejected = new Map<string, number[]>();
  const accepted: Accepted[] = [];
  return {
    note(record, row, index) {
      if (row.canonical) return; // a Windows record is never an application's upload log
      const upload = uploadRecord(record);
      const time = Date.parse(row.timestamp);
      if (!upload || !Number.isFinite(time)) return;
      const { client, file } = upload;
      if (REJECTED_RE.test(upload.decision)) {
        if (!isExecutableUpload(file)) return;
        const times = rejected.get(client);
        if (times) times.push(time);
        else rejected.set(client, [time]);
      } else if (ACCEPTED_RE.test(upload.decision) && isServerFile(file)) {
        accepted.push({ client, file, time, index, asset: row.asset ?? "" });
      }
    },
    rows() {
      const groups = groupsOf(accepted, rejected);
      const more = groups.length - PASSED_ROWS_MAX;
      return [...groups.slice(0, PASSED_ROWS_MAX).map(passedRow), ...(more > 0 ? [omittedRow(more)] : [])];
    },
  };
}

interface RowOptions {
  aggregate?: boolean;
  minSeverity?: Severity;
}

/** The import's events with the summary rows last, under their own bound: none pushes out a source row. */
export function withUploadsPassed(
  events: readonly SiemEvent[],
  uploads: UploadFilterPassed,
  opts: RowOptions,
): SiemEvent[] {
  const rows = uploads.rows();
  if (!rows.length) return [...events];
  const summary = aggregateEvents(rows, {
    aggregate: opts.aggregate,
    minSeverity: opts.minSeverity,
    maxEvents: PASSED_ROWS_MAX + 1,
  }).events;
  return [...events, ...summary];
}

/** The same for an import that holds every record: `rows[i]` was mapped from `records[i]`. */
export function addUploadsPassed(
  events: readonly SiemEvent[],
  records: readonly Row[],
  rows: readonly MappedEvent[],
  opts: RowOptions,
): SiemEvent[] {
  const uploads = createUploadFilterPassed();
  records.forEach((record, i) => rows[i] && uploads.note(record, rows[i], i));
  return withUploadsPassed(events, uploads, opts);
}
