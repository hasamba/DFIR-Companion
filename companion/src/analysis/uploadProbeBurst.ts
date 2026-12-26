// Upload-filter probing (#3827): a web application's own upload log rejecting script and executable
// files — `.aspx`, `.asp`, a double extension like `.aspx.jpg` — several times from one client within
// a minute. That is someone working out what the filter lets through before planting a web shell.
// One rejected upload is a user picking the wrong file; a burst of executable names is not.
//
// The log is an application's own table (a Log Analytics custom log, a JSON export), so it reaches the
// generic SIEM mapping with no importer of its own. The check reads the record's fields by shape, not
// by table name: a rejection decision, an uploaded file name, the client, and the word "upload"
// somewhere in the record. The client is the first X-Forwarded-For address when the record has one —
// behind a gateway the client IP column names the gateway — with any port dropped.

import type { MappedEvent } from "./siemImport.js";
import type { HeldDnsIocs } from "./siemDnsConnJoin.js";
import { boundedAggKey } from "./aggKey.js";
import { mergeRowIocs, type SiemIoc } from "./iocSink.js";

type Row = Record<string, unknown>;

/** Rejected uploads from one client that make a burst, and the window they must fall in. */
export const UPLOAD_PROBE_MIN = 3;
export const UPLOAD_PROBE_WINDOW_MS = 60_000;

const REJECT_WORD_RE = /\b(?:rejected|reject|blocked|block|denied|deny|refused|disallowed|quarantined)\b/i;
export const REJECTED_RE = /^(?:rejected|reject|blocked|block|denied|deny|refused|disallowed|quarantined)$/i;
const DECISION_KEY_RE = /^(?:decision|result|outcome|verdict|status|action|upload_?status)$/i;
const FILE_KEY_RE =
  /^(?:file_?name|uploaded_?file(?:_?name)?|original_?(?:file_?)?name|upload_?(?:file_?)?name|file)$/i;
const XFF_KEY_RE = /^(?:xff|x_?forwarded_?for|forwarded_?for)$/i;
const CLIENT_KEY_RE = /^(?:client_?ip|c_?ip|src_?ip|source_?ip|remote_?(?:addr|ip)|ip)$/i;
const RAW_PAIR_RE = /\b(decision|result|status|verdict|file|xff|ip)=(?:"([^"]*)"|(\S+))/gi;

// Server-side script, configuration and executable types: what a web shell or a loader is named.
const EXECUTABLE_EXT = new Set(
  (
    "asp aspx ashx asmx asax ascx axd asa cer cdx config soap svc rem php php3 php4 php5 php7 phtml " +
    "phar pht phps jsp jspx jspf jsw cfm cfc pl cgi py rb sh shtml stm exe dll scr bat cmd com ps1 " +
    "psm1 vbs vbe jse wsf wsh hta war jar htaccess"
  ).split(" "),
);

const unquote = (v: string): string =>
  v
    .trim()
    .replace(/^["']|["']$/g, "")
    .trim();

/** The record's top-level string fields, plus key=value pairs from a raw log line in it. */
function fields(rec: Row): Array<[string, string]> {
  const out: Array<[string, string]> = [];
  for (const [k, v] of Object.entries(rec)) {
    if (typeof v !== "string") continue;
    out.push([k, v]);
    if (v.includes("="))
      for (const m of v.matchAll(RAW_PAIR_RE)) out.push([`raw:${m[1]}`, m[2] ?? m[3] ?? ""]);
  }
  return out;
}

const firstOf = (f: Array<[string, string]>, re: RegExp): string =>
  f.find(([k, v]) => re.test(k.replace(/^raw:/, "")) && unquote(v) && unquote(v) !== "-")?.[1] ?? "";

/** The first address of a forwarded-for list or a client column, without a port. */
function clientOf(raw: string): string {
  const first = unquote(raw).split(",")[0].trim();
  const v4 = /^(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?$/.exec(first);
  if (v4) return v4[1];
  return first.replace(/^\[([^\]]+)\](?::\d+)?$/, "$1").toLowerCase();
}

function withoutTrailingDots(name: string): string {
  let end = name.length;
  while (end > 0 && /[.\s]/.test(name[end - 1])) end -= 1;
  return name.slice(0, end);
}

/**
 * The file name as Windows stores it (#4179): no trailing dots or spaces, and no `::$DATA`, which names
 * the file itself. Any other stream suffix names something else, and a colon is legal on Linux: both stay.
 */
export function storedFileName(name: string): string {
  return withoutTrailingDots(withoutTrailingDots(name).replace(/::\$DATA$/i, ""));
}

/** True when any extension after the base name is a script or executable type. */
export function isExecutableUpload(fileName: string): boolean {
  const base = storedFileName(unquote(fileName).split(/[\\/]/).pop() ?? "");
  const parts = base.toLowerCase().split(".").slice(1);
  return parts.some((p) => EXECUTABLE_EXT.has(p));
}

export interface UploadRecord {
  decision: string;
  file: string;
  client: string;
}

/** One record of an application's own upload log, read by shape; null for anything else. */
export function uploadRecord(rec: Row): UploadRecord | null {
  // The cheap look first: most records of a large export never say "upload".
  const saysUpload = Object.entries(rec).some(
    ([k, v]) => /upload/i.test(k) || (typeof v === "string" && /upload/i.test(v)),
  );
  if (!saysUpload) return null;
  const f = fields(rec);
  const decision = unquote(firstOf(f, DECISION_KEY_RE));
  const file = unquote(firstOf(f, FILE_KEY_RE));
  const client = clientOf(firstOf(f, XFF_KEY_RE) || firstOf(f, CLIENT_KEY_RE));
  return decision && file && client ? { decision, file, client } : null;
}

interface Probe {
  index: number;
  time: number;
  client: string;
  file: string;
}

/** The record's rejected executable upload, or null. */
function probeOf(rec: Row, index: number, timestamp: string): Probe | null {
  // A cheap first look: most records of a large export carry no rejection word at all.
  if (!Object.values(rec).some((v) => typeof v === "string" && REJECT_WORD_RE.test(v))) return null;
  const f = fields(rec);
  if (!REJECTED_RE.test(unquote(firstOf(f, DECISION_KEY_RE)))) return null;
  const file = unquote(firstOf(f, FILE_KEY_RE));
  if (!file || !isExecutableUpload(file)) return null;
  if (!f.some(([k, v]) => /upload/i.test(k) || /upload/i.test(v))) return null;
  const client = clientOf(firstOf(f, XFF_KEY_RE) || firstOf(f, CLIENT_KEY_RE));
  const time = Date.parse(timestamp);
  return client && Number.isFinite(time) ? { index, time, client, file } : null;
}

/**
 * True for a rejected script upload: a burst may still give its row a new key, so its indicators wait
 * for that key (#4205). Never a DNS row, whose indicators the DNS join links itself.
 */
export function isUploadProbe(rec: Row, row: MappedEvent): boolean {
  return !row.canonical?.dns && probeOf(rec, 0, row.timestamp) !== null;
}

/** The import's indicators, and those of single rows that wait for the row's final key. */
export interface ProbeIocs {
  sink: Map<string, SiemIoc>;
  held: HeldDnsIocs;
}

/**
 * Link each probe's waiting indicators to the key its row has now, in a burst or not (#4205). They are
 * held under the row object from before the marking. Rewriting the old key in the sink would be wrong:
 * the row of another client can have the same one.
 */
function linkProbeIocs(
  probes: readonly Probe[],
  rows: readonly MappedEvent[],
  marked: readonly MappedEvent[],
  { sink, held }: ProbeIocs,
): void {
  for (const { index } of probes) {
    const row = rows[index];
    const rowSink = row.canonical?.dns ? undefined : held.get(row);
    if (!rowSink) continue;
    mergeRowIocs(sink, rowSink, marked[index].aggKey);
    held.delete(row);
  }
}

/**
 * For each of the sorted times, the most entries in any one window that holds it. Linear: an upload
 * fuzzer leaves many thousands of rejections in one minute (#4179).
 */
function largestWindows(times: readonly number[]): number[] {
  const sizes: number[] = []; // sizes[end]: the entries of the window that ends there
  for (let start = 0, end = 0; end < times.length; end += 1) {
    while (times[end] - times[start] > UPLOAD_PROBE_WINDOW_MS) start += 1;
    sizes.push(end - start + 1);
  }
  const largest: number[] = [];
  const queue: number[] = []; // window ends that can still be the largest, sizes falling from `head`
  let [head, next] = [0, 0];
  for (let i = 0; i < times.length; i += 1) {
    for (; next < times.length && times[next] - times[i] <= UPLOAD_PROBE_WINDOW_MS; next += 1) {
      while (queue.length > head && sizes[queue[queue.length - 1]] <= sizes[next]) queue.pop();
      queue.push(next);
    }
    while (queue[head] < i) head += 1;
    largest.push(sizes[queue[head]]);
  }
  return largest;
}

/** Every probe that sits in a window of UPLOAD_PROBE_MIN or more from its client. */
function burstMembers(probes: readonly Probe[]): Map<number, number> {
  const byClient = new Map<string, Probe[]>();
  for (const p of probes) {
    const list = byClient.get(p.client);
    if (list) list.push(p);
    else byClient.set(p.client, [p]);
  }
  const members = new Map<number, number>();
  for (const list of byClient.values()) {
    const sorted = [...list].sort((a, b) => a.time - b.time);
    largestWindows(sorted.map((p) => p.time)).forEach((size, i) => {
      if (size >= UPLOAD_PROBE_MIN) members.set(sorted[i].index, size);
    });
  }
  return members;
}

/** The rows with each burst graded and worded; a probe's `index` is its row's place in `rows`. */
function markBursts(probes: readonly Probe[], rows: readonly MappedEvent[]): MappedEvent[] {
  if (probes.length < UPLOAD_PROBE_MIN) return [...rows];
  const members = burstMembers(probes);
  const byIndex = new Map(probes.map((p) => [p.index, p]));
  return rows.map((row, i) => {
    const n = members.get(i);
    const p = byIndex.get(i);
    if (!n || !p) return row;
    const note = ` — upload filter probing: ${p.file} rejected, ${n} rejected script/executable uploads from ${p.client} within a minute`;
    return {
      ...row,
      severity: row.severity === "High" || row.severity === "Critical" ? row.severity : "Medium",
      mitre: [...new Set([...row.mitre, "T1505.003"])],
      description: `${row.description}${note}`.slice(0, 600),
      aggKey: boundedAggKey(`${row.aggKey}|upload-probe|${p.client}`),
    };
  });
}

/**
 * The rows of an upload-probing burst graded Medium and worded; every other row unchanged. `records`
 * and `rows` are aligned: rows[i] was mapped from records[i]. `iocs` links the indicators held for them.
 */
export function markUploadProbes(
  records: readonly Row[],
  rows: readonly MappedEvent[],
  iocs?: ProbeIocs,
): MappedEvent[] {
  const probes = records
    .map((rec, i) => (rows[i] ? probeOf(rec, i, rows[i].timestamp) : null))
    .filter((p): p is Probe => p !== null);
  const marked = markBursts(probes, rows);
  if (iocs) linkProbeIocs(probes, rows, marked, iocs);
  return marked;
}

/** A row with its record's place in the source. */
export interface OrderedRow {
  row: MappedEvent;
  ordinal: number;
}

export interface UploadProbeHold {
  /** True when the row is kept back until `drain`; the caller then adds it nowhere else. */
  offer(record: Row, row: MappedEvent, ordinal: number): boolean;
  /** The rows kept back, graded as `markUploadProbes` grades them, in source order, with their held
   * indicators linked. Empties the hold. */
  drain(iocs?: ProbeIocs): OrderedRow[];
}

/**
 * The same grading for an import that reads one record at a time (#4179). A burst is known only at the
 * end, so each rejected script upload waits. So does every later row with the same key: the first row of
 * a group gives it its text, and a later one must not get there first. No other row is kept.
 */
export function createUploadProbeHold(): UploadProbeHold {
  let held: OrderedRow[] = [];
  let probes: Probe[] = [];
  let keys = new Set<string>();
  return {
    offer(record, row, ordinal) {
      const probe = probeOf(record, held.length, row.timestamp);
      if (!probe && !keys.has(row.aggKey)) return false;
      if (probe) probes.push(probe);
      keys.add(row.aggKey);
      held.push({ row, ordinal });
      return true;
    },
    drain(iocs) {
      const ordinals = held.map((h) => h.ordinal);
      const rows = held.map((h) => h.row);
      const marked = markBursts(probes, rows);
      if (iocs) linkProbeIocs(probes, rows, marked, iocs);
      [held, probes, keys] = [[], [], new Set()];
      return marked.map((row, i) => ({ row, ordinal: ordinals[i] }));
    },
  };
}
