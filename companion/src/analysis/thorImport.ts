// Deterministic importer for THOR (Nextron) scanner results in JSON-Lines format
// (`thor --jsonfile`). Each line is one finding/event with stable fields: `time`,
// `hostname`, `level` (Alert|Warning|Notice|Info), `module`, `message`, `score`, plus
// finding-specific fields (process/file/hashes/rule reasons). We map findings straight
// to forensic events + IOCs WITHOUT an AI call — the schema is rich and stable.
//
// THOR emits a lot of scan-lifecycle/info chatter (the first ~hundred lines are module
// init/startup). By default we drop those: `level: "Info"` and the lifecycle modules
// below. Only scored findings (Alert/Warning/Notice from real scan modules) survive.

import { SEVERITY_RANK, type Severity } from "./stateTypes.js";
import { maxEventsDefault } from "./siemImport.js";
import { keepFirst } from "./importOverCapScope.js";
import { currentImportPreGrader, type RowPreGrader } from "./importPreGradeScope.js";
import { isDetectionToolLocation } from "./veloDetectionNoise.js";
import { compareTimes, earliestTime, latestTime } from "./timeOrder.js";
import { createDecisionTally, type ImportDebugRecorder } from "./rowDecisionDebug.js";
import {
  contentMismatch,
  isCollectorOwnedSubject,
  THOR_LIFECYCLE_MODULES as LIFECYCLE_MODULES,
} from "./thorRowMap.js";
import { hostNames } from "./importHosts.js";
import { fieldText } from "./siemFieldPick.js";

// THOR level → our severity.
const LEVEL_SEVERITY: Record<string, Severity> = {
  Alert: "Critical",
  Warning: "High",
  Notice: "Medium",
  Info: "Info",
  Error: "Info", // the scanner failing, not a detection (#2884)
};

// THOR level ordering (higher = more severe) for the minLevel floor.
export type ThorLevel = "Alert" | "Warning" | "Notice";
const LEVEL_RANK: Record<string, number> = { Alert: 3, Warning: 2, Notice: 1, Info: 0 };
const levelRank = (level: string): number => LEVEL_RANK[level] ?? 1;

export interface ThorImportOptions {
  // Drop `level: "Info"` rows (scan progress / informational). Default true.
  dropInfo?: boolean;
  // Drop lifecycle/app-status modules (Init, Startup, Control, ThorDB, Report). Default true.
  dropLifecycleModules?: boolean;
  // Minimum THOR level to import. "Notice" keeps Alert+Warning+Notice (default), "Warning"
  // drops Notice, "Alert" keeps only Alerts. Independent of dropInfo (Info is below Notice).
  minLevel?: ThorLevel;
  // Safety cap on emitted events. Default 2000 (overridable via DFIR_MAX_EVENTS).
  maxEvents?: number;
  debug?: ImportDebugRecorder; // this attempt's decision recorder (#1736)
}

// A delta-shaped forensic event (matches deltaSchema.forensicEvents), produced deterministically.
export interface ThorEvent {
  id: string; // assigned by the caller's idPrefix; left as a stable local key here
  timestamp: string;
  description: string;
  severity: Severity;
  mitreTechniques: string[];
  count?: number; // when identical findings were collapsed
  endTimestamp?: string;
  sha256?: string; // correlation keys — let the same artifact match across tools
  md5?: string;
  path?: string;
  asset?: string; // the scanned host this finding came from
  sources?: string[];
  processName?: string; // for parent→child chain validation (ProcessCheck rows)
  parentName?: string;
  timeBasis?: "scan"; // `timestamp` is the THOR scan time, not the artifact's own time (#2684)
  taggerRaisedFrom?: Severity; // the import-time pre-grade raised it from this grade (#3746)
  origin?: "collector"; // the collector's own tooling: the settle tagger keeps it at Info (#3754)
}

export interface ThorIoc {
  type: "ip" | "domain" | "hash" | "file" | "process" | "url" | "sid" | "other";
  value: string;
}

export interface ThorParseResult {
  events: ThorEvent[];
  iocs: ThorIoc[];
  total: number; // total JSON lines parsed
  kept: number; // findings kept after filtering
  dropped: number; // rows dropped (info / lifecycle / unparseable)
  hostname: string; // best-effort scanned host
  hosts?: string[]; // every host name read, when more than one (#4374)
}

type Row = Record<string, unknown>;

function firstStr(row: Row, keys: string[]): string {
  for (const k of keys) {
    const v = fieldText(row[k]).trim();
    if (v) return v;
  }
  return "";
}

// The artifact's own incident time when available (process create, file mtime…),
// falling back to the THOR scan time. Never the current time.
//
// A file inside an archive has no `created` of its own, only the archive entry's `modified` — the
// time the file had where the archive was built. Mimikatz's 2013 build time came through that way and
// dated the hit nine years before the intrusion (#1603). `archive_created` is the containing
// archive's own creation time on the scanned host, so it outranks the member's inherited `modified`.
const TIME_KEYS = ["created", "archive_created", "modified", "log_modified", "log_created", "time"];
function pickTimestamp(row: Row): string {
  return firstStr(row, TIME_KEYS);
}
// The key pickTimestamp read (#1736), for the import debug record. Key names only.
function timestampKey(row: Row): string {
  return TIME_KEYS.find((k) => fieldText(row[k]).trim()) ?? "";
}
// The scan-time key (#2684): a row dated by it says when THOR looked, not when anything happened, so
// a coverage gap that closes on it is the wait before the collection, not a hole in the logs.
const SCAN_TIME_KEY = "time";

// The last time a finding's copies give, kept apart by what the time means: when something happened, or
// only when THOR looked (a scan time, or text that is not a time).
interface LastTimes {
  happened?: string;
  seen?: string;
}
function noteLast(last: LastTimes, timestamp: string, scanTime: boolean): LastTimes {
  const happened = !scanTime && !Number.isNaN(Date.parse(timestamp));
  return happened
    ? { ...last, happened: latestTime([last.happened, timestamp]) }
    : { ...last, seen: latestTime([last.seen, timestamp]) };
}

// Widen a repeated finding's span by one more copy's time. THOR mixes UTC times, local offsets and trimmed
// fractions, so times are ordered by the moment they name, never as text (#4116).
function foldTime(event: ThorEvent, last: LastTimes, timestamp: string, scanTime: boolean): void {
  if (!timestamp) return;
  const kept = event.timestamp;
  const start = earliestTime([kept, timestamp]) ?? timestamp;
  const sameMoment = kept !== "" && compareTimes(kept, timestamp) === 0;
  event.timestamp = start;
  // One dated copy names a moment, not a span. A scan time never extends a finding an artifact dates: the
  // gap pass reads the end as the edge of recorded activity, so it would hide a silence.
  if (kept) event.endTimestamp = last.happened ?? last.seen;
  if (sameMoment) {
    // Artifact evidence at the kept time wins in either input order; it is never re-marked.
    if (!scanTime) delete event.timeBasis;
  } else if (start === timestamp) {
    // The flag describes the timestamp that is kept, so it follows the copy that set it.
    if (scanTime) event.timeBasis = "scan";
    else delete event.timeBasis;
  }
}

// Pull MITRE technique ids out of THOR tag/class fields (e.g. "ATTACK.T1059").
function pickTechniques(row: Row): string[] {
  const blob = [row.tags_1, row.tags_2, row.sigclass_1, row.sigclass_2, row.ref_1, row.ref_2]
    .map(fieldText)
    .join(" ");
  const ids = new Set<string>();
  for (const m of blob.matchAll(/\bT\d{4}(?:\.\d{3})?\b/gi)) ids.add(m[0].toUpperCase());
  return [...ids];
}

// Build a concise, self-describing event description from a THOR finding row.
function describe(row: Row): string {
  const level = fieldText(row.level) || "Finding";
  const module = fieldText(row.module) || "THOR";
  const message = fieldText(row.message) || "THOR finding";
  const subject = firstStr(row, [
    "process_name",
    "image_file",
    "file",
    "filename",
    "path",
    "entry",
    "command",
  ]);
  const owner = firstStr(row, ["owner", "user", "image_owner"]);
  const reasons = [fieldText(row.reason_1), fieldText(row.reason_2)].filter(Boolean).join("; ");
  const rule = firstStr(row, ["rulename_1", "matched_1", "ref_1"]);

  let d = `THOR ${level} [${module}]: ${message}`;
  if (subject) d += ` — ${subject.replace(/\r?\n/g, " ").trim()}`;
  if (owner) d += ` (owner: ${owner})`;
  const why = reasons || rule;
  if (why) d += ` | ${why.replace(/\r?\n/g, " ").trim()}`;
  return d.slice(0, 600);
}

const HASH_KEYS = [
  "sha256",
  "image_sha256",
  "archive_sha256",
  "sha1",
  "image_sha1",
  "md5",
  "image_md5",
  "sha256_1",
  "sha256_2",
  "md5_1",
  "sha1_1",
];
const FILE_KEYS = ["file", "image_file", "filepath", "path", "image_path", "archive_file"];

function collectIocs(row: Row, sink: Map<string, ThorIoc>): void {
  const add = (type: ThorIoc["type"], value: string) => {
    const v = value.trim();
    if (v && !sink.has(`${type}:${v.toLowerCase()}`))
      sink.set(`${type}:${v.toLowerCase()}`, { type, value: v });
  };
  for (const k of HASH_KEYS) {
    const v = fieldText(row[k]).trim();
    if (/^[a-f0-9]{32,64}$/i.test(v)) add("hash", v);
  }
  for (const k of FILE_KEYS) {
    const v = fieldText(row[k]).trim();
    if (v) add("file", v);
  }
  const proc = fieldText(row.process_name).trim();
  if (proc) add("process", proc);
  for (const k of ["ip", "rip"]) {
    const v = fieldText(row[k]).trim();
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(v)) add("ip", v);
  }
}

/** One merged finding, graded by the import's tagger rules (#3746) — a new object when raised. */
function preGradeThor(e: ThorEvent, sig: string, grader: RowPreGrader): ThorEvent {
  const { mitreTechniques, id: _id, count: _count, endTimestamp: _end, timeBasis: _basis, ...fields } = e;
  const graded = grader.gradeOne({ ...fields, mitre: mitreTechniques, aggKey: sig });
  if (graded.severity === e.severity) return e;
  return {
    ...e,
    severity: graded.severity,
    mitreTechniques: graded.mitre,
    ...(graded.taggerRaisedFrom ? { taggerRaisedFrom: graded.taggerRaisedFrom } : {}),
  };
}

// Parse a THOR JSON-Lines report into forensic events + IOCs, dropping scan noise.
export function parseThorReport(jsonText: string, opts: ThorImportOptions = {}): ThorParseResult {
  const dropInfo = opts.dropInfo ?? true;
  const dropLifecycle = opts.dropLifecycleModules ?? true;
  const maxEvents = opts.maxEvents ?? maxEventsDefault();

  const lines = jsonText
    .split(/\r\n|\r|\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  let total = 0;
  let dropped = 0;
  let hostname = "";
  const hosts = new Set<string>(); // every row's host, the filtered ones too (#4374)
  const iocSink = new Map<string, ThorIoc>();
  // Dedup identical findings (same module/message/subject/rule), accumulating a count.
  const bySig = new Map<string, ThorEvent>();
  const lastTimes = new Map<string, LastTimes>();
  const order: string[] = [];
  // Signatures with a copy demoted as the collector's own tooling: no tagger rule may lift them (#3746).
  const selfScan = new Set<string>();
  // Per signature: is EVERY merged copy's subject the collector's own tooling (#3754)?
  const collectorOwned = new Map<string, boolean>();
  const tally = opts.debug ? createDecisionTally() : undefined;

  // A line holding a non-empty JSON array of findings (e.g. a /push body's `events` array, sent as
  // one line) is its findings, one per element; every other line is one value.
  const values: unknown[] = [];
  for (const line of lines) {
    try {
      const parsed: unknown = JSON.parse(line);
      if (Array.isArray(parsed) && parsed.length > 0) values.push(...parsed);
      else values.push(parsed);
    } catch {
      dropped++;
      tally?.skipped.add("unparseable_json");
    }
  }

  for (const parsed of values) {
    // #2062: a THOR finding is a JSON object. `null` used to throw and abort the whole file, and
    // arrays/scalars/`{}` became phantom "THOR finding" events — drop them like unparseable lines.
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      dropped++;
      tally?.skipped.add("not_an_object");
      continue;
    }
    if (Object.keys(parsed).length === 0) {
      dropped++;
      tally?.skipped.add("empty_row");
      continue;
    }
    const row = parsed as Row;
    total++;
    if (!hostname) hostname = fieldText(row.hostname);
    hosts.add(fieldText(row.hostname).trim());

    const level = fieldText(row.level);
    const module = fieldText(row.module);
    if (dropInfo && level === "Info") {
      dropped++;
      tally?.skipped.add("info_level");
      continue;
    }
    if (opts.minLevel && levelRank(level) < LEVEL_RANK[opts.minLevel]) {
      dropped++;
      tally?.skipped.add("below_min_level");
      continue;
    }
    if (dropLifecycle && LIFECYCLE_MODULES.has(module)) {
      dropped++;
      tally?.skipped.add("lifecycle_module");
      continue;
    }

    let severity = LEVEL_SEVERITY[level] ?? "Medium";
    const timestamp = pickTimestamp(row);
    const scanTime = timestampKey(row) === SCAN_TIME_KEY;
    // Content vs name (#1966): graded before the self-scan demote below, so that demote still wins.
    const mismatch = contentMismatch(row, severity);
    if (mismatch) severity = mismatch.severity;
    const description = mismatch
      ? `${describe(row).slice(0, 599 - mismatch.note.length)} ${mismatch.note}`
      : describe(row);
    const sha256 =
      firstStr(row, ["sha256", "image_sha256", "archive_sha256", "sha256_1"]).toLowerCase() || undefined;
    const md5 = firstStr(row, ["md5", "image_md5", "archive_md5", "md5_1"]).toLowerCase() || undefined;
    const path = (
      firstStr(row, ["file", "image_file", "image_path", "filepath", "path"]) || undefined
    )?.trim();
    const host = fieldText(row.hostname).trim() || hostname;
    const sig = [
      host, // two machines with the same finding stay two rows
      module,
      fieldText(row.message),
      firstStr(row, ["process_name", "image_file", "file", "entry"]),
      firstStr(row, ["rulename_1", "matched_1", "reason_1"]),
    ]
      .join("|")
      .toLowerCase();

    // ProcessCheck rows carry the process + parent (a path) — capture both as basenames
    // so parent→child chain validation (RockyRaccoon) can run on the event.
    const baseName = (s: string): string => s.trim().split(/[\\/]/).pop() || s.trim();
    const processName = firstStr(row, ["process_name", "image_name"])
      ? baseName(firstStr(row, ["process_name", "image_name"]))
      : undefined;
    const parentName = firstStr(row, ["parent"]) ? baseName(firstStr(row, ["parent"])) : undefined;

    // Self-scan protection. THOR scans the whole disk, so it flags the DFIR collector itself
    // (`Velociraptor.exe` → "Malicious process, YARA rule PSAttack_EXE"), the rule trees and
    // EVTX-ATTACK sample corpus the collector unpacked into its Tools dir, and a cached copy of the
    // simulation repo — all as Critical/High. None is the intrusion. Demote to Info when the FLAGGED
    // artifact's own path or process is a detection-tooling LOCATION (never a bare filename — see
    // isDetectionToolLocation). Reuses the same predicate the Velociraptor YARA path uses.
    const flaggedLoc =
      firstStr(row, ["process_name", "image_name", "image_path", "image_file", "file", "path"]) ||
      (path ?? "");
    if (severity !== "Info" && (isDetectionToolLocation(flaggedLoc) || isDetectionToolLocation(path ?? ""))) {
      severity = "Info";
      selfScan.add(sig);
      tally?.observed.add("detection_tool_location");
    }

    const owned = isCollectorOwnedSubject(row, (r, k) => r[k]); // THOR's own lower-case keys, read exactly
    collectorOwned.set(sig, (collectorOwned.get(sig) ?? true) && owned);

    if (tally) {
      const timeKey = timestampKey(row);
      if (timeKey) tally.fields.add("timestamp", timeKey);
      else tally.observed.add("empty_timestamp");
      if (fieldText(row.hostname).trim()) tally.fields.add("host", "hostname");
      else tally.observed.add(host ? "host_from_earlier_row" : "missing_host");
    }

    const last = noteLast(lastTimes.get(sig) ?? {}, timestamp, scanTime);
    lastTimes.set(sig, last);
    const existing = bySig.get(sig);
    if (existing) {
      existing.count = (existing.count ?? 1) + 1;
      foldTime(existing, last, timestamp, scanTime);
      if (!existing.asset && host) existing.asset = host;
      // The level is not in the signature, so the same finding can repeat at a higher grade: the
      // merged event takes the most severe copy's grade and its description (which names the level).
      if (SEVERITY_RANK[severity] < SEVERITY_RANK[existing.severity]) {
        existing.severity = severity;
        existing.description = description;
      }
      tally?.omitted.add("aggregated");
    } else {
      bySig.set(sig, {
        id: "",
        timestamp,
        description,
        severity,
        mitreTechniques: pickTechniques(row),
        ...(sha256 && /^[a-f0-9]{64}$/.test(sha256) ? { sha256 } : {}),
        ...(md5 && /^[a-f0-9]{32}$/.test(md5) ? { md5 } : {}),
        ...(path ? { path } : {}),
        ...(host ? { asset: host } : {}),
        ...(processName ? { processName } : {}),
        ...(parentName ? { parentName } : {}),
        ...(scanTime ? { timeBasis: "scan" as const } : {}),
        sources: ["THOR"],
      });
      order.push(sig);
    }
    collectIocs(row, iocSink);
  }

  // The tagger's severity rules, BEFORE the cap below (#3746): THOR cuts with its own cap, so the
  // shared aggregator's import pre-grade (#3727) never sees these rows. A self-scan row is held.
  const preGrader = currentImportPreGrader();
  const events = order.map((s) => {
    const e = bySig.get(s)!;
    const held = e.severity === "Info" && selfScan.has(s); // still graded as the collector's own tooling
    // The collector's own tooling on every copy: the mark the settle tagger honours (#3754).
    if (e.severity === "Info" && collectorOwned.get(s)) return { ...e, origin: "collector" as const };
    return preGrader && !held ? preGradeThor(e, s, preGrader) : e;
  });
  // Most-severe first, then keep input order; cap for safety.
  events.sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity]);
  const capped = keepFirst(events, maxEvents);
  tally?.omitted.add("over_event_cap", events.length - capped.length);
  tally?.flush(opts.debug);

  return {
    events: capped,
    iocs: [...iocSink.values()],
    total,
    kept: capped.length,
    dropped,
    hostname,
    ...hostNames(hosts),
  };
}
