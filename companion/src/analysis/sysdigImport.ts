// Deterministic importer for the **sysdig / Falco** family — the runtime-syscall side of Linux
// (and container) visibility. The third Linux-host ingest path (closes #62, with auditd +
// journald); no AI call.
//
// A `.scap` capture is binary, so — like the binary `.msg` email case — the import pipeline (which
// is text-only) consumes the TEXTUAL exports of a capture:
//   • **Falco** alert JSON (`falco -o json_output.json` / `falcosidekick`): rule hits with a
//     `priority`, human `output`, `output_fields`, ATT&CK `tags`, and an ISO `time`. Per the
//     Companion's post-detection principle these are the DETECTIONS → timeline events, mapped
//     VERDICT-FIRST (priority → severity, tags → MITRE).
//   • **sysdig** event JSON (`sysdig -j` / `csysdig`): one object per captured syscall keyed by
//     dotted fields (`evt.num`, `evt.time`/`evt.datetime`/`evt.rawtime`, `proc.name`, `evt.type`,
//     `evt.dir`, `evt.info`). This is high-volume TELEMETRY with no verdict → Info evidence events
//     (aggregated + capped), with proc/file/network IOCs scraped from the fields.
//
// Both forms are routed per-record (a file may mix them), read at each event's OWN time, and tagged
// "Falco" / "sysdig" for cross-source correlation.

import type { Severity } from "./stateTypes.js";
import type { ImportDebugRecorder } from "./importDebug.js";
import type { AggregateProvenance } from "./eventAggregate.js";
import { canonicalJson } from "./cloudRecordIdentity.js";
import { gateMappedRecords, type LineRecordLedger } from "./lineRecordGate.js";
import { createLineIdentifier } from "./logRecordIdentity.js";
import { recordMappedAggregation } from "./siemImportDebug.js";
import { withLoggedSecret } from "./loggedSecrets.js";
import {
  extractRecords,
  aggregateEvents,
  cleanIp,
  addIoc,
  str,
  getCI,
  isObject,
  baseName,
  oneLine,
  normalizeTime,
  type MappedEvent,
  type SiemEvent,
  type SiemIoc,
  maxEventsDefault,
} from "./siemImport.js";
import { cutFed, boundedAggKey } from "./aggKey.js";
import { hostSummary, type ImportHosts } from "./importHosts.js";

type Row = Record<string, unknown>;

export interface SysdigImportOptions {
  aggregate?: boolean;
  minSeverity?: Severity;
  maxEvents?: number;
  maxIocs?: number;
  debug?: ImportDebugRecorder; // #1736 — this attempt's import debug recorder
}

export interface SysdigParseResult {
  events: SiemEvent[];
  iocs: SiemIoc[];
  total: number;
  kept: number;
  dropped: number;
  groups: number;
  alerts: number; // Falco rule hits seen
  format: string; // "falco" | "sysdig" | "mixed" | "empty"
  hostname: string;
  hosts?: string[]; // every host name read, when more than one (#4374)
}

const IPV4 = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const IPV4_G = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;
const HEX_HASH = /^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$/i;
const DOMAIN = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i;

// Falco priority (also the syslog severity words) → our Severity.
const FALCO_SEVERITY: Record<string, Severity> = {
  emergency: "Critical",
  alert: "Critical",
  critical: "Critical",
  error: "High",
  err: "High",
  warning: "Medium",
  warn: "Medium",
  notice: "Low",
  informational: "Info",
  info: "Info",
  debug: "Info",
};

function mitreFromTags(tags: unknown): string[] {
  const out = new Set<string>();
  const push = (s: string): void => {
    for (const m of s.matchAll(/\bt\d{4}(?:\.\d{3})?\b/gi)) out.add(m[0].toUpperCase());
  };
  if (Array.isArray(tags)) for (const t of tags) push(str(t));
  else if (tags != null) push(str(tags));
  return [...out];
}

// ───────────────────────────── Falco alert ─────────────────────────────

function isFalcoAlert(rec: Row): boolean {
  return (
    getCI(rec, "rule") != null &&
    getCI(rec, "priority") != null &&
    (getCI(rec, "output") != null || getCI(rec, "output_fields") != null)
  );
}

function addField(sink: Map<string, SiemIoc>, key: string, raw: unknown): void {
  const v = str(raw).trim();
  if (!v || v === "<NA>" || v === "(null)") return;
  const k = key.toLowerCase();
  if (/proc\.(?:name|aname)|^proc$/.test(k)) {
    addIoc(sink, "process", baseName(v));
    return;
  }
  if (/proc\.(?:exepath|exe)$/.test(k) && v.includes("/")) {
    addIoc(sink, "file", v.slice(0, 300));
    addIoc(sink, "process", baseName(v));
    return;
  }
  if (/proc\.cmdline$/.test(k)) {
    const bn = baseName(v.split(/\s+/)[0] ?? "");
    if (bn) addIoc(sink, "process", bn);
    return;
  }
  if (/(?:fd\.name|fd\.filename|fs\.path\.name|file)$/.test(k) && v.includes("/")) {
    addIoc(sink, "file", v.slice(0, 300));
    return;
  }
  if (/(?:fd\.[sc]?ip|^.*\.ip|connection)/.test(k)) {
    for (const m of v.matchAll(IPV4_G)) {
      const ip = cleanIp(m[0]);
      if (ip) addIoc(sink, "ip", ip);
    }
    return;
  }
  if (/(?:fd\.[sc]?_?domain|domain|dns)/.test(k) && DOMAIN.test(v) && !IPV4.test(v)) {
    addIoc(sink, "domain", v.toLowerCase());
    return;
  }
  if (/sha256|sha1|\bmd5\b/.test(k) && HEX_HASH.test(v)) addIoc(sink, "hash", v.toLowerCase());
}

function mapFalco(rec: Row, iocSink: Map<string, SiemIoc>): MappedEvent {
  const rule = str(getCI(rec, "rule")) || "Falco rule";
  const prio = str(getCI(rec, "priority")).trim().toLowerCase();
  const output = oneLine(str(getCI(rec, "output")));
  const host = str(getCI(rec, "hostname"));
  const severity = FALCO_SEVERITY[prio] ?? "Medium";
  const mitre = mitreFromTags(getCI(rec, "tags"));

  // Pull IOCs + a proc/file hint from output_fields, then scrape the rendered output for IPs.
  const fields = getCI(rec, "output_fields");
  let procName: string | undefined;
  let path: string | undefined;
  if (isObject(fields)) {
    for (const [k, v] of Object.entries(fields)) {
      addField(iocSink, k, v);
      const kl = k.toLowerCase();
      if (!procName && /proc\.name$/.test(kl)) procName = baseName(str(v));
      if (!path && /proc\.exepath$|^.*exe$/.test(kl) && str(v).includes("/")) path = str(v).slice(0, 300);
    }
  }
  for (const m of output.matchAll(IPV4_G)) {
    const ip = cleanIp(m[0]);
    if (ip) addIoc(iocSink, "ip", ip);
  }

  let description = `Falco: ${rule}`;
  if (output) description += ` — ${output}`;
  if (host) description += ` @ ${host}`;
  description = cutFed(description, 600);

  const row: MappedEvent = {
    timestamp: falcoTime(getCI(rec, "time")),
    description,
    severity,
    mitre,
    aggKey: boundedAggKey(`falco|${rule}|${procName ?? ""}`.toLowerCase()),
    sources: ["Falco"],
    ...(host ? { asset: host } : {}),
    ...(path ? { path } : {}),
    ...(procName ? { processName: procName } : {}),
  };
  return withLoggedSecret(row, output); // a secret in the rendered alert (#4263)
}

// Falco `time` is ISO with nanoseconds ("2024-06-01T00:00:00.123456789Z"); truncate to ms.
function falcoTime(v: unknown): string {
  const s = str(v).trim();
  if (!s) return "";
  return normalizeTime(s.replace(/(\.\d{3})\d+/, "$1"));
}

// ───────────────────────────── sysdig event ─────────────────────────────

function isSysdigEvent(rec: Row): boolean {
  return getCI(rec, "evt.type") != null || getCI(rec, "evt.num") != null || getCI(rec, "evt.rawtime") != null;
}

// sysdig `evt.datetime` ("2024-06-01 00:00:00.123456789") / `evt.rawtime` (ns epoch) → ISO ms.
function sysdigTime(rec: Row): string {
  const dt = str(getCI(rec, "evt.datetime")).trim();
  if (dt) return normalizeTime(dt.replace(/(\.\d{3})\d+/, "$1"));
  const raw = Number(getCI(rec, "evt.rawtime"));
  if (Number.isFinite(raw) && raw > 0) {
    const d = new Date(Math.floor(raw / 1e6)); // ns → ms
    return Number.isNaN(d.getTime()) ? "" : d.toISOString();
  }
  return normalizeTime(str(getCI(rec, "evt.time")));
}

function mapSysdigEvent(rec: Row, iocSink: Map<string, SiemIoc>): MappedEvent {
  const proc = str(getCI(rec, "proc.name")).trim();
  const etype = str(getCI(rec, "evt.type")).trim();
  const dir = str(getCI(rec, "evt.dir")).trim();
  const info = oneLine(str(getCI(rec, "evt.info") ?? getCI(rec, "evt.args")));
  const exe = str(getCI(rec, "proc.exepath") ?? getCI(rec, "proc.exe")).trim();
  const host = str(getCI(rec, "container.name") ?? getCI(rec, "evt.hostname"));
  const fdName = str(getCI(rec, "fd.name")).trim();

  if (proc) addIoc(iocSink, "process", baseName(proc));
  if (exe && exe.includes("/")) addIoc(iocSink, "file", exe.slice(0, 300));
  if (fdName && fdName.includes("/") && !fdName.startsWith("<"))
    addIoc(iocSink, "file", fdName.slice(0, 300));
  for (const m of `${info} ${fdName}`.matchAll(IPV4_G)) {
    const ip = cleanIp(m[0]);
    if (ip) addIoc(iocSink, "ip", ip);
  }

  let description = `sysdig: ${proc || "?"} ${dir} ${etype}`.trim();
  if (info) description += ` ${info}`;
  description = cutFed(description, 600);

  const procName = baseName(proc) || undefined;
  const row: MappedEvent = {
    timestamp: sysdigTime(rec),
    description,
    severity: "Info",
    mitre: [],
    aggKey: boundedAggKey(`sysdig|${baseName(proc)}|${dir}|${etype}`.toLowerCase()),
    sources: ["sysdig"],
    ...(exe && exe.includes("/") ? { path: exe } : {}),
    ...(procName ? { processName: procName } : {}),
    // Matches mapFalcoAlert above, which attaches the same value. Without it a sysdig-format
    // import produced events with no affected asset, so nothing correlated them to a host.
    ...(host ? { asset: host } : {}),
  };
  return withLoggedSecret(row, info); // a secret in the syscall's arguments (#4263)
}

// True when a record is a sysdig/Falco record (used by the file-type sniffer).
export function looksLikeSysdig(rec: Row): boolean {
  return isFalcoAlert(rec) || isSysdigEvent(rec);
}

// ───────────────────────────── top-level parse ─────────────────────────────

interface SysdigRecord {
  rec: Row;
  falco: boolean;
}

interface ReadSysdig {
  records: SysdigRecord[];
  total: number;
  alerts: number;
  host: ImportHosts;
  format: string;
}

// Route every record once. The alert count, the host and the format describe the WHOLE file, so a
// ledger skipping records an earlier export brought in does not change them.
function readSysdig(text: string, opts: SysdigImportOptions): ReadSysdig {
  const { records: raw } = extractRecords(text);
  const hostTally = new Map<string, number>();
  const tallyHost = (name: unknown): void => {
    const host = str(name).trim();
    if (host) hostTally.set(host, (hostTally.get(host) ?? 0) + 1);
  };
  const records: SysdigRecord[] = [];
  let ignored = 0;
  for (const rec of raw) {
    if (!isObject(rec)) ignored++;
    else if (isFalcoAlert(rec)) {
      records.push({ rec, falco: true });
      tallyHost(getCI(rec, "hostname"));
    } else if (isSysdigEvent(rec)) {
      records.push({ rec, falco: false });
      tallyHost(getCI(rec, "evt.hostname")); // the machine, never the container the event ran in
    } else ignored++; // anything else is ignored (not a sysdig/Falco record)
  }
  const alerts = records.filter((r) => r.falco).length;
  const sawSysdig = records.length > alerts;
  if (raw.length) {
    opts.debug?.skipped("not_sysdig_or_falco", ignored);
    opts.debug?.fallback("falco_mapper", alerts);
    opts.debug?.fallback("sysdig_mapper", records.length - alerts);
  }
  return {
    records,
    total: raw.length,
    alerts,
    host: hostSummary(hostTally),
    format: alerts && sawSysdig ? "mixed" : alerts ? "falco" : sawSysdig ? "sysdig" : "empty",
  };
}

const EMPTY_SYSDIG: SysdigParseResult = {
  events: [],
  iocs: [],
  total: 0,
  kept: 0,
  dropped: 0,
  groups: 0,
  alerts: 0,
  format: "empty",
  hostname: "",
};

function finishSysdig(
  read: ReadSysdig,
  mapped: MappedEvent[],
  iocSink: Map<string, SiemIoc>,
  opts: SysdigImportOptions,
  provenance?: AggregateProvenance,
): SysdigParseResult {
  const { events, groups } = aggregateEvents(mapped, {
    aggregate: opts.aggregate,
    minSeverity: opts.minSeverity,
    maxEvents: opts.maxEvents ?? maxEventsDefault(),
    ...(provenance ? { provenance } : {}),
  });
  const represented = events.reduce((n, e) => n + (e.count ?? 1), 0);
  recordMappedAggregation(opts.debug, mapped, opts.minSeverity, { groups, kept: events.length });
  return {
    events,
    iocs: [...iocSink.values()].slice(0, opts.maxIocs ?? 5000),
    total: read.total,
    kept: events.length,
    dropped: Math.max(0, read.total - (read.records.length - mapped.length) - represented),
    groups,
    alerts: read.alerts,
    format: read.format,
    ...read.host,
  };
}

const mapRecord =
  (iocSink: Map<string, SiemIoc>) =>
  (r: SysdigRecord): MappedEvent =>
    r.falco ? mapFalco(r.rec, iocSink) : mapSysdigEvent(r.rec, iocSink);

export function parseSysdig(text: string, opts: SysdigImportOptions = {}): SysdigParseResult {
  const read = readSysdig(text, opts);
  if (read.total === 0) return EMPTY_SYSDIG;
  const iocSink = new Map<string, SiemIoc>();
  return finishSysdig(read, read.records.map(mapRecord(iocSink)), iocSink, opts);
}

/**
 * The import path (#3361): every record is classified against the case's record ledger before it is
 * aggregated, so a Falco hit or a syscall event an earlier, overlapping export already brought in is
 * not counted again. A record has no line of its own (a JSON array or NDJSON), so its identity is its
 * canonical JSON plus its occurrence, timed by its own time. Without a ledger this is parseSysdig.
 */
export async function parseSysdigGated(
  text: string,
  opts: SysdigImportOptions & { recordLedger?: LineRecordLedger } = {},
): Promise<SysdigParseResult> {
  const read = readSysdig(text, opts);
  if (read.total === 0) return EMPTY_SYSDIG;
  const iocSink = new Map<string, SiemIoc>();
  const identifyFalco = createLineIdentifier("falco");
  const identifySysdig = createLineIdentifier("sysdig");
  const { rows } = await gateMappedRecords(
    opts.recordLedger,
    read.records,
    (r) =>
      r.falco
        ? identifyFalco(canonicalJson(r.rec), falcoTime(getCI(r.rec, "time")))
        : identifySysdig(canonicalJson(r.rec), sysdigTime(r.rec)),
    mapRecord(iocSink),
  );
  return finishSysdig(read, rows, iocSink, opts, opts.recordLedger?.provenance);
}
