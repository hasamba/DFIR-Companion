// Deterministic importer for Security Onion Console (SOC) events — the Alerts / Hunt views the
// browser extension pushes (issue: Security Onion support). No AI call.
//
// Per the Companion's post-detection principle we CONSUME Security Onion's verdict — we do NOT
// re-evaluate the rule. SOC returns each event as an `EventRecord.payload`: a flattened ECS
// document with FLAT dotted keys ("event.severity_label", "rule.name", "source.ip", …). The
// browser adapter forwards each payload with `_id`/`_index` metadata and a `_Source` stamp.
//
// Mapping (verdict-first):
//   • severity   ← `event.severity_label` (Suricata/SO label) → forensic severity; else the
//                  numeric `event.severity` priority; else Medium (a named alert fired).
//   • description← `rule.name` (the signature that fired) + module + src→dst + host + the matched event's
//                  process, command, user, file, DNS name and web address (a Sigma alert).
//   • MITRE      ← ECS `threat.technique.id` / `rule.metadata.mitre_*` (any Txxxx ids).
//   • host + src/dst ← the matched record under `event_data` (a Sigma alert), else the row itself.
//   • IOCs       ← source/destination IPs, dns.query / url / *.domain, file hashes + name, and the same
//                  from the matched record.
//   • time       ← the matched record's `@timestamp`, else the row's own (never the capture time).
// Events are tagged "Security Onion" for cross-source correlation.

import type { Severity } from "./stateTypes.js";
import {
  extractRecords,
  aggregateEvents,
  cleanIp,
  addIoc,
  mergeRowIocs,
  baseName,
  oneLine,
  str,
  isObject,
  getCI,
  getPath,
  normalizeTime,
  type MappedEvent,
  type SiemEvent,
  type SiemIoc,
  maxEventsDefault,
} from "./siemImport.js";
import { boundedAggKey, boundedTextTo, stripNoteBrackets } from "./aggKey.js";
import { isUnreadableTime, normalizeTimeOrEmpty } from "./undatedTime.js";
import type { ImportDebugRecorder } from "./importDebug.js";
import type { AggregateProvenance } from "./eventAggregate.js";
import { gateMappedRecords, type LineRecordLedger } from "./lineRecordGate.js";
import { createLineIdentifier } from "./logRecordIdentity.js";
import { securityOnionRecordIdentity } from "./siemRecordIdentity.js";
import { refusedShareLabel } from "./windowsShareAccess.js";
import { hostSummary, type ImportHosts } from "./importHosts.js";

type Row = Record<string, unknown>;

export interface SecurityOnionImportOptions {
  aggregate?: boolean;
  minSeverity?: Severity;
  maxEvents?: number;
  maxIocs?: number;
  /** This attempt's import debug recorder (#1736): decisions and counts only, never row content. */
  debug?: ImportDebugRecorder;
}

export interface SecurityOnionParseResult {
  events: SiemEvent[];
  iocs: SiemIoc[];
  total: number; // records found
  kept: number; // events emitted (after aggregation + cap)
  dropped: number; // records not turned into events (below floor / capped)
  groups: number; // distinct event groups before the cap
  hostname: string;
  hosts?: string[]; // every host name read, when more than one (#4374)
  /** Records kept with an unreadable time, left undated (#3806). */
  undatedTimes?: number;
}

const IPV4 = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const HEX_HASH = /^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$/i;
const DOMAIN = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i;

// SOC flattens ECS docs to FLAT dotted keys ("source.ip"); a raw API export may nest them
// ("source":{"ip"}). Try the literal dotted key first, then the nested path.
function field(row: Row, key: string): unknown {
  const flat = getCI(row, key);
  if (flat != null) return flat;
  return key.includes(".") ? getPath(row, key) : undefined;
}
function fstr(row: Row, key: string): string {
  return str(field(row, key)).trim();
}

const SEV_LABEL: Record<string, Severity> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  moderate: "Medium",
  low: "Low",
  informational: "Info",
  info: "Info",
};

// Suricata signature priority (`event.severity`): 1 = most severe (ET/Talos use 1–4).
function numSeverity(n: number): Severity {
  if (n <= 1) return "High";
  if (n === 2) return "Medium";
  if (n === 3) return "Low";
  return "Info";
}

// SOC's own verdict for a row: the explicit label wins, then the numeric priority, then a
// sensible default (Medium when a rule fired, else Info).
export function securityOnionSeverity(row: Row): Severity {
  const label = fstr(row, "event.severity_label").toLowerCase();
  if (label && SEV_LABEL[label]) return SEV_LABEL[label];
  const alt = str(
    field(row, "signal.rule.severity") ?? field(row, "kibana.alert.severity") ?? field(row, "rule.severity"),
  )
    .trim()
    .toLowerCase();
  if (alt && SEV_LABEL[alt]) return SEV_LABEL[alt];
  const num = Number(field(row, "event.severity"));
  if (Number.isFinite(num) && num >= 1 && num <= 4) return numSeverity(num);
  const hasRule = !!fstr(row, "rule.name") || !!fstr(row, "signal.rule.name");
  return hasRule ? "Medium" : "Info";
}

// SO `@timestamp` is ISO ("…Z"); a raw export may carry epoch seconds/millis.
function epochTime(v: number): string {
  if (!Number.isFinite(v) || v <= 0) return "";
  const d = new Date(v > 1e12 ? v : v * 1000);
  return Number.isNaN(d.getTime()) ? "" : d.toISOString();
}

// The time the ledger identity reads (no `_id` only): kept as it was, so a re-import matches.
function soIdentityTime(v: unknown): string {
  return typeof v === "number" ? epochTime(v) : normalizeTime(str(v));
}

// The row's time (#3806): an epoch written as a string ("1734529243000") is an epoch too, and text
// that is not a time leaves the row undated instead of becoming its time.
function soTime(v: unknown): string {
  if (typeof v === "number") return epochTime(v);
  const s = str(v).trim();
  return /^\d{9,13}$/.test(s) ? epochTime(Number(s)) : normalizeTimeOrEmpty(s);
}

const rawTimeOf = (row: Row): unknown => field(row, "@timestamp") ?? getCI(row, "timestamp");

function pushTxxxx(set: Set<string>, v: unknown): void {
  if (Array.isArray(v)) {
    for (const el of v) pushTxxxx(set, el);
    return;
  }
  for (const m of str(v).matchAll(/\bt\d{4}(?:\.\d{3})?\b/gi)) set.add(m[0].toUpperCase());
}
function soMitre(row: Row): string[] {
  const out = new Set<string>();
  pushTxxxx(out, field(row, "threat.technique.id"));
  pushTxxxx(out, field(row, "rule.metadata.mitre_technique_id"));
  // Any flat dotted key that names a MITRE/technique field (e.g. rule.metadata.mitre_technique_id).
  for (const [k, v] of Object.entries(row)) {
    if (/mitre|technique/i.test(k)) pushTxxxx(out, v);
  }
  return [...out];
}

function addIp(sink: Map<string, SiemIoc>, v: string): void {
  const ip = cleanIp(v);
  if (ip) addIoc(sink, "ip", ip);
}
function addDomain(sink: Map<string, SiemIoc>, v: string): void {
  const d = v.trim().replace(/\.$/, "").toLowerCase();
  if (d && !IPV4.test(d) && DOMAIN.test(d)) addIoc(sink, "domain", d);
}
function addUrl(sink: Map<string, SiemIoc>, v: string): void {
  const u = v.trim();
  if (/^https?:\/\//i.test(u)) addIoc(sink, "url", u.slice(0, 300));
}
function addHash(sink: Map<string, SiemIoc>, v: string): void {
  const h = v.trim().toLowerCase();
  if (HEX_HASH.test(h)) addIoc(sink, "hash", h);
}
function addFile(sink: Map<string, SiemIoc>, v: string): void {
  const f = v.trim();
  if (f && f !== "-" && f.length > 1) addIoc(sink, "file", f.slice(0, 300));
}

// The first populated key's value; `onKey` hears which key it was (#1736) — the name, never the value.
function firstOf(row: Row, keys: readonly string[], onKey?: (key: string) => void): string {
  for (const k of keys) {
    const v = fstr(row, k);
    if (v) {
      onKey?.(k);
      return v;
    }
  }
  return "";
}

// A Sigma alert is a wrapper: the record its rule matched is stored under `event_data`, and only that
// record names the machine and the addresses (#4186). It is read before the row's own keys.
const MATCHED = "event_data.";
const DESCRIPTION_MAX = 600;
const matchedFirst = (...keys: string[]): string[] => [...keys.map((k) => MATCHED + k), ...keys];

const HOST_KEYS = matchedFirst("observer.name", "host.name", "host.hostname", "agent.name", "agent.hostname");
const SRC_IP_KEYS = matchedFirst("source.ip", "src_ip");
const DST_IP_KEYS = matchedFirst("destination.ip", "dest_ip");
const SRC_PORT_KEYS = matchedFirst("source.port");
const DST_PORT_KEYS = matchedFirst("destination.port");

function pickHost(row: Row, onKey?: (key: string) => void): string {
  return firstOf(row, HOST_KEYS, onKey);
}

interface Endpoints {
  host: string;
  src: string;
  dst: string;
  sp: string;
  dp: string;
  /** The host that keeps rows of two machines apart, or "" when the address pair alone identifies the row. */
  hostKey: string;
}

// A Suricata alert's host is the sensor, and one flow seen by two sensors is one row: a host the row
// itself names splits rows only when an address is missing.
function readEndpoints(row: Row, debug?: ImportDebugRecorder): Endpoints {
  const src = cleanIp(firstOf(row, SRC_IP_KEYS, (k) => debug?.field("source_ip", k)));
  const dst = cleanIp(firstOf(row, DST_IP_KEYS, (k) => debug?.field("dest_ip", k)));
  let fromMatched = false;
  const host = pickHost(row, (k) => {
    fromMatched = k.startsWith(MATCHED);
    debug?.field("host", k);
  });
  if (!host) debug?.observed("missing_host");
  return {
    host,
    src,
    dst,
    sp: firstOf(row, SRC_PORT_KEYS),
    dp: firstOf(row, DST_PORT_KEYS),
    hostKey: fromMatched || !(src && dst) ? host.toLowerCase() : "",
  };
}

// One known address is printed too: after the import, two rows of the same second and machine are told
// apart by their text alone (correlate.ts, exact duplicates).
function flowText({ src, dst, sp, dp }: Endpoints): string {
  const to = `${dst}${dp ? `:${dp}` : ""}`;
  if (src && dst) return ` - ${src}${sp ? `:${sp}` : ""} → ${to}`;
  if (src) return ` - from ${src}`;
  return dst ? ` - to ${to}` : "";
}

// The refusal a Windows share record states about itself (#4174). A Sigma alert holds the matched record
// under `event_data`; a Hunt row is the record. Every field comes from the one record that has the id.
function refusedShare(row: Row): string {
  const prefix = fstr(row, "event_data.event.code") ? "event_data." : "";
  return refusedShareLabel(fstr(row, `${prefix}winlog.channel`), Number(fstr(row, `${prefix}event.code`)), {
    Keywords: field(row, `${prefix}winlog.keywords`),
    event: { outcome: field(row, `${prefix}event.outcome`) },
  });
}

// The row's time and the key it came from. A Sigma alert's own `@timestamp` is when the alert was written,
// so the matched record's time is used when it is a real time (#4188). The record ledger does not read
// this: it identifies an alert by the alert's own time (docTime), so a re-import still matches.
function rowTime(row: Row): { timestamp: string; key: string } {
  const matchedKey = `${MATCHED}@timestamp`;
  const matched = soTime(field(row, matchedKey));
  if (!Number.isNaN(Date.parse(matched))) return { timestamp: matched, key: matchedKey };
  const raw = rawTimeOf(row);
  const ownKey = field(row, "@timestamp") != null ? "@timestamp" : "timestamp";
  return { timestamp: soTime(raw), key: raw != null ? ownKey : "" };
}

/** What a Sigma alert's matched record says about the activity; empty for a row without one (#4188). */
interface MatchedDetails {
  /** One line without brackets, uncut: shown on the row (bounded) and part of its aggregation key. */
  text: string;
  /** Set only for a record with a command line. Its pid and hashes are left out on purpose: correlation
   *  merges on both, and two rules that fired on one process would become one row. */
  process: Pick<MappedEvent, "commandLine" | "processName" | "parentName">;
}

const matchedValue = (row: Row, ...keys: string[]): string => {
  const v = firstOf(
    row,
    keys.map((k) => MATCHED + k),
  );
  return v === "-" ? "" : v;
};

function matchedUser(row: Row): string {
  const name = matchedValue(row, "user.name");
  const domain = matchedValue(row, "user.domain");
  return name && domain && !name.includes("\\") ? `${domain}\\${name}` : name;
}

// Zeek splits a web address into the host and the path; a request sent to a proxy has the whole address
// in the path.
function matchedUrl(row: Row): string {
  const full = matchedValue(row, "url.full", "url.original");
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(full)) return full;
  const host = matchedValue(row, "http.virtual_host");
  const path = matchedValue(row, "http.uri") || full;
  return path.includes("://") ? path : host + path;
}

const matchedFile = (row: Row): string => matchedValue(row, "file.path", "file.target", "file.name");
const matchedQuery = (row: Row): string => matchedValue(row, "dns.query.name", "dns.question.name");

function readMatched(row: Row): MatchedDetails {
  const executable = matchedValue(row, "process.executable", "process.name");
  const commandLine = matchedValue(row, "process.command_line");
  const parts: [string, string][] = [
    ["process", executable],
    ["command", commandLine],
    ["user", matchedUser(row)],
    ["file", matchedFile(row)],
    ["query", matchedQuery(row)],
    ["url", matchedUrl(row)],
  ];
  const text = parts
    .filter(([, value]) => value)
    .map(([name, value]) => `${name} ${stripNoteBrackets(oneLine(value))}`)
    .join(" - ");
  if (!commandLine) return { text, process: {} };
  const processName = matchedValue(row, "process.name") || baseName(executable);
  const parentName = baseName(matchedValue(row, "process.parent.name", "process.parent.executable"));
  return {
    text,
    process: { commandLine, ...(processName ? { processName } : {}), ...(parentName ? { parentName } : {}) },
  };
}

function addMatchedIocs(row: Row, sink: Map<string, SiemIoc>): void {
  addDomain(sink, matchedQuery(row));
  for (const key of ["http.virtual_host", "ssl.server_name", "url.domain", "destination.domain"]) {
    addDomain(sink, matchedValue(row, key));
  }
  addUrl(sink, matchedValue(row, "url.full", "url.original"));
  for (const owner of ["file.hash", "process.hash", "dll.hash", "hash"]) {
    addHash(sink, matchedValue(row, `${owner}.sha256`));
    addHash(sink, matchedValue(row, `${owner}.md5`));
  }
  addFile(sink, matchedFile(row));
}

// The details stand in a `[matched: …]` label, which correlation never reads a path or a hash from
// (correlateSpans.ts). The label always closes inside the bound, and a very long title leaves it room.
const MATCHED_ROOM_MIN = 160;
function withMatched(head: string, text: string): string {
  if (!text) return head.slice(0, DESCRIPTION_MAX);
  const room = DESCRIPTION_MAX - " [matched: ]".length;
  const shownHead = head.slice(0, room - Math.min(text.length, MATCHED_ROOM_MIN));
  return `${shownHead} [matched: ${boundedTextTo(text, room - shownHead.length)}]`;
}

function mapSecurityOnionRow(row: Row, sink: Map<string, SiemIoc>, debug?: ImportDebugRecorder): MappedEvent {
  const ruleName = firstOf(row, ["rule.name", "signal.rule.name", "message", "event.action"], (k) =>
    debug?.field("rule", k),
  );
  const moduleName = fstr(row, "event.module") || fstr(row, "event.dataset");
  const category = fstr(row, "rule.category");
  const severity = securityOnionSeverity(row);

  const endpoints = readEndpoints(row, debug);
  const { host, src, dst, dp, hostKey } = endpoints;

  // IOCs.
  addIp(sink, src);
  addIp(sink, dst);
  addDomain(sink, fstr(row, "dns.query"));
  addDomain(sink, fstr(row, "dns.query_name"));
  addDomain(sink, fstr(row, "destination.domain"));
  addDomain(sink, fstr(row, "url.domain"));
  addDomain(sink, fstr(row, "server.domain"));
  addUrl(sink, fstr(row, "url.full") || fstr(row, "url.original"));
  const sha256 = fstr(row, "file.hash.sha256").toLowerCase();
  const md5 = fstr(row, "file.hash.md5").toLowerCase();
  addHash(sink, sha256);
  addHash(sink, md5);
  addFile(sink, fstr(row, "file.name") || fstr(row, "file.path"));
  addMatchedIocs(row, sink);

  // Before the title: a Hunt row's title is the whole Windows message, and both cuts below would lose it.
  const refused = refusedShare(row);
  let description = `Security Onion alert: ${refused ? `[${refused}] ` : ""}${ruleName || "event"}`;
  if (moduleName) description += ` [${moduleName}]`;
  else if (category) description += ` [${category}]`;
  description += flowText(endpoints);
  if (host) description += ` @ ${host}`;
  const matched = readMatched(row);

  const time = rowTime(row);
  if (time.key) debug?.field("timestamp", time.key);
  return {
    timestamp: time.timestamp,
    description: withMatched(description, matched.text),
    severity,
    mitre: soMitre(row),
    // The host stands before the title, which for a Hunt row is a whole Windows message.
    aggKey: boundedAggKey(
      `securityonion|${hostKey ? `${hostKey}|` : ""}${refused ? "refused|" : ""}${(ruleName || moduleName || "event").toLowerCase()}|${src}|${dst}|${dp}${matched.text ? `|${matched.text}` : ""}`,
    ),
    sources: ["Security Onion"],
    ...matched.process,
    ...(host ? { asset: host, ...(hostKey ? {} : { keyedWithoutAsset: true }) } : {}),
    ...(src ? { srcIp: src } : {}),
    ...(dst ? { dstIp: dst } : {}),
    ...(dp && Number.isFinite(Number(dp)) ? { port: Number(dp) } : {}),
    ...(HEX_HASH.test(sha256) ? { sha256 } : {}),
    ...(HEX_HASH.test(md5) ? { md5 } : {}),
  };
}

interface SoRun {
  iocSink: Map<string, SiemIoc>;
  map: (row: Row) => MappedEvent;
  /** Rows mapped so far whose time is unreadable, kept undated (#3806). */
  undatedTimes: () => number;
}

// The per-row mapping, merging each row's IOCs into the shared sink under its aggregate key.
function soRun(opts: SecurityOnionImportOptions): SoRun {
  const iocSink = new Map<string, SiemIoc>();
  let undated = 0;
  return {
    iocSink,
    map: (row) => {
      const rowSink = new Map<string, SiemIoc>();
      const m = mapSecurityOnionRow(row, rowSink, opts.debug);
      mergeRowIocs(iocSink, rowSink, m.aggKey);
      // Empty only when neither time is readable: the matched record's is used only when it is.
      if (isUnreadableTime(str(rawTimeOf(row) ?? ""), m.timestamp)) undated++;
      return m;
    },
    undatedTimes: () => undated,
  };
}

// The object rows, with the dominant host tallied over every one of them.
function readRows(
  records: readonly unknown[],
  opts: SecurityOnionImportOptions,
): { rows: Row[]; host: ImportHosts } {
  const hostTally = new Map<string, number>();
  const rows: Row[] = [];
  for (const row of records) {
    if (!isObject(row)) {
      opts.debug?.skipped("not_an_object");
      continue;
    }
    const host = pickHost(row);
    if (host) hostTally.set(host, (hostTally.get(host) ?? 0) + 1);
    rows.push(row);
  }
  return { rows, host: hostSummary(hostTally) };
}

function finishSecurityOnion(
  total: number,
  host: ImportHosts,
  mapped: MappedEvent[],
  run: SoRun,
  opts: SecurityOnionImportOptions,
  gate: { duplicates: number; provenance?: AggregateProvenance } = { duplicates: 0 },
): SecurityOnionParseResult {
  const { events, groups } = aggregateEvents(mapped, {
    aggregate: opts.aggregate,
    minSeverity: opts.minSeverity,
    maxEvents: opts.maxEvents ?? maxEventsDefault(),
    ...(gate.provenance ? { provenance: gate.provenance } : {}),
  });
  const represented = events.reduce((n, e) => n + (e.count ?? 1), 0);
  return {
    events,
    iocs: [...run.iocSink.values()].slice(0, opts.maxIocs ?? 5000),
    total,
    kept: events.length,
    dropped: Math.max(0, total - gate.duplicates - represented),
    groups,
    ...host,
    undatedTimes: run.undatedTimes(),
  };
}

const EMPTY: SecurityOnionParseResult = {
  events: [],
  iocs: [],
  total: 0,
  kept: 0,
  dropped: 0,
  groups: 0,
  hostname: "",
};

export function parseSecurityOnion(
  text: string,
  opts: SecurityOnionImportOptions = {},
): SecurityOnionParseResult {
  const { records } = extractRecords(text);
  if (records.length === 0) return { ...EMPTY };
  const { rows, host } = readRows(records, opts);
  const run = soRun(opts);
  return finishSecurityOnion(records.length, host, rows.map(run.map), run, opts);
}

const docTime = (row: Row): string => soIdentityTime(rawTimeOf(row));

/**
 * The import path (#3361): every document is classified against the case's record ledger before it is
 * aggregated, so a document an earlier, overlapping push or export already brought in is not counted
 * again. Identity is the document `_id` (siemRecordIdentity.ts). Without a ledger this is
 * parseSecurityOnion.
 */
export async function parseSecurityOnionGated(
  text: string,
  opts: SecurityOnionImportOptions & { recordLedger?: LineRecordLedger } = {},
): Promise<SecurityOnionParseResult> {
  const ledger = opts.recordLedger;
  if (!ledger) return parseSecurityOnion(text, opts);
  const { records } = extractRecords(text);
  if (records.length === 0) return { ...EMPTY };
  const { rows, host } = readRows(records, opts);
  const run = soRun(opts);
  const identify = createLineIdentifier("security-onion");
  const gated = await gateMappedRecords(
    ledger,
    rows,
    (row) => securityOnionRecordIdentity(row, docTime(row), identify),
    run.map,
  );
  return finishSecurityOnion(records.length, host, gated.rows, run, opts, {
    duplicates: gated.duplicates,
    provenance: ledger.provenance,
  });
}
