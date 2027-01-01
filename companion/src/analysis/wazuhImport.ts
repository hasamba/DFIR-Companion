// Deterministic importer for Wazuh SIEM/EDR alert exports — no AI call.
//
// Wazuh is one of the most widely deployed open-source SIEM/EDR platforms. Analysts
// export alerts as JSON for offline analysis. Two formats are handled, auto-detected:
//
//   1. alerts.json / wazuh-alerts-*.json — array or NDJSON of alert objects.
//   2. Wazuh API export — objects from GET /security/events, wrapped in
//      { data: { affected_items: [...] } }.
//
// Severity is DERIVED from rule.level (the Wazuh rule severity scale 0-15):
//   ≥13 → Critical, ≥10 → High, ≥7 → Medium, else Info.
//   Alerts with rule.level < 3 are noise and dropped by default (override via minLevel).
//
// Reuses siemImport's extractRecords, aggregateEvents, addIoc, cleanIp.

import { boundedAggKey } from "./aggKey.js";
import type { Severity } from "./stateTypes.js";
import type { ImportDebugRecorder } from "./importDebug.js";
import { recordMappedAggregation } from "./siemImportDebug.js";
import {
  extractRecords,
  aggregateEvents,
  addIoc,
  cleanIp,
  str,
  isObject,
  getCI,
  getPath,
  normalizeTime,
  oneLine,
  type MappedEvent,
  type SiemEvent,
  type SiemIoc,
  maxEventsDefault,
} from "./siemImport.js";
import type { AggregateProvenance } from "./eventAggregate.js";
import { gateMappedRecords, type LineRecordLedger } from "./lineRecordGate.js";
import { createLineIdentifier } from "./logRecordIdentity.js";
import { wazuhRecordIdentity } from "./siemRecordIdentity.js";
import { hostNames, type ImportHosts } from "./importHosts.js";

type Row = Record<string, unknown>;

export interface WazuhImportOptions {
  // Collapse repetitive identical events into one counted row. Default true.
  aggregate?: boolean;
  // Drop events below this severity floor. Default undefined = keep everything except noise.
  minSeverity?: Severity;
  // Drop alerts whose rule.level is below this value. Default 3 (suppress pure noise).
  minLevel?: number;
  // Safety cap on emitted events. Default 2000 (overridable via DFIR_MAX_EVENTS).
  maxEvents?: number;
  // Safety cap on emitted IOCs. Default 5000.
  maxIocs?: number;
  debug?: ImportDebugRecorder; // #1736 — this attempt's import debug recorder
}

export interface WazuhParseResult {
  events: SiemEvent[];
  iocs: SiemIoc[];
  total: number; // alert records found in the input
  kept: number; // events emitted (after aggregation + cap)
  dropped: number; // records not represented (below floor / capped / noise)
  groups: number; // distinct event groups before the cap
  format: string; // "array" | "ndjson" | "api-export" | "empty"
  hostname: string; // best-effort dominant agent host
  hosts?: string[]; // every host name read, when more than one (#4374)
}

// Map a Wazuh rule.level (0-15) to a Companion severity.
function wazuhLevelToSeverity(level: number): Severity {
  if (level >= 13) return "Critical";
  if (level >= 10) return "High";
  if (level >= 7) return "Medium";
  return "Info";
}

// Extract MITRE technique IDs from rule.mitre.technique (string | string[]).
function mitreFromWazuh(mitre: unknown): string[] {
  if (!mitre) return [];
  const items = Array.isArray(mitre) ? mitre : [mitre];
  const out: string[] = [];
  for (const item of items) {
    const s = str(item).trim().toUpperCase();
    if (/^T\d{4}(\.\d{3})?$/.test(s)) out.push(s);
  }
  return out;
}

// Wazuh alert timestamp: "2024-01-15T10:30:00.123+0000", ISO variants, or numeric ms.
function wazuhTime(raw: unknown): string {
  if (raw == null) return "";
  if (typeof raw === "number") return new Date(raw).toISOString();
  return normalizeTime(str(raw));
}

const agentNameOf = (rec: Row): string => str(getPath(rec, "agent.name")).trim();

function mapAlert(rec: Row, iocSink: Map<string, SiemIoc>): MappedEvent | null {
  const rule = getCI(rec, "rule");
  if (!isObject(rule)) return null;

  const levelRaw = getCI(rule, "level");
  const level = typeof levelRaw === "number" ? levelRaw : Number(levelRaw);
  if (!Number.isFinite(level)) return null;

  const description = oneLine(str(getCI(rule, "description"))).slice(0, 400);
  if (!description) return null;

  const severity = wazuhLevelToSeverity(level);
  const mitre = mitreFromWazuh(getPath(rule, "mitre.technique"));

  // Asset: agent.name is the endpoint the alert fired on.
  const agentName = agentNameOf(rec);

  // Timestamp from the alert's own timestamp field — never capture time.
  const timestamp = wazuhTime(getCI(rec, "timestamp") ?? getPath(rec, "@timestamp"));

  // Build description including rule id and groups for context.
  const ruleId = str(getCI(rule, "id")).trim();
  const groups: string[] = [];
  const rawGroups = getCI(rule, "groups");
  if (Array.isArray(rawGroups))
    for (const g of rawGroups) {
      const s = str(g).trim();
      if (s) groups.push(s);
    }
  else if (rawGroups) {
    const s = str(rawGroups).trim();
    if (s) groups.push(s);
  }

  let desc = description;
  if (ruleId) desc += ` [rule ${ruleId}]`;
  if (agentName) desc += ` @ ${agentName}`;
  desc = desc.slice(0, 600);

  // IOC extraction from Wazuh data fields.
  const data = getCI(rec, "data");
  if (isObject(data)) {
    // Network IOCs.
    for (const k of ["srcip", "src_ip", "dstip", "dst_ip"]) {
      const ip = cleanIp(str(getCI(data, k)));
      if (ip) addIoc(iocSink, "ip", ip);
    }
    // Hash IOCs.
    const md5 = str(getCI(data, "md5")).trim().toLowerCase();
    if (/^[a-f0-9]{32}$/.test(md5)) addIoc(iocSink, "hash", md5);
    const sha256 = str(getCI(data, "sha256")).trim().toLowerCase();
    if (/^[a-f0-9]{64}$/.test(sha256)) addIoc(iocSink, "hash", sha256);
    // URL IOC.
    const url = str(getCI(data, "url")).trim();
    if (url && /^https?:\/\//i.test(url)) addIoc(iocSink, "url", url.slice(0, 300));
    // Command line for process context.
    const winData = getCI(data, "win");
    if (isObject(winData)) {
      const eventData = getCI(winData, "eventdata");
      if (isObject(eventData)) {
        const cmdLine = str(getCI(eventData, "commandLine") ?? getCI(eventData, "commandline")).trim();
        if (cmdLine) addIoc(iocSink, "process", cmdLine.slice(0, 200));
      }
    }
  }

  // Also extract network.srcIp / dstIp from top-level network object.
  const network = getCI(rec, "network");
  if (isObject(network)) {
    const srcIp = cleanIp(str(getPath(network, "srcIp") ?? getPath(network, "src_ip") ?? ""));
    if (srcIp) addIoc(iocSink, "ip", srcIp);
    const dstIp = cleanIp(str(getPath(network, "destIp") ?? getPath(network, "dst_ip") ?? ""));
    if (dstIp) addIoc(iocSink, "ip", dstIp);
  }

  // Deduplicate aggregate key: rule id + agent + groups (stable, no volatile fields).
  const aggKey = boundedAggKey(`wazuh|${ruleId}|${agentName}|${groups.join(",")}`.toLowerCase());

  return {
    timestamp,
    description: desc,
    severity,
    mitre,
    aggKey,
    ...(agentName ? { asset: agentName } : {}),
    sources: ["Wazuh"],
  };
}

// Unwrap the Wazuh API export envelope: { data: { affected_items: [...] } }.
function unwrapApiExport(text: string): { records: Row[]; format: string } | null {
  let root: unknown;
  try {
    root = JSON.parse(text.trim());
  } catch {
    return null;
  }
  if (!isObject(root)) return null;
  const data = getCI(root, "data");
  if (!isObject(data)) return null;
  const items = getCI(data, "affected_items");
  if (!Array.isArray(items)) return null;
  const records = items.filter((el): el is Row => isObject(el));
  return { records, format: "api-export" };
}

interface ReadAlerts {
  records: Row[]; // records at or above minLevel, in file order
  total: number;
  format: string;
  belowLevel: number;
  hosts: Pick<ImportHosts, "hosts">; // of the whole file: below the level or already imported too (#4374)
}

const emptyResult = (format: string, total = 0): WazuhParseResult => ({
  events: [],
  iocs: [],
  total,
  kept: 0,
  dropped: total,
  groups: 0,
  format,
  hostname: "",
});

function ruleLevel(rec: Row): number {
  const rule = getCI(rec, "rule");
  if (!isObject(rule)) return NaN;
  const levelRaw = getCI(rule, "level");
  return typeof levelRaw === "number" ? levelRaw : Number(levelRaw);
}

function readAlerts(trimmed: string, minLevel: number): ReadAlerts {
  // Try API export envelope first ({ data: { affected_items: [...] } }).
  const { records, format } = unwrapApiExport(trimmed) ?? extractRecords(trimmed);
  // Drop low-level noise before mapping.
  const kept = records.filter((rec) => {
    const level = ruleLevel(rec);
    return !(Number.isFinite(level) && level < minLevel);
  });
  return {
    records: kept,
    total: records.length,
    format,
    belowLevel: records.length - kept.length,
    hosts: hostNames(records.map(agentNameOf)),
  };
}

// Best-effort dominant host: most-common agent.name across ALL mapped events.
function dominantHost(mapped: readonly MappedEvent[]): string {
  const hostCount = new Map<string, number>();
  for (const m of mapped) {
    if (m.asset) hostCount.set(m.asset, (hostCount.get(m.asset) ?? 0) + 1);
  }
  let hostname = "";
  let best = 0;
  for (const [h, n] of hostCount) {
    if (n > best) {
      best = n;
      hostname = h;
    }
  }
  return hostname;
}

interface GateCounts {
  unmapped: number;
  duplicates: number;
  provenance?: AggregateProvenance;
}

function finishAlerts(
  read: ReadAlerts,
  mapped: MappedEvent[],
  iocSink: Map<string, SiemIoc>,
  opts: WazuhImportOptions,
  gate: GateCounts,
): WazuhParseResult {
  const { total, format, belowLevel } = read;
  opts.debug?.skipped("below_rule_level", belowLevel);
  opts.debug?.skipped("unmapped_alert", gate.unmapped);
  if (mapped.length === 0) return emptyResult(format, Math.max(0, total - gate.duplicates));

  const { events, groups } = aggregateEvents(mapped, {
    aggregate: opts.aggregate,
    minSeverity: opts.minSeverity,
    maxEvents: opts.maxEvents ?? maxEventsDefault(),
    ...(gate.provenance ? { provenance: gate.provenance } : {}),
  });

  const represented = events.reduce((n, e) => n + (e.count ?? 1), 0);
  recordMappedAggregation(opts.debug, mapped, opts.minSeverity, { groups, kept: events.length });
  return {
    events,
    iocs: [...iocSink.values()].slice(0, opts.maxIocs ?? 5000),
    total,
    kept: events.length,
    dropped: Math.max(0, total - belowLevel - gate.unmapped - gate.duplicates - represented),
    groups,
    format,
    hostname: dominantHost(mapped),
    ...read.hosts,
  };
}

export function parseWazuhAlerts(text: string, opts: WazuhImportOptions = {}): WazuhParseResult {
  const trimmed = text.trim();
  if (!trimmed) return emptyResult("empty");
  const read = readAlerts(trimmed, opts.minLevel ?? 3);
  if (read.total === 0) return emptyResult(read.format);
  const iocSink = new Map<string, SiemIoc>();
  const mapped: MappedEvent[] = [];
  let unmapped = 0;
  for (const rec of read.records) {
    const m = mapAlert(rec, iocSink);
    if (m) mapped.push(m);
    else unmapped++;
  }
  return finishAlerts(read, mapped, iocSink, opts, { unmapped, duplicates: 0 });
}

const alertTime = (rec: Row): string => wazuhTime(getCI(rec, "timestamp") ?? getPath(rec, "@timestamp"));

/**
 * The import path (#3361): every alert is classified against the case's record ledger before it is
 * aggregated, so an alert an earlier, overlapping export already brought in is not counted again.
 * Identity is the alert id (siemRecordIdentity.ts). Without a ledger this is parseWazuhAlerts.
 */
export async function parseWazuhAlertsGated(
  text: string,
  opts: WazuhImportOptions & { recordLedger?: LineRecordLedger } = {},
): Promise<WazuhParseResult> {
  const ledger = opts.recordLedger;
  const trimmed = text.trim();
  if (!ledger || !trimmed) return parseWazuhAlerts(text, opts);
  const read = readAlerts(trimmed, opts.minLevel ?? 3);
  if (read.total === 0) return emptyResult(read.format);
  const iocSink = new Map<string, SiemIoc>();
  const identify = createLineIdentifier("wazuh");
  let unmapped = 0;
  const { rows, duplicates } = await gateMappedRecords(
    ledger,
    read.records,
    (rec) => wazuhRecordIdentity(rec, alertTime(rec), identify),
    (rec) => {
      const m = mapAlert(rec, iocSink);
      if (!m) unmapped++;
      return m;
    },
  );
  return finishAlerts(read, rows, iocSink, opts, { unmapped, duplicates, provenance: ledger.provenance });
}
