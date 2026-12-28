/**
 * The log type of a dropped file from a sample of it (#4334). The type is read from the records themselves,
 * because one importer takes many kinds: an Elastic export gives audit, web and metric records to the same
 * one. A sample is a hint, so a file whose records disagree, or that nothing recognises, is Mixed or unknown,
 * and the advice for that is Import. Pure.
 */
import { gcpLogName, gcpResourceType, isGcpLogName } from "./gcpLogShape.js";
import type { ImportKind } from "./importDetect.js";
import type { DropSample, SampleRow } from "./dropReviewSample.js";
import type { DropTypeId } from "./dropReviewTypes.js";
import {
  AZURE_CATEGORY_RULES,
  DATASET_RULES,
  GCP_LOG_RULES,
  KIND_TYPES,
  NAME_RULES,
  TABLE_RULES,
  WEAK_NAME_RULES,
  firstRule,
} from "./dropReviewRules.js";
import { getCI, getPath, isObject, str } from "./siemFieldPick.js";

/** A value by its dotted name, nested or flat; the first of a list. */
function field(r: SampleRow, name: string): string {
  const v = getPath(r, name) ?? getCI(r, name);
  return str(Array.isArray(v) ? v[0] : v).trim();
}
const has = (r: SampleRow, ...names: string[]): boolean => names.every((n) => field(r, n) !== "");

function gcpType(r: SampleRow): DropTypeId | null {
  const name = gcpLogName(r);
  const at = name.indexOf("/logs/");
  if (at < 0) return null;
  const log = name.slice(at + "/logs/".length);
  if (/^cloudaudit\.googleapis\.com\//i.test(log)) {
    const service = field(r, "protoPayload.serviceName");
    if (/^k8s\.io$/i.test(service)) return "k8s";
    if (/^storage\.googleapis\.com$/i.test(service) && /data_access/i.test(log)) return "storage";
    if (/^cloudsql\.googleapis\.com$/i.test(service) && /data_access/i.test(log)) return "database";
    return "cloud-audit";
  }
  const named = firstRule(GCP_LOG_RULES, log) ?? (isObject(r.httpRequest) ? "web" : null);
  if (named || !isGcpLogName(name)) return named;
  const resource = gcpResourceType(r).toLowerCase();
  if (resource === "k8s_container") return "container";
  // The one agent log that Google documents as health only. Other agents can log new accounts or scripts.
  if (resource === "gce_instance" && /^ops-agent-health(-checks)?$/i.test(log)) return "health";
  // Never null here: the importer reads every Google Cloud log, so its name would make this one an audit log.
  return "mixed";
}

function awsType(r: SampleRow): DropTypeId | null {
  if (!has(r, "eventSource", "eventName")) return null;
  const s3Data = /^s3\./i.test(field(r, "eventSource")) && /^data$/i.test(field(r, "eventCategory"));
  return s3Data ? "storage" : "cloud-audit";
}

/** Suricata `eve.json`: an alert log even when the sample holds none. Its statistics are not. */
function eveType(r: SampleRow): DropTypeId | null {
  const type = field(r, "event_type");
  if (!type || !(has(r, "flow_id") || has(r, "src_ip") || type === "stats")) return null;
  return type === "stats" ? "health" : "netalerts";
}

function zeekType(r: SampleRow): DropTypeId | null {
  const path = field(r, "_path");
  if (/^(stats|capture_loss|reporter|telemetry)$/i.test(path)) return "health";
  if (/^notice$/i.test(path)) return "netalerts";
  return path || (has(r, "uid") && has(r, "id.orig_h")) ? "zeek" : null;
}

function k8sType(r: SampleRow): DropTypeId | null {
  if (/audit\.k8s\.io/i.test(field(r, "apiVersion")) || has(r, "verb", "objectRef.resource")) return "k8s";
  return has(r, "involvedObject.kind", "reason") ? "k8s" : null;
}

function windowsType(r: SampleRow): DropTypeId | null {
  const channel = field(r, "winlog.channel") || field(r, "Event.System.Channel") || field(r, "Channel");
  const id =
    field(r, "EventID") ||
    field(r, "EventId") ||
    field(r, "winlog.event_id") ||
    field(r, "Event.System.EventID");
  return channel && (id || /^(Security|System|Application|Microsoft-Windows-)/i.test(channel))
    ? "windows"
    : null;
}

function alertType(r: SampleRow): DropTypeId | null {
  if (has(r, "schemaVersion", "service.serviceName") && /guardduty/i.test(field(r, "service.serviceName")))
    return "alerts";
  if (has(r, "rule", "priority", "output")) return "alerts"; // Falco
  return has(r, "alertId", "severity") || has(r, "incidentId", "severity") ? "alerts" : null;
}

function settingsType(r: SampleRow): DropTypeId | null {
  if (has(r, "ForwardTo") || has(r, "RedirectTo") || has(r, "ForwardingSmtpAddress")) return "settings";
  return has(r, "consentType", "scope") || has(r, "roleDefinitionId", "principalId") ? "settings" : null;
}

/** A cloud resource as a list gives it: an id and a type, and no time of an event. */
function inventoryType(r: SampleRow): DropTypeId | null {
  const id = field(r, "id") || field(r, "ResourceId");
  if (!/^\/subscriptions\/[^/]+\/resourceGroups\//i.test(id) || !has(r, "type")) return null;
  return has(r, "location") && !recordTime(r) ? "inventory" : null;
}

const table = (r: SampleRow): string =>
  (field(r, "TableName") || field(r, "Type") || field(r, "$table") || field(r, "_table"))
    .replace(/^AdvancedHunting-/i, "")
    .replace(/_CL$/i, "");

/** The type one record names, or null. The order matters: a wrapper's own name stands before its content. */
export function recordType(r: SampleRow): DropTypeId | null {
  const category = field(r, "category").replace(/^AdvancedHunting-/i, "");
  return (
    gcpType(r) ??
    firstRule(DATASET_RULES, field(r, "data_stream.dataset") || field(r, "event.dataset")) ??
    firstRule(DATASET_RULES, field(r, "event.module")) ??
    firstRule(TABLE_RULES, table(r)) ??
    (category ? (firstRule(AZURE_CATEGORY_RULES, category) ?? firstRule(TABLE_RULES, category)) : null) ??
    awsType(r) ??
    alertType(r) ??
    k8sType(r) ??
    eveType(r) ??
    zeekType(r) ??
    windowsType(r) ??
    settingsType(r) ??
    inventoryType(r)
  );
}

const SYSLOG =
  /^(<\d+>)?\d?\s*([A-Z][a-z]{2}\s+\d+\s[\d:]{8}|\d{4}-\d\d-\d\dT[\d:.]+\S*)\s\S+\s([\w./-]+)(\[\d+\])?:/;
const AUTH_PROGRAMS =
  /^(sshd|sudo|su|login|useradd|userdel|usermod|groupadd|passwd|polkitd|systemd-logind|pam_\w+)/;

/** Plain text formats, by their first lines. */
export function lineType(lines: readonly string[]): DropTypeId | null {
  const head = lines.slice(0, 40);
  const some = (re: RegExp): boolean => head.some((l) => re.test(l));
  const most = (re: RegExp): boolean => head.filter((l) => re.test(l)).length * 2 > head.length;
  const path = head.find((l) => l.startsWith("#path"))?.split(/\s+/)[1];
  if (path) return zeekType({ _path: path });
  if (some(/^#Software: Microsoft Internet Information Services/i) || some(/^#Fields:.*\bcs-uri-stem\b/))
    return "web";
  if (some(/^#Fields:.*\b(cs-host|x-cs-|cs-uri)\b/)) return "proxy";
  if (some(/^(Windows )?PowerShell transcript start/i)) return "pstranscript";
  if (most(/\[\*\*\] \[\d+:\d+:\d+\]/)) return "netalerts";
  if (most(/^(node=\S+ )?type=[A-Z_]+ msg=audit\(/)) return "linux";
  if (most(/^\S+ \S+ \S+ \[\d\d\/[A-Z][a-z]{2}\/\d{4}:[^\]]+\] "[^"]*" \d{3} /)) return "web";
  if (most(/^\d{9,10}\.\d{3}\s+\d+ \S+ [A-Z_]+\/\d{3} \d+ [A-Z]+ /)) return "proxy"; // Squid
  if (some(/^version account-id interface-id /) || most(/^\d+ \d{12} eni-\w+ /)) return "flows";
  const programs = head.map((l) => SYSLOG.exec(l)?.[3]).filter((p) => p !== undefined);
  if (programs.length * 2 <= head.length || !programs.length) return null;
  return programs.some((p) => AUTH_PROGRAMS.test(p)) ? "linux" : "syslog";
}

/** One type for all of them, "mixed" when they disagree, null when none names a type. */
function agreed(types: readonly (DropTypeId | null)[]): DropTypeId | null {
  const known = new Set(types);
  if (known.size === 1) return types[0];
  return known.size === 0 ? null : "mixed";
}

export const baseName = (relpath: string): string => relpath.split(/[\\/]/).pop() ?? "";
const bareName = (relpath: string): string => baseName(relpath).replace(/\.gz$/i, "");

/** What the name alone decides (a capture, an image, an archive), so the file is not read as text. */
export const typeFromName = (relpath: string): DropTypeId | null => firstRule(NAME_RULES, bareName(relpath));

export interface ClassifyInput {
  relpath: string;
  /** The start of the file, then any later windows. */
  head: DropSample;
  later: readonly Pick<DropSample, "records" | "lines">[];
  detectKind: (filename: string, text: string) => string;
}

/** The file's type from its sample. */
export function classifySample({ relpath, head, later, detectKind }: ClassifyInput): DropTypeId {
  const name = bareName(relpath);
  const byKind = KIND_TYPES[(head.text ? detectKind(name, head.text) : "unknown") as ImportKind] ?? null;
  // A tool's or a collector's rows quote the log they were read from: the tool is the type.
  if (byKind === "tools" || byKind === "triage") return byKind;
  const records = [head, ...later].flatMap((w) => w.records);
  const own = records.length
    ? agreed(records.map(recordType))
    : agreed([head, ...later].filter((w) => w.lines.length).map((w) => lineType(w.lines)));
  if (own) return own;
  const stem = name.replace(/\.\w+$/, "");
  const named = firstRule(TABLE_RULES, stem) ?? firstRule(TABLE_RULES, stem.split(/[-. ]/)[0]);
  if (named) return named;
  return byKind ?? firstRule(WEAK_NAME_RULES, name) ?? "mixed";
}

const RECORD_TIMES = [
  ...["timestamp", "@timestamp", "TimeGenerated", "eventTime", "time", "Timestamp", "CreationTime"],
  ...["createdDateTime", "activityDateTime", "TimeCreated", "Event.System.TimeCreated.SystemTime"],
  ...["requestReceivedTimestamp", "receiveTimestamp", "ts", "date", "datetime", "published", "UtcTime"],
];

const plausible = (ms: number): number | null =>
  ms > Date.UTC(1990, 0) && ms < Date.UTC(2100, 0) ? ms : null;

/** ISO text, or seconds / milliseconds since 1970. A time without a zone is read as UTC. */
function toMs(v: string): number | null {
  if (/^\d{10}(\.\d+)?$/.test(v)) return plausible(Number(v) * 1000);
  if (/^\d{13}$/.test(v)) return plausible(Number(v));
  const m = /^(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d(:\d\d)?)(\.\d+)?\s*(Z|[+-]\d\d:?\d\d)?/.exec(v);
  if (!m) return null;
  return plausible(Date.parse(`${m[1]}T${m[2]}${m[3] ? "" : ":00"}${m[5] ?? "Z"}`));
}

function recordTime(r: SampleRow): number | null {
  for (const name of RECORD_TIMES) {
    const ms = toMs(field(r, name));
    if (ms !== null) return ms;
  }
  return null;
}

const MONTHS = "JanFebMarAprMayJunJulAugSepOctNovDec";
/** The time written in a line: ISO, or the web server form. A syslog line without a year gives none. */
function lineTime(line: string): number | null {
  const iso = /\d{4}-\d\d-\d\d[T ]\d\d:\d\d(:\d\d)?(\.\d+)?\s*(Z|[+-]\d\d:?\d\d)?/.exec(line);
  if (iso) return toMs(iso[0]);
  const web = /\[(\d\d)\/([A-Z][a-z]{2})\/(\d{4}):(\d\d:\d\d:\d\d) ([+-]\d{4})\]/.exec(line);
  if (web) {
    const month = MONTHS.indexOf(web[2]) / 3 + 1;
    return toMs(`${web[3]}-${String(month).padStart(2, "0")}-${web[1]}T${web[4]}${web[5]}`);
  }
  const audit = /\baudit\((\d{10}\.\d{3}):/.exec(line) ?? /^(\d{10}\.\d{3,6})\s/.exec(line);
  return audit ? toMs(audit[1]) : null;
}

/** The first and last time seen in the sample, as ISO text; "" when it holds none. */
export function sampleTimes(windows: readonly Pick<DropSample, "records" | "lines">[]): {
  from: string;
  to: string;
} {
  const times = windows
    .flatMap((w) => [...w.records.map(recordTime), ...w.lines.map(lineTime)])
    .filter((t): t is number => t !== null);
  if (!times.length) return { from: "", to: "" };
  const iso = (ms: number): string => new Date(ms).toISOString().replace(".000Z", "Z");
  return {
    from: iso(times.reduce((a, b) => Math.min(a, b))),
    to: iso(times.reduce((a, b) => Math.max(a, b))),
  };
}
