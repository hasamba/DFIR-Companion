// One ordinary Google Cloud Logging entry (#4305): any `LogEntry` that is not an audit record or a VPC flow
// record. Cloud SQL, GKE container output, kubelet, Kubernetes events, VM syslog, the serial console, request
// logs. The envelope says which log and which machine; the payload says what happened, so the row's text, its
// key and its indicators come from the payload. The platform `severity` is shown and never graded: GKE marks
// everything a container writes to stderr as ERROR. Rows start at Info; the tag rules raise what matters. Pure.

import type { Severity } from "./stateTypes.js";
import { boundedAggKey, boundedTextTo, stripNoteBrackets } from "./aggKey.js";
import { canonicalJson } from "./cloudRecordIdentity.js";
import { aggregateEvents, maxEventsDefault, type AggregateOptions } from "./eventAggregate.js";
import {
  gcpLogName,
  gcpResourceType,
  hasNoGcpPayload,
  isGcpAuditRecord,
  isGcpLogEntry,
} from "./gcpLogShape.js";
import { isGcpFlowLogEntry, mapGcpFlowEntry } from "./gcpFlowLogImport.js";
import { withLoggedSecret } from "./loggedSecrets.js";
import {
  addIoc,
  cleanIp,
  extractRecords,
  flatten,
  genericIocs,
  getCI,
  getPath,
  isObject,
  oneLine,
  str,
  textIocs,
  type MappedEvent,
  type SiemEvent,
  type SiemIoc,
} from "./siemImport.js";
import { normalizeTimeOrEmpty } from "./undatedTime.js";

type Row = Record<string, unknown>;

export const GCP_LOG_SOURCE = "GCP Cloud Logging";
/** Log-entry rows a whole-file import keeps when DFIR_MAX_EVENTS is not set: as many as the streamed import writes. */
const LOG_ROWS_MAX = 50_000;

const NAME_MAX = 80;
const name = (v: unknown): string => boundedTextTo(stripNoteBrackets(oneLine(str(v).trim())), NAME_MAX);
/** The last part of the log name: `postgres.log`, `stdout`, `kubelet`. */
export const gcpLogType = (rec: Row): string => name(gcpLogName(rec).split("/").at(-1));

const DESCRIPTION_MAX = 600;
const MESSAGE_MAX = 4_000;

// ───────────────────────────── what was logged ─────────────────────────────

const MESSAGE_KEYS = ["message", "msg", "log", "text", "event_message"];
/** When the line was written, which the entry's own timestamp already says. */
const CLOCK_KEYS = new Set(["ts", "time", "timestamp", "@timestamp", "@type"]);

interface Logged {
  /** The line itself, or "" when the payload has no message field. */
  message: string;
  /** Every other field of the payload. */
  fields: [string, string][];
}

const without = (row: Row, drop: (key: string) => boolean): Row =>
  Object.fromEntries(Object.entries(row).filter(([k]) => !drop(k.toLowerCase())));

const requestWords = (method: unknown, url: unknown, status: unknown, ip: unknown): string =>
  [
    [str(method), str(url)].filter(Boolean).join(" "),
    str(status) ? `status ${str(status)}` : "",
    str(ip) ? `from ${str(ip)}` : "",
  ]
    .filter(Boolean)
    .join(" ");

/** A Kubernetes event names its object beside the message, so two pods' equal lines stay apart. */
function kubernetesEvent(payload: Row, message: string): string {
  const obj = getCI(payload, "involvedObject");
  if (!isObject(obj)) return message;
  const target = [str(getCI(obj, "namespace")), str(getCI(obj, "name"))].filter(Boolean).join("/");
  return `${[str(getCI(obj, "kind")), target].filter(Boolean).join(" ")}: ${[str(getCI(payload, "reason")), message].filter(Boolean).join(": ")}`;
}

function loggedIn(rec: Row): Logged {
  const text = getCI(rec, "textPayload");
  if (typeof text === "string") return { message: text, fields: [] };
  const json = getCI(rec, "jsonPayload");
  const proto = getCI(rec, "protoPayload");
  const payload = isObject(json) ? json : isObject(proto) ? proto : {};
  const key = MESSAGE_KEYS.find((k) => getCI(payload, k) != null && str(getCI(payload, k)) !== "");
  const found = key ? getCI(payload, key) : undefined;
  const fields: [string, string][] = [];
  flatten(
    without(payload, (k) => CLOCK_KEYS.has(k) || k === key),
    fields,
  );
  if (key) {
    const line = typeof found === "object" ? canonicalJson(found) : str(found);
    return { message: kubernetesEvent(payload, line), fields };
  }
  // An App Engine request log: the request in its own fields, the application's lines under `line`.
  if (isObject(proto) && getCI(proto, "resource") && getCI(proto, "method")) {
    const words = requestWords(
      getCI(proto, "method"),
      getCI(proto, "resource"),
      getCI(proto, "status"),
      getCI(proto, "ip"),
    );
    return { message: words, fields };
  }
  return { message: "", fields };
}

/** The text one entry logged: its message, else its fields. */
export const gcpLogMessage = (rec: Row): string => loggedIn(rec).message;

// ───────────────────────────── which machine ─────────────────────────────

const label = (rec: Row, key: string): string => name(getCI(asRow(getPath(rec, "resource.labels")), key));
const asRow = (v: unknown): Row => (isObject(v) ? v : {});

/** The machine or workload that wrote the entry. An instance ID is shown as one, never as a name. */
export function gcpLogHost(rec: Row): string {
  const own = asRow(getCI(rec, "labels"));
  const vm = name(getCI(own, "compute.googleapis.com/resource_name")) || name(getCI(own, "instance_name"));
  const type = gcpResourceType(rec);
  if (type === "k8s_container" || type === "k8s_pod")
    return label(rec, "pod_name") || vm || label(rec, "node_name");
  if (type === "k8s_node") return label(rec, "node_name");
  if (type === "cloudsql_database") return label(rec, "database_id");
  if (type === "gce_instance") {
    const id = label(rec, "instance_id");
    return vm || (id ? `instance ID ${id}` : "");
  }
  return label(rec, "instance_name") || label(rec, "service_name") || label(rec, "function_name") || vm;
}

const PLACES: readonly [string, string][] = [
  ["cluster_name", "cluster"],
  ["namespace_name", "namespace"],
  ["container_name", "container"],
];

const HASH_WORD = /(?:sha-?(?:256|1)|md5|hash|checksum)\W{1,3}$/i;

/**
 * The indicators in one logged value. A bare 32-, 40- or 64-digit hex number in these logs is a container, sandbox
 * or trace ID, thousands to a file, so it counts as a file hash only where the line calls it one.
 */
function payloadIocs(value: string, sink: Map<string, SiemIoc>): void {
  const found = new Map<string, SiemIoc>();
  textIocs(value, found);
  const lower = value.toLowerCase();
  for (const ioc of found.values()) {
    const at = lower.indexOf(ioc.value.toLowerCase());
    if (ioc.type === "hash" && !HASH_WORD.test(value.slice(Math.max(0, at - 12), at))) continue;
    addIoc(sink, ioc.type, ioc.value, ioc.provenance);
  }
}

// ───────────────────────────── one entry ─────────────────────────────

/** An entry with no payload says only what its labels say (#4328). */
function emptyEntryWords(labels: unknown): string {
  const found: [string, string][] = [];
  if (isObject(labels)) flatten(labels, found);
  const words = found.map(([k, v]) => `${k}=${v}`).join(", ");
  return words ? `(empty entry) — labels: ${words}` : "(empty entry)";
}

export function mapGcpLogEntry(rec: Row, sink: Map<string, SiemIoc>): MappedEvent {
  const logged = loggedIn(rec);
  const http = asRow(getCI(rec, "httpRequest"));
  const ip = cleanIp(str(getCI(http, "remoteIp")));
  const request = requestWords(
    getCI(http, "requestMethod"),
    getCI(http, "requestUrl"),
    getCI(http, "status"),
    ip,
  );
  const labels = hasNoGcpPayload(rec) ? (getCI(rec, "labels") ?? null) : null;
  const fields = logged.fields.map(([k, v]) => `${k}=${v}`).join(", ");
  const text = [request, logged.message, fields].filter(Boolean).join(" — ") || emptyEntryWords(labels);

  // Indicators from the values only: the log name, the resource and the field names are the platform's words.
  genericIocs(logged.fields, sink);
  for (const value of [logged.message, ...logged.fields.map(([, v]) => v)]) payloadIocs(value, sink);
  if (ip) addIoc(sink, "ip", ip);

  const host = gcpLogHost(rec);
  const platform = name(getCI(rec, "severity")).toUpperCase();
  const places = PLACES.map(([key, word]) => [word, label(rec, key)]).filter(([, v]) => v);
  const where = [name(gcpResourceType(rec)), host, ...places.map((p) => p.join(" "))]
    .filter(Boolean)
    .join(", ");
  const head = `Google Cloud log ${gcpLogType(rec)}${platform && platform !== "DEFAULT" ? ` ${platform}` : ""} (${where}): `;

  // The key holds the whole payload, not the shown text: two lines that differ in one field are two rows.
  const payload = ["textPayload", "jsonPayload", "protoPayload", "httpRequest"].map((k) => {
    const v = getCI(rec, k);
    return isObject(v) ? without(v, (key) => CLOCK_KEYS.has(key)) : (v ?? null);
  });
  const observed = str(getCI(rec, "timestamp")) || str(getCI(rec, "receiveTimestamp"));
  const row: MappedEvent = {
    timestamp: normalizeTimeOrEmpty(observed),
    // Brackets go, so a logged line cannot print as one of this app's own "[note: …]" endings.
    description: boundedTextTo(head + stripNoteBrackets(oneLine(text)), DESCRIPTION_MAX),
    message: boundedTextTo(text, MESSAGE_MAX),
    severity: "Info" satisfies Severity,
    mitre: [],
    aggKey: boundedAggKey(
      `gcp-log|${gcpLogType(rec)}|${canonicalJson([gcpLogName(rec), getCI(rec, "resource") ?? null, host, platform, ...payload, ...(labels ? [labels] : [])])}`,
    ),
    sources: [GCP_LOG_SOURCE],
    ...(host ? { asset: host } : {}),
    ...(ip ? { srcIp: ip } : {}),
  };
  return withLoggedSecret(row, text);
}

/**
 * The rows of one Google Cloud record, chosen by the record and not by the file: a flow entry by the flow
 * mapper, an audit record by `audit`, anything else as an ordinary entry. No entry is dropped (#4305).
 */
export function gcpRecordRows(
  rec: Row,
  sink: Map<string, SiemIoc>,
  index: number,
  audit: (rec: Row, sink: Map<string, SiemIoc>, locator: string) => MappedEvent[],
): MappedEvent[] {
  const flow = isGcpFlowLogEntry(rec) ? mapGcpFlowEntry(rec, index, sink) : null;
  if (flow) return [flow];
  const rows = isGcpAuditRecord(rec) ? audit(rec, sink, `record:${index}`) : [];
  return rows.length || !isGcpLogEntry(rec) ? rows : [mapGcpLogEntry(rec, sink)];
}

/**
 * A flow-log file that also holds other Google Cloud logs, read over its whole text (#4305): detection saw its
 * first record only. The text is asked first, so a plain flow export is not parsed twice.
 */
export function holdsOtherGcpLogs(text: string): boolean {
  if (!/"logName"\s*:\s*"(?![^"]*(?:%2F|\/)vpc_flows")[^"]+"/i.test(text)) return false;
  return extractRecords(text).records.some((r) => isGcpLogEntry(r) && !isGcpFlowLogEntry(r));
}

// ───────────────────────────── a whole file's rows ─────────────────────────────

/**
 * A whole-file import's rows, aggregated and capped. Log entries give a row for each different line, so they
 * have their own cap and never push an audit row out of the import's.
 */
export function aggregateActivityRows(
  rows: MappedEvent[],
  opts: AggregateOptions,
): { events: SiemEvent[]; groups: number } {
  const isLog = (r: MappedEvent): boolean => r.sources?.[0] === GCP_LOG_SOURCE;
  const logs = rows.filter(isLog);
  if (!logs.length) return aggregateEvents(rows, opts);
  const cap = opts.maxEvents ?? (Number(process.env.DFIR_MAX_EVENTS) > 0 ? maxEventsDefault() : LOG_ROWS_MAX);
  const audit = aggregateEvents(
    rows.filter((r) => !isLog(r)),
    opts,
  );
  const plain = aggregateEvents(logs, { ...opts, maxEvents: cap });
  return { events: [...audit.events, ...plain.events], groups: audit.groups + plain.groups };
}
