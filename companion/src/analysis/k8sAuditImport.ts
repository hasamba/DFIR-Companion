// Deterministic importer for Kubernetes API-server AUDIT LOGS (`audit.k8s.io`) — the first
// container-orchestration ingest path; no AI call.
//
// The API server writes one JSON `Event` object per request (JSON-lines, a `{ kind: "EventList",
// items: [...] }` batch, or a plain array — all unwrapped by `extractRecords`). Each event carries
// no maliciousness verdict, so — like the AWS/GCP/Azure importers — severity is DERIVED from the
// request: a curated map of high-signal `(verb, resource, subresource)` tuples → severity + MITRE
// (pod exec/attach, secret access, RBAC changes, privileged-pod creation, anonymous API access).
// Everything else is Info evidence, keeping the timeline signal-rich on a mostly-benign control
// plane. Sourced from the Anthropic-Cybersecurity-Skills `analyzing-kubernetes-audit-logs`
// (Apache-2.0) detection taxonomy; consumed as a VERDICT OVERLAY, NOT re-implemented as a detection
// engine. The event reads its OWN time (`requestReceivedTimestamp`), never the import time.

import { parseBsdTime } from "./bsdTime.js";
import type { Severity } from "./stateTypes.js";
import {
  extractRecords,
  aggregateEvents,
  cleanIp,
  addIoc,
  str,
  isObject,
  getCI,
  getPath,
  oneLine,
  normalizeTime,
  type MappedEvent,
  type SiemEvent,
  type SiemIoc,
  maxEventsDefault,
} from "./siemImport.js";
import { classify, grantsClusterAdmin, isRefused, type K8sCall, type K8sGrade } from "./k8sGrade.js";
import { hostAccessFacts, isRoutineWorkloadWrite } from "./k8sHostAccess.js";
import { boundedAggKey, boundedTextTo, stripNoteBrackets } from "./aggKey.js";
import type { ImportDebugRecorder } from "./importDebug.js";
import type { AggregateProvenance } from "./eventAggregate.js";
import { gateMappedRecords, type LineRecordLedger } from "./lineRecordGate.js";
import { createProviderIdentifier, k8sRecordId } from "./providerRecordIdentity.js";
import { completeK8sRow, k8sRowDraft } from "./k8sRowCanonical.js";

type Row = Record<string, unknown>;

export interface K8sAuditImportOptions {
  aggregate?: boolean;
  minSeverity?: Severity;
  maxEvents?: number;
  maxIocs?: number;
  /** This attempt's import debug recorder (#1736): decisions and counts only, never row content. */
  debug?: ImportDebugRecorder;
}

export interface K8sAuditParseResult {
  events: SiemEvent[];
  iocs: SiemIoc[];
  total: number;
  kept: number;
  dropped: number;
  groups: number;
  format: string; // "k8s-audit" | "empty"
}

// k8s audit timestamps are RFC3339 with MICROSECOND precision (`…000000Z`); normalize to the
// millisecond ISO the rest of the timeline uses so ordering/rendering stays consistent.
function isoTime(raw: string): string {
  const n = normalizeTime(raw);
  // No year: left as written for the shared yearless rule (recordedTime.ts). Date would say 2001.
  if (parseBsdTime(n, 2000)) return n;
  const d = new Date(n);
  return Number.isNaN(d.getTime()) ? n : d.toISOString();
}

const DESCRIPTION_MAX = 600;
const REASON_MAX = 80;

// The result a row ends with. Only a refusal says DENIED; any other failure keeps its code.
function resultSuffix(code: number, reason: string): string {
  if (code < 400) return "";
  const shown = `${code}${reason ? ` ${stripNoteBrackets(oneLine(reason)).slice(0, REASON_MAX)}` : ""}`;
  return isRefused(code) ? ` [DENIED: ${shown}]` : ` [${shown}]`;
}

const ACTOR_MAX = 80;
const GROUPS_MAX = 100;
const CLAUSE_MIN = 60;
const TARGET_MIN = 100;

// `kubectl --as` / `--as-group`: the account and groups the call ran as. Both are words the caller chose.
function impersonationOf(rec: Row): { words: string; key: string; name: string } {
  const who = getCI(rec, "impersonatedUser");
  const name = isObject(who) ? str(getCI(who, "username")) : "";
  if (!isObject(who) || !name) return { words: "", key: "", name: "" };
  const listed = getCI(who, "groups");
  const groups = (Array.isArray(listed) ? listed : []).map(str).filter(Boolean).sort();
  const clean = (v: string, max: number): string => boundedTextTo(stripNoteBrackets(oneLine(v)), max);
  // Every signed-in account is in system:authenticated, so it says nothing.
  const shown = groups.filter((g) => g !== "system:authenticated");
  shown.sort((a, b) => Number(b === "system:masters") - Number(a === "system:masters"));
  const inGroups = shown.length ? ` (groups ${clean(shown.join(", "), GROUPS_MAX)})` : "";
  return {
    words: ` impersonating ${clean(name, ACTOR_MAX)}${inGroups}`,
    key: `|as:${JSON.stringify([name, groups])}`,
    name,
  };
}

// The result is identity downstream too, so a long name is shortened before it, never the result. With an
// impersonation the caller and address are kept whole as well: the clause is words the caller chose, and it
// gives way after the object name.
function describe(target: string, origin: string, clause: string, tail: string): string {
  if (!clause) return `${boundedTextTo(target + origin, DESCRIPTION_MAX - tail.length)}${tail}`;
  const fixed = origin.length + tail.length;
  const room = DESCRIPTION_MAX - fixed - Math.min(target.length, TARGET_MIN);
  const shown = boundedTextTo(clause, Math.max(CLAUSE_MIN, room));
  return `${boundedTextTo(target, DESCRIPTION_MAX - fixed - shown.length)}${origin}${shown}${tail}`;
}

const codeOf = (rec: Row): number => Number(getPath(rec, "responseStatus.code")) || 0;
const auditIdOf = (rec: Row): string => str(getCI(rec, "auditID"));
const isMappable = (rec: Row): boolean => !!str(getCI(rec, "verb")) && isObject(getCI(rec, "objectRef"));

// One request can be logged at several stages, and the first has no result yet. When the file also holds
// the refusal, that record stands for the request and the first adds no row: it would read as a call that
// worked, and would hide the count of repeated refusals. Stages split over two files are not joined.
function refusedRequests(records: readonly Row[]): ReadonlySet<string> {
  return new Set(
    records.filter((r) => isRefused(codeOf(r)) && isMappable(r)).flatMap((r) => auditIdOf(r) || []),
  );
}

function mapRecord(
  rec: Row,
  index: number,
  sink: Map<string, SiemIoc>,
  debug?: ImportDebugRecorder,
): MappedEvent | null {
  const verb = str(getCI(rec, "verb"));
  const objectRef = getCI(rec, "objectRef");
  if (!verb || !isObject(objectRef)) return null;

  const resource = str(getCI(objectRef, "resource"));
  const subresource = str(getCI(objectRef, "subresource"));
  const namespace = str(getCI(objectRef, "namespace"));
  const objName = str(getCI(objectRef, "name"));
  const username = str(getPath(rec, "user.username"));
  const acting = impersonationOf(rec);
  const code = codeOf(rec);
  const reason = str(getPath(rec, "responseStatus.reason"));
  const reqObj = getCI(rec, "requestObject");

  const ips = getCI(rec, "sourceIPs");
  const rawIp = Array.isArray(ips) ? str(ips[0]) : str(getCI(rec, "sourceIPs"));
  const ip = cleanIp(rawIp);
  // Every address the API server recorded: the first can be a forwarded header the caller wrote, the last
  // is the connection itself (#4029).
  const callers = [
    ...new Set((Array.isArray(ips) ? ips : [ips]).map((v) => cleanIp(str(v))).filter(Boolean)),
  ];

  const clusterAdminGrant = grantsClusterAdmin(verb, resource, reqObj);
  const group = getCI(objectRef, "apiGroup");
  const write = { verb, resource, subresource, ...(group === undefined ? {} : { group: str(group) }) };
  const hostAccess = hostAccessFacts({
    ...write,
    request: reqObj,
    response: isRefused(code) ? undefined : getCI(rec, "responseObject"),
  });
  const call: K8sCall = { verb, resource, subresource, username, hostAccess, clusterAdminGrant };
  const routine = !isRefused(code) && isRoutineWorkloadWrite(write, username, namespace);
  const { severity, mitre }: K8sGrade = routine ? { severity: "Info", mitre: [] } : classify(call, code);
  const refusedGrant = clusterAdminGrant && isRefused(code);

  if (ip) addIoc(sink, "ip", ip);

  const resLabel = subresource ? `${resource}/${subresource}` : resource || "?";
  let description = `K8s ${verb} ${resLabel}`;
  if (objName) description += ` "${objName}"`;
  if (namespace) description += ` in ${namespace}`;
  const by = username ? ` by ${oneLine(username).slice(0, 120)}` : "";
  const origin = `${by}${ip ? ` from ${ip}` : ""}`;
  const access = hostAccess.length ? ` with host access: ${hostAccess.join(", ")}` : "";
  const tail = `${access}${refusedGrant ? " granting cluster-admin" : ""}${resultSuffix(code, reason)}`;
  description = describe(description, origin, acting.words, tail);

  const received = str(getCI(rec, "requestReceivedTimestamp"));
  const stage = received ? "" : str(getCI(rec, "stageTimestamp"));
  if (received || stage) debug?.field("timestamp", received ? "requestReceivedTimestamp" : "stageTimestamp");
  const timestamp = isoTime(received || stage);
  return {
    timestamp,
    description,
    severity,
    mitre,
    // Include the object name so distinct objects (a privileged vs a normal pod) stay separate rows;
    // repeated identical requests against the SAME object still aggregate, per caller (splitByCaller).
    aggKey: boundedAggKey(
      `k8s|${verb}|${resLabel}|${namespace}|${objName}|${username}|${code}${refusedGrant ? "|cluster-admin" : ""}${hostAccess.length ? `|${[...hostAccess].sort().join(",")}` : ""}`.toLowerCase() +
        acting.key,
    ),
    sources: ["Kubernetes Audit"],
    canonical: k8sRowDraft({
      verb,
      resource: resLabel,
      namespace,
      name: objName,
      username,
      impersonated: acting.name,
      code,
      observed: received || stage,
      normalized: timestamp,
      auditId: auditIdOf(rec),
      index,
    }),
    ...(callers.length
      ? { labelAddresses: callers.map((address) => ({ address, role: "source" as const })) }
      : {}),
  };
}

// No verb or no objectRef: the record is never mapped (#1736).
function mapOrSkip(
  rec: Row,
  index: number,
  sink: Map<string, SiemIoc>,
  refused: ReadonlySet<string>,
  debug?: ImportDebugRecorder,
): MappedEvent | null {
  if (codeOf(rec) === 0 && refused.has(auditIdOf(rec))) {
    debug?.skipped("earlier_stage_of_refused_request");
    return null;
  }
  const m = mapRecord(rec, index, sink, debug);
  if (!m) debug?.skipped("missing_required_field");
  return m;
}

/** One request keeps a row per caller address up to this many; above it, one row counts them. */
export const K8S_CALLER_ROWS_MAX = 10;

/** The address the row's text shows. */
const callerOf = (row: MappedEvent): string => row.labelAddresses?.[0]?.address ?? "";

/**
 * Key each request by its caller (#4149), so one machine's activity is never told under another's
 * address and time. Above K8S_CALLER_ROWS_MAX callers the request is one row whose text counts them —
 * on every member, since a more severe one replaces the shown text. Works on the row's own `aggKey`,
 * after the ledger gate and past the key's length cut, so a conflicting record stays apart.
 */
function splitByCaller(rows: readonly MappedEvent[]): MappedEvent[] {
  const callers = new Map<string, Set<string>>();
  for (const row of rows) {
    const caller = callerOf(row);
    if (caller) callers.set(row.aggKey, (callers.get(row.aggKey) ?? new Set<string>()).add(caller));
  }
  return rows.map((row) => {
    const caller = callerOf(row);
    if (!caller) return row;
    const n = callers.get(row.aggKey)?.size ?? 0;
    if (n <= K8S_CALLER_ROWS_MAX) return { ...row, aggKey: `${row.aggKey}|${caller}` };
    return {
      ...row,
      description: row.description.replace(` from ${caller}`, ` from ${n} different addresses`),
      aggKey: `${row.aggKey}|callers`,
    };
  });
}

function finishK8s(
  total: number,
  mapped: MappedEvent[],
  iocSink: Map<string, SiemIoc>,
  opts: K8sAuditImportOptions,
  duplicates = 0,
  provenance?: AggregateProvenance,
): K8sAuditParseResult {
  if (mapped.length === 0) {
    return {
      events: [],
      iocs: [],
      total,
      kept: 0,
      dropped: total - duplicates,
      groups: 0,
      format: duplicates ? "k8s-audit" : "empty",
    };
  }
  // With no aggregation every record is its own row and keeps its own caller.
  const rows = opts.aggregate === false ? mapped : splitByCaller(mapped);
  const { events: kept, groups } = aggregateEvents(rows, {
    aggregate: opts.aggregate,
    minSeverity: opts.minSeverity,
    maxEvents: opts.maxEvents ?? maxEventsDefault(),
    ...(provenance ? { provenance } : {}),
  });
  const events = kept.map(completeK8sRow);
  const represented = events.reduce((n, e) => n + (e.count ?? 1), 0);
  return {
    events,
    iocs: [...iocSink.values()].slice(0, opts.maxIocs ?? 5000),
    total,
    kept: events.length,
    // A record the ledger skipped as already imported is not "dropped" (#3361).
    dropped: Math.max(0, total - duplicates - represented),
    groups,
    format: "k8s-audit",
  };
}

const EMPTY: K8sAuditParseResult = {
  events: [],
  iocs: [],
  total: 0,
  kept: 0,
  dropped: 0,
  groups: 0,
  format: "empty",
};

export function parseK8sAudit(text: string, opts: K8sAuditImportOptions = {}): K8sAuditParseResult {
  const { records } = extractRecords(text);
  if (records.length === 0) return EMPTY;
  const iocSink = new Map<string, SiemIoc>();
  const refused = refusedRequests(records);
  const mapped = records.flatMap((rec, i) => mapOrSkip(rec, i, iocSink, refused, opts.debug) ?? []);
  return finishK8s(records.length, mapped, iocSink, opts);
}

/**
 * The import path (#3361): every audit Event is classified against the case's record ledger before it
 * is aggregated, so an Event an earlier, overlapping export already brought in is not counted again.
 * Identity is auditID + stage. Without a ledger this is parseK8sAudit.
 */
export async function parseK8sAuditGated(
  text: string,
  opts: K8sAuditImportOptions & { recordLedger?: LineRecordLedger } = {},
): Promise<K8sAuditParseResult> {
  if (!opts.recordLedger) return parseK8sAudit(text, opts);
  const { records } = extractRecords(text);
  if (records.length === 0) return EMPTY;
  const iocSink = new Map<string, SiemIoc>();
  const refused = refusedRequests(records);
  const identify = createProviderIdentifier("k8s-audit");
  const time = (rec: Row): string =>
    str(getCI(rec, "requestReceivedTimestamp")) || str(getCI(rec, "stageTimestamp"));
  const { rows, duplicates } = await gateMappedRecords(
    opts.recordLedger,
    records.keys(),
    (i) => identify(records[i], k8sRecordId(records[i]), time(records[i])),
    (i) => mapOrSkip(records[i], i, iocSink, refused, opts.debug),
  );
  return finishK8s(records.length, rows, iocSink, opts, duplicates, opts.recordLedger.provenance);
}
