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
import { boundedAggKey, boundedTextTo, stripNoteBrackets } from "./aggKey.js";
import type { ImportDebugRecorder } from "./importDebug.js";
import type { AggregateProvenance } from "./eventAggregate.js";
import { gateMappedRecords, type LineRecordLedger } from "./lineRecordGate.js";
import { createProviderIdentifier, k8sRecordId } from "./providerRecordIdentity.js";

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

const RBAC_RESOURCES = new Set(["clusterroles", "clusterrolebindings", "roles", "rolebindings"]);
const ANON_USERS = new Set(["system:anonymous", "system:unauthenticated"]);
const WRITE_VERBS = new Set(["create", "update", "patch", "delete", "deletecollection"]);

function truthy(v: unknown): boolean {
  return v === true || /^(true|1|yes)$/i.test(str(v).trim());
}

// k8s audit timestamps are RFC3339 with MICROSECOND precision (`…000000Z`); normalize to the
// millisecond ISO the rest of the timeline uses so ordering/rendering stays consistent.
function isoTime(raw: string): string {
  const n = normalizeTime(raw);
  const d = new Date(n);
  return Number.isNaN(d.getTime()) ? n : d.toISOString();
}

// A pod spec is "privileged" (container-escape risk) if any container runs privileged, or the pod
// shares the host's PID/network/IPC namespace or mounts a hostPath — the classic escape primitives.
function isPrivilegedPodSpec(reqObj: unknown): boolean {
  const spec = isObject(reqObj) ? getCI(reqObj, "spec") : undefined;
  if (!isObject(spec)) return false;
  if (truthy(getCI(spec, "hostPID")) || truthy(getCI(spec, "hostNetwork")) || truthy(getCI(spec, "hostIPC")))
    return true;
  const groups = [
    getCI(spec, "containers"),
    getCI(spec, "initContainers"),
    getCI(spec, "ephemeralContainers"),
  ];
  for (const g of groups) {
    if (!Array.isArray(g)) continue;
    for (const c of g) {
      const sc = isObject(c) ? getCI(c, "securityContext") : undefined;
      if (
        isObject(sc) &&
        (truthy(getCI(sc, "privileged")) || truthy(getPath(sc, "allowPrivilegeEscalation")))
      )
        return true;
      const caps = isObject(sc) ? getPath(sc, "capabilities.add") : undefined;
      if (Array.isArray(caps) && caps.some((x) => /^(sys_admin|all|net_admin|sys_ptrace)$/i.test(str(x))))
        return true;
    }
  }
  const volumes = getCI(spec, "volumes");
  if (Array.isArray(volumes) && volumes.some((v) => isObject(v) && getCI(v, "hostPath") != null)) return true;
  return false;
}

// 101 is how an exec, attach or port-forward that worked answers (protocol upgrade); 0 is no recorded result.
const succeeded = (code: number): boolean => code === 0 || code === 101 || (code >= 200 && code < 300);
const isRefused = (code: number): boolean => code === 401 || code === 403;

// The request itself names ClusterRole cluster-admin. A record without a body, or with a JSON Patch list
// (roleRef cannot be patched), does not say which role it is, so it is never guessed.
function grantsClusterAdmin(verb: string, resource: string, reqObj: unknown): boolean {
  if (!/^(?:create|update|patch)$/i.test(verb) || !/^(?:cluster)?rolebindings$/i.test(resource)) return false;
  const roleRef = isObject(reqObj) ? getCI(reqObj, "roleRef") : undefined;
  return (
    isObject(roleRef) &&
    str(getCI(roleRef, "kind")) === "ClusterRole" &&
    str(getCI(roleRef, "name")) === "cluster-admin"
  );
}

interface K8sGrade {
  severity: Severity;
  mitre: string[];
}

// The grade of a call, by its result (#4303). A refused call is an attempt: Low, with the techniques of the
// action it tried, so repeated attempts stay visible. A refused cluster-admin grant is Medium.
function classify(call: K8sCall, code: number): K8sGrade {
  const anonymous = ANON_USERS.has(call.username.toLowerCase());
  if (isRefused(code)) {
    const mitre = anonymous ? ["T1078"] : classifyAction(call).mitre;
    return { severity: call.clusterAdminGrant ? "Medium" : "Low", mitre };
  }
  // Anonymous / unauthenticated API access that SUCCEEDED — a serious exposure (T1078).
  if (anonymous) return { severity: succeeded(code) ? "High" : "Low", mitre: ["T1078"] };
  return classifyAction(call);
}

interface K8sCall {
  verb: string;
  resource: string;
  subresource: string;
  username: string;
  reqObj: unknown;
  clusterAdminGrant: boolean;
}

// Curated (verb, resource, subresource) → severity + MITRE. Everything not matched is Info evidence.
function classifyAction(call: K8sCall): K8sGrade {
  const v = call.verb.toLowerCase();
  const r = call.resource.toLowerCase();
  const sub = call.subresource.toLowerCase();

  // Shell into a running container (kubectl exec/attach) — T1609 Container Administration Command.
  if (sub === "exec" || sub === "attach") return { severity: "High", mitre: ["T1609"] };
  // Cluster secret access — T1552.007. Bulk (list) / destructive (delete) rank above a single read.
  if (r === "secrets") {
    return v === "list" || v === "delete" || v === "watch"
      ? { severity: "High", mitre: ["T1552.007"] }
      : { severity: "Medium", mitre: ["T1552.007"] };
  }
  // RBAC grant/modification — T1098. Cluster-wide roles/bindings outrank namespaced ones.
  if (RBAC_RESOURCES.has(r) && WRITE_VERBS.has(v)) {
    return r.startsWith("cluster")
      ? { severity: "Critical", mitre: ["T1098", "T1098.003"] }
      : { severity: "High", mitre: ["T1098.003"] };
  }
  // Privileged-pod creation (privileged container / host namespace / hostPath) — container escape.
  if (r === "pods" && (v === "create" || v === "update") && isPrivilegedPodSpec(call.reqObj)) {
    return { severity: "High", mitre: ["T1610", "T1611"] };
  }
  return { severity: "Info", mitre: [] };
}

const DESCRIPTION_MAX = 600;
const REASON_MAX = 80;

// The result a row ends with. Only a refusal says DENIED; any other failure keeps its code.
function resultSuffix(code: number, reason: string): string {
  if (code < 400) return "";
  const shown = `${code}${reason ? ` ${stripNoteBrackets(oneLine(reason)).slice(0, REASON_MAX)}` : ""}`;
  return isRefused(code) ? ` [DENIED: ${shown}]` : ` [${shown}]`;
}

/** auditID → the refusal the API server recorded for that request at any stage. */
type Refusals = ReadonlyMap<string, { code: number; reason: string }>;

function resultOf(rec: Row): { code: number; reason: string } {
  return {
    code: Number(getPath(rec, "responseStatus.code")) || 0,
    reason: str(getPath(rec, "responseStatus.reason")),
  };
}

// One request can be logged at several stages, and the first has no result yet. Without this, a refused
// request would also stand as a successful one. Stages split over two files are not joined.
function refusalsByRequest(records: readonly Row[]): Refusals {
  return new Map(
    records.flatMap((rec) => {
      const id = str(getCI(rec, "auditID"));
      const result = resultOf(rec);
      return id && isRefused(result.code) ? [[id, result] as const] : [];
    }),
  );
}

function mapRecord(
  rec: Row,
  sink: Map<string, SiemIoc>,
  refusals: Refusals,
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
  const own = resultOf(rec);
  const { code, reason } = own.code ? own : (refusals.get(str(getCI(rec, "auditID"))) ?? own);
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
  const call: K8sCall = { verb, resource, subresource, username, reqObj, clusterAdminGrant };
  const { severity, mitre } = classify(call, code);
  const refusedGrant = clusterAdminGrant && isRefused(code);

  if (ip) addIoc(sink, "ip", ip);

  const resLabel = subresource ? `${resource}/${subresource}` : resource || "?";
  let description = `K8s ${verb} ${resLabel}`;
  if (objName) description += ` "${objName}"`;
  if (namespace) description += ` in ${namespace}`;
  if (username) description += ` by ${oneLine(username).slice(0, 120)}`;
  if (ip) description += ` from ${ip}`;
  // The result is identity downstream too, so a long name is shortened before it, never the result.
  const suffix = `${refusedGrant ? " granting cluster-admin" : ""}${resultSuffix(code, reason)}`;
  description = `${boundedTextTo(description, DESCRIPTION_MAX - suffix.length)}${suffix}`;

  const received = str(getCI(rec, "requestReceivedTimestamp"));
  const stage = received ? "" : str(getCI(rec, "stageTimestamp"));
  if (received || stage) debug?.field("timestamp", received ? "requestReceivedTimestamp" : "stageTimestamp");
  return {
    timestamp: isoTime(received || stage),
    description,
    severity,
    mitre,
    // Include the object name so distinct objects (a privileged vs a normal pod) stay separate rows;
    // repeated identical requests against the SAME object still aggregate, per caller (splitByCaller).
    // Keyed by the record's OWN code: a request logged at two stages is not counted as two refusals.
    aggKey: boundedAggKey(
      `k8s|${verb}|${resLabel}|${namespace}|${objName}|${username}|${own.code}|${code}${refusedGrant ? "|cluster-admin" : ""}`.toLowerCase(),
    ),
    sources: ["Kubernetes Audit"],
    ...(callers.length
      ? { labelAddresses: callers.map((address) => ({ address, role: "source" as const })) }
      : {}),
  };
}

// No verb or no objectRef: the record is never mapped (#1736).
function mapOrSkip(
  rec: Row,
  sink: Map<string, SiemIoc>,
  refusals: Refusals,
  debug?: ImportDebugRecorder,
): MappedEvent | null {
  const m = mapRecord(rec, sink, refusals, debug);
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
  const { events, groups } = aggregateEvents(rows, {
    aggregate: opts.aggregate,
    minSeverity: opts.minSeverity,
    maxEvents: opts.maxEvents ?? maxEventsDefault(),
    ...(provenance ? { provenance } : {}),
  });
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
  const refusals = refusalsByRequest(records);
  const mapped = records.flatMap((rec) => mapOrSkip(rec, iocSink, refusals, opts.debug) ?? []);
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
  const refusals = refusalsByRequest(records);
  const identify = createProviderIdentifier("k8s-audit");
  const time = (rec: Row): string =>
    str(getCI(rec, "requestReceivedTimestamp")) || str(getCI(rec, "stageTimestamp"));
  const { rows, duplicates } = await gateMappedRecords(
    opts.recordLedger,
    records,
    (rec) => identify(rec, k8sRecordId(rec), time(rec)),
    (rec) => mapOrSkip(rec, iocSink, refusals, opts.debug),
  );
  return finishK8s(records.length, rows, iocSink, opts, duplicates, opts.recordLedger.provenance);
}
