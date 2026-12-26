// Deterministic importer for Microsoft Graph request logs (#3689): MicrosoftGraphActivityLogs (Log
// Analytics) and GraphAPIAuditEvents (Defender XDR advanced hunting). No AI call.
//
// One row per request, graded by graphActivityGrade.ts. Reads are Info and aggregate: repeated
// identical reads (same caller, app, address, method, endpoint and outcome) become one counted row
// in the super-timeline, so a busy tenant's tens of thousands of portal reads stay a few thousand
// rows. A graded change keeps one row per request, with its own token id, sign-in id and request
// id, so it can be tied to the sign-in that issued the token.
//
// The request URI is caller-chosen text. The query string ($filter, $search values) is kept out of
// the description, the aggregation key and the message — the content tagger reads the message, and a
// search for "mimikatz" is not a run of it. Only the parameter names are kept; the values stay in the
// stored evidence file. Bulk mailbox / drive reads are summarised by graphBulkRead.ts.

import type { Severity } from "./stateTypes.js";
import { boundedAggKey, boundedTextTo } from "./aggKey.js";
import {
  addIoc,
  aggregateEvents,
  cleanIp,
  getCI,
  maxEventsDefault,
  oneLine,
  str,
  type MappedEvent,
  type SiemEvent,
  type SiemIoc,
} from "./siemImport.js";
import { createCanonicalEvent, type CanonicalEventEnvelope } from "./canonicalEvent.js";
import { withSourceArtifactHash } from "./canonicalArtifactHash.js";
import type { ImportDebugRecorder } from "./importDebug.js";
import { isUnreadableTime, normalizeTimeOrEmpty, undatedTimeClause } from "./undatedTime.js";
import { gateRows, isDuplicateRecord, type CloudRecordParseOptions } from "./cloudRecordGate.js";
import type { CloudCoverageDraft } from "./cloudCoverage.js";
import type { JsonRepairs } from "./tolerantJson.js";
import { readCloudRecords } from "./cloudRecords.js";
import {
  GRAPH_ACTIVITY_SOURCE,
  graphActor,
  graphPathTemplate,
  isGraphActivityRecord,
  readGraphRequest,
  statusClass,
  type GraphRequest,
} from "./graphActivityRecord.js";
import { gradeGraphRequest, type GraphGrade } from "./graphActivityGrade.js";
import { graphBulkReadSummaries } from "./graphBulkRead.js";

type Row = Record<string, unknown>;

export { GRAPH_ACTIVITY_SOURCE };
const PATH_MAX = 300;
const MESSAGE_MAX = 2000;

export interface GraphActivityImportOptions extends CloudRecordParseOptions {
  aggregate?: boolean;
  minSeverity?: Severity;
  maxEvents?: number;
  maxIocs?: number;
  debug?: ImportDebugRecorder;
}

export interface GraphActivityParseResult {
  events: SiemEvent[];
  iocs: SiemIoc[];
  total: number;
  kept: number;
  dropped: number;
  groups: number;
  format: string; // "graph-activity" | "empty"
  coverage: CloudCoverageDraft[]; // always empty
  repairs?: JsonRepairs;
  /** Records that are not Graph requests, never mapped. */
  unrecognized: number;
  /** Requests kept undated because their time is not a time (#3783). */
  undatedTimes: number;
  mapped?: MappedEvent[];
  rowRecords?: number[];
}

const clean = (v: string, max: number): string => boundedTextTo(oneLine(v), max);

function statusWords(r: GraphRequest): string {
  const cls = statusClass(r.status);
  if (cls === "unknown") return " [status unknown]";
  if (cls === "fail") return ` failed (${r.status})`;
  return "";
}

function describe(r: GraphRequest, template: string, grade: GraphGrade, actor: string, ip: string): string {
  const who = actor ? ` by ${actor}` : "";
  const app = r.appId ? ` via app ${r.appId}` : "";
  const from = ip ? ` from ${ip}` : "";
  const op = grade.read ? "" : ` — ${grade.op}`;
  return clean(
    `Graph API ${r.method} ${clean(template, PATH_MAX)}${op}${who}${app}${from}${statusWords(r)}`,
    600,
  );
}

/** The detail an analyst ties a request to its sign-in with; ids presented as the first of a group when it aggregates. */
function detail(r: GraphRequest, grade: GraphGrade, perRequest: boolean): string {
  const first = perRequest ? "" : "first request of the group: ";
  const parts = [
    `${r.method} ${clean(r.path, PATH_MAX)}`,
    r.queryParams.length ? `query parameters ${r.queryParams.join(", ")} (values not kept)` : "",
    `status ${r.status ?? "unknown"}`,
    `table ${r.table}`,
    r.userId ? `user ${r.userId}` : "",
    r.servicePrincipalId ? `service principal ${r.servicePrincipalId}` : "",
    r.appId ? `app ${r.appId}` : "",
    r.scopes ? `scopes ${clean(r.scopes, 400)}` : "",
    r.roles ? `roles ${clean(r.roles, 400)}` : "",
    r.userAgent ? `user agent ${clean(r.userAgent, 200)}` : "",
    r.location ? `region ${r.location}` : "",
    r.responseSize ? `response ${r.responseSize} bytes` : "",
    r.tokenId ? `${first}token ${r.tokenId}` : "",
    r.signInId ? `${first}sign-in ${r.signInId}` : "",
    r.sessionId ? `${first}session ${r.sessionId}` : "",
    r.requestId ? `${first}request ${r.requestId}` : "",
    r.operationId && r.operationId !== r.requestId ? `${first}operation ${r.operationId}` : "",
    grade.read ? "" : `classified as: ${grade.op}`,
  ];
  return clean(parts.filter(Boolean).join("; "), MESSAGE_MAX);
}

/**
 * One Graph request record → one row, or null when it is not a usable request. `seenKeys` (the
 * whole-file path) skips the canonical envelope of a row whose aggregation group already has one:
 * the aggregator keeps the group's first envelope, and building one per read was most of the cost of
 * a 50,000-request export.
 */
export function mapGraphRequest(
  rec: Row,
  sink: Map<string, SiemIoc>,
  index: number,
  seenKeys?: Set<string>,
): MappedEvent | null {
  const r = readGraphRequest(rec);
  if (!r.method || r.path === "/") return null;
  const template = graphPathTemplate(r.path);
  const grade = gradeGraphRequest(r.method, template, r.status);
  const actor = graphActor(r);
  const ip = cleanIp(r.ip);
  if (ip) addIoc(sink, "ip", ip);
  const timestamp = normalizeTimeOrEmpty(r.time);
  // Medium and above: one row per request. Reads and minor changes: one row per identical request.
  const perRequest = grade.severity !== "Info" && grade.severity !== "Low";
  const cls = statusClass(r.status);
  const keyParts = ["graph", actor.id, r.appId, ip, r.method, template, cls];
  if (perRequest) keyParts.push(r.requestId || `record:${index}`);
  const aggKey = boundedAggKey(keyParts.join("|").toLowerCase());
  const repeat = !!seenKeys && seenKeys.has(aggKey);
  seenKeys?.add(aggKey);
  return {
    timestamp,
    description: describe(r, template, grade, actor.id, ip),
    severity: grade.severity,
    mitre: grade.mitre,
    aggKey,
    ...(perRequest && r.requestId ? { sourceRecordId: boundedAggKey(`graph:${r.requestId}`) } : {}),
    message: detail(r, grade, perRequest),
    sources: [GRAPH_ACTIVITY_SOURCE],
    ...(ip ? { srcIp: ip } : {}),
    ...(repeat ? {} : { canonical: canonicalOf(r, template, actor, ip, cls, timestamp, index) }),
  };
}

function canonicalOf(
  r: GraphRequest,
  template: string,
  actor: ReturnType<typeof graphActor>,
  ip: string,
  cls: ReturnType<typeof statusClass>,
  timestamp: string,
  index: number,
): CanonicalEventEnvelope {
  return createCanonicalEvent({
    event: {
      category: "cloud",
      type: "graph-request",
      action: `${r.method} ${clean(template, PATH_MAX)}`,
      outcome: cls === "ok" || cls === "redirect" ? "success" : cls === "fail" ? "failure" : "unknown",
    },
    ...(actor.id ? { actor: { kind: "account", name: actor.id } } : {}),
    // The address Graph's own front end saw the request come from (#1265: edge-observed).
    ...(ip ? { network: { source: { address: ip, provenance: "edge-observed" } } } : {}),
    cloud: {
      provider: "azure",
      ...(r.tenantId ? { tenant: r.tenantId } : {}),
      ...(actor.id ? { principalId: actor.id, principalType: actor.kind } : {}),
      resource: clean(template, PATH_MAX),
    },
    ...(r.tokenId ? { authentication: { credentialId: r.tokenId, mechanism: "oauth" } } : {}),
    ...(r.sessionId ? { session: { id: r.sessionId } } : {}),
    time: { observed: r.time, normalized: timestamp },
    evidence: { rawRecords: [{ source: "graph-activity", locator: `record:${index}` }] },
    producer: {
      importer: "graph-activity",
      parserVersion: "1",
      mappingVersion: "graph-activity-v1",
      ruleVersions: ["graph-activity-v1"],
    },
  });
}

/** Read a Graph request export: JSON array, JSON Lines, or a CSV of either table. */
export function readGraphActivityRecords(text: string): { records: Row[]; repairs?: JsonRepairs } {
  const { records, repairs } = readCloudRecords(text);
  return { records, repairs };
}

/** Parse a Graph request export (or the records the ingest layer pre-read). */
export function parseGraphActivity(
  text: string,
  opts: GraphActivityImportOptions = {},
): GraphActivityParseResult {
  const { records, repairs } = opts.records
    ? { records: opts.records, repairs: opts.repairs }
    : readGraphActivityRecords(text);
  const total = records.length;
  const gate = opts.recordGate;
  const indexBase = opts.recordIndexBase ?? 0;
  const sink = new Map<string, SiemIoc>();
  const mapped: MappedEvent[] = [];
  const rowRecords: number[] = [];
  let unrecognized = 0;
  let undatedTimes = 0;
  // A streamed batch keeps every row's envelope: its rows may be written to the super-timeline one by one.
  const seenKeys = opts.rowsOnly ? undefined : new Set<string>();
  records.forEach((rec, i) => {
    if (isDuplicateRecord(gate, i)) return;
    const row = isGraphActivityRecord(rec) ? mapGraphRequest(rec, sink, indexBase + i, seenKeys) : null;
    if (!row) {
      unrecognized++;
      opts.debug?.skipped("unrecognized_record");
      return;
    }
    for (const g of gateRows(gate, i, [row])) {
      // Only an empty time needs the raw text read again: the rare case, not every request.
      if (!g.timestamp && isUnreadableTime(readGraphRequest(rec).time, g.timestamp)) {
        undatedTimes++;
        opts.debug?.observed("empty_timestamp");
      }
      mapped.push(g);
      rowRecords.push(i);
    }
  });
  const iocs = [...sink.values()].slice(0, opts.maxIocs ?? 5000);
  const base = { iocs, total, coverage: [], repairs, unrecognized, undatedTimes };
  const format = mapped.length ? "graph-activity" : "empty";
  if (opts.rowsOnly)
    return { ...base, events: [], kept: 0, dropped: 0, groups: 0, format, mapped, rowRecords };
  const summaries = graphBulkReadSummaries(records.filter((_, i) => !isDuplicateRecord(gate, i)));
  if (!mapped.length && !summaries.length)
    return { ...base, events: [], kept: 0, dropped: total, groups: 0, format };
  const aggregated = aggregateEvents(mapped, {
    aggregate: opts.aggregate,
    minSeverity: opts.minSeverity,
    maxEvents: opts.maxEvents ?? maxEventsDefault(),
    provenance: opts.provenance,
  });
  const represented = aggregated.events.reduce((n, e) => n + (e.count ?? 1), 0);
  const result = {
    ...base,
    events: [...aggregated.events, ...summaries],
    kept: aggregated.events.length,
    dropped: Math.max(0, total - represented),
    groups: aggregated.groups,
    format,
  };
  return withSourceArtifactHash(result, text); // the streamed import passes no text (#4228)
}

/** The import note's extra clauses: records that were not Graph requests, and undated ones (#3783). */
export function graphActivityNoteDetail(
  r: Pick<GraphActivityParseResult, "unrecognized"> & Partial<Pick<GraphActivityParseResult, "undatedTimes">>,
): string {
  const unread = r.unrecognized ? `${r.unrecognized} record(s) that are not Graph requests, not read` : "";
  return [unread, undatedTimeClause(r.undatedTimes ?? 0)].filter(Boolean).join(", ");
}

/** Whether a record is a Graph request (for the stream provider's facts). */
export function graphFacts(rec: Row): { rule: string; actor: string; ip: string } {
  const r = readGraphRequest(rec);
  return {
    rule: `${r.method} ${graphPathTemplate(r.path)}`,
    actor: graphActor(r).id,
    ip: cleanIp(str(getCI(rec, "IPAddress")) || str(getCI(rec, "IpAddress"))),
  };
}
