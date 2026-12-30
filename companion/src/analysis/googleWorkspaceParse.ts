// The Google Workspace Admin SDK Reports parse (moved out of googleWorkspaceImport.ts, which maps one
// event, for the #3361 record-ledger gate). One activity record fans out into a row per event; the
// OAuth, Takeout and Drive-exposure summaries are built over the whole upload after the source-row cap.
//
// The gated parse (the import path, #3361) classifies every activity record against the case's record
// ledger before its events are aggregated, so a record an earlier, overlapping export already brought
// in is not counted again; identity is tenant + application + id.time + id.uniqueQualifier. Every row
// of a kept record carries that record's identity. The summaries read the new records only (the cloud
// importers' rule, #2301). Without a ledger the gated parse is the plain one.

import { sourceArtifactHash, stampSourceArtifactHash } from "./canonicalEvent.js";
import { workspaceCoverage } from "./cloudCoverageBuilders.js";
import type { CloudCoverageDraft } from "./cloudCoverage.js";
import { gwsOAuthLifecycles, GWS_LIFECYCLES_MAX } from "./gwsOAuthLifecycle.js";
import { gwsTakeoutLifecycles, GWS_TAKEOUT_MAX } from "./gwsTakeout.js";
import { gwsDriveExposureRows, GWS_EXPOSURE_MAX } from "./gwsDriveExposure.js";
import {
  extractRecords,
  aggregateEvents,
  isObject,
  getCI,
  getPath,
  str,
  type MappedEvent,
  type SiemIoc,
  maxEventsDefault,
} from "./siemImport.js";
import type { AggregateProvenance } from "./eventAggregate.js";
import {
  gradeEvent,
  isWorkspaceActivity,
  mapEvent,
  pageActivities,
  type GoogleWorkspaceImportOptions,
  type GoogleWorkspaceParseResult,
} from "./googleWorkspaceImport.js";
import { gateRows } from "./cloudRecordGate.js";
import { recordLeftUndated } from "./undatedTime.js";
import { createLineGate, type LineRecordLedger } from "./lineRecordGate.js";
import { createProviderIdentifier, gwsRecordId } from "./providerRecordIdentity.js";

type Row = Record<string, unknown>;

const EMPTY: GoogleWorkspaceParseResult = {
  events: [],
  iocs: [],
  total: 0,
  kept: 0,
  dropped: 0,
  groups: 0,
  summaries: 0,
  format: "empty",
  coverage: [],
  sigmaRowsMatched: 0,
};

interface ReadWorkspace {
  records: Row[];
  coverage: CloudCoverageDraft[];
  activities: Array<{ rec: Row; recordIndex: number }>;
}

// extractRecords unwraps the common containers, `items` among them. A text that is one activity is one
// record, but its own `events` list reads as such a container there: put the activity back (#4200).
// It opens no container in a file of several JSON values, so API pages saved one after another arrive
// whole there: take the activities out of each page (#4206).
function workspaceRecords(text: string): Row[] {
  const { records, format } = extractRecords(text);
  if (format === "ndjson" || format === "concatenated-json") return records.flatMap(pageActivities);
  if (format !== "events:events") return records;
  const root: unknown = JSON.parse(text); // this format means the whole text parsed as one object
  return isObject(root) && isWorkspaceActivity(root) ? [root] : records;
}

function readWorkspace(input: string, opts: GoogleWorkspaceImportOptions): ReadWorkspace | null {
  const trimmed = input.trim();
  if (!trimmed) return null;
  const records = workspaceRecords(trimmed);
  if (records.length === 0) return null;
  // Coverage (#1063): applicationName per tenant, over every record this upload states.
  const uploadId = sourceArtifactHash(input);
  const coverage = workspaceCoverage(records).map((d) => ({ ...d, uploadId }));
  const activities: ReadWorkspace["activities"] = [];
  records.forEach((raw, recordIndex) => {
    if (!isObject(raw)) opts.debug?.skipped("not_an_object");
    else if (!isWorkspaceActivity(raw)) opts.debug?.skipped("unrecognized_record");
    else activities.push({ rec: raw, recordIndex });
  });
  opts.onRecords?.(activities.map((a) => a.rec));
  return { records, coverage, activities };
}

/** The activity record's own time, as written (`id.time`). */
const recordTime = (rec: Row): string => str(getPath(rec, "id.time"));

/** One record's rows — one per event, each with its own locator. */
function mapRecord(
  rec: Row,
  recordIndex: number,
  sink: Map<string, SiemIoc>,
  opts: GoogleWorkspaceImportOptions,
  onSigma: () => void,
): MappedEvent[] {
  const events = getCI(rec, "events");
  const list = Array.isArray(events) ? events : [];
  if (list.length === 0) opts.debug?.skipped("no_events");
  return list.flatMap((e, eventIndex) => {
    if (!isObject(e)) {
      opts.debug?.skipped("not_an_object");
      return [];
    }
    const row = mapEvent(rec, e, sink, `record:${recordIndex}/event:${eventIndex}`);
    return [gradeEvent(row, rec, e, opts, onSigma)];
  });
}

function finishWorkspace(
  input: string,
  read: ReadWorkspace,
  summaryRecords: Row[],
  mapped: MappedEvent[],
  sink: Map<string, SiemIoc>,
  sigmaRows: number,
  opts: GoogleWorkspaceImportOptions,
  provenance?: AggregateProvenance,
): GoogleWorkspaceParseResult {
  if (sigmaRows) opts.debug?.observed("sigma_match", sigmaRows);
  const aggregated = aggregateEvents(mapped, {
    aggregate: opts.aggregate,
    minSeverity: opts.minSeverity,
    maxEvents: opts.maxEvents ?? maxEventsDefault(),
    ...(provenance ? { provenance } : {}),
  });
  const summary = (rows: MappedEvent[], max: number) =>
    aggregateEvents(rows, { aggregate: opts.aggregate, minSeverity: opts.minSeverity, maxEvents: max + 1 })
      .events;
  // The OAuth lifecycles (#983): built over every record of this export, appended AFTER the
  // source-row cap under their own bound — `maxEvents` bounds source rows, a summary never evicts
  // one, and `kept` / `dropped` / `groups` count source rows alone. Then the Takeout job lifecycles
  // (#931 item 11) and the Drive document-exposure joins (#1064), each under its own bound.
  const summaries = [
    ...summary(gwsOAuthLifecycles(summaryRecords), GWS_LIFECYCLES_MAX),
    ...summary(gwsTakeoutLifecycles(summaryRecords), GWS_TAKEOUT_MAX),
    ...summary(gwsDriveExposureRows(summaryRecords), GWS_EXPOSURE_MAX),
  ];
  const represented = aggregated.events.reduce((n, e) => n + (e.count ?? 1), 0);
  return {
    events: stampSourceArtifactHash([...aggregated.events, ...summaries], input),
    iocs: [...sink.values()].slice(0, opts.maxIocs ?? 5000),
    total: read.records.length,
    kept: aggregated.events.length,
    dropped: Math.max(0, mapped.length - represented),
    groups: aggregated.groups,
    summaries: summaries.length,
    format: mapped.length ? "google-workspace" : "empty",
    coverage: read.coverage,
    sigmaRowsMatched: sigmaRows,
  };
}

export function parseGoogleWorkspaceReport(
  input: string,
  opts: GoogleWorkspaceImportOptions = {},
): GoogleWorkspaceParseResult {
  const read = readWorkspace(input, opts);
  if (!read) return EMPTY;
  const sink = new Map<string, SiemIoc>();
  let sigmaRows = 0;
  let undatedTimes = 0;
  const mapped = read.activities.flatMap(({ rec, recordIndex }) => {
    const rows = mapRecord(rec, recordIndex, sink, opts, () => sigmaRows++);
    if (recordLeftUndated(recordTime(rec), rows)) undatedTimes++;
    return rows;
  });
  return { ...finishWorkspace(input, read, read.records, mapped, sink, sigmaRows, opts), undatedTimes };
}

/** The import path (#3361): see the header. */
export async function parseGoogleWorkspaceReportGated(
  input: string,
  opts: GoogleWorkspaceImportOptions & { recordLedger?: LineRecordLedger } = {},
): Promise<GoogleWorkspaceParseResult> {
  const ledger = opts.recordLedger;
  if (!ledger) return parseGoogleWorkspaceReport(input, opts);
  const read = readWorkspace(input, opts);
  if (!read) return EMPTY;
  const sink = new Map<string, SiemIoc>();
  const duplicates = new Set<number>();
  const mapped: MappedEvent[] = [];
  let sigmaRows = 0;
  let undatedTimes = 0;
  const gate = createLineGate<{ rec: Row; recordIndex: number }>(ledger, (a, verdict, identity) => {
    if (verdict === "duplicate") return void duplicates.add(a.recordIndex);
    const rows = mapRecord(a.rec, a.recordIndex, sink, opts, () => sigmaRows++);
    const gated = verdict && identity ? { identities: [identity], verdicts: [verdict] } : undefined;
    const kept = gateRows(gated, 0, rows);
    if (recordLeftUndated(recordTime(a.rec), kept)) undatedTimes++;
    mapped.push(...kept);
  });
  const identify = createProviderIdentifier("google-workspace");
  for (const a of read.activities) {
    gate.push(a, () => identify(a.rec, gwsRecordId(a.rec), recordTime(a.rec)));
    if (gate.full) await gate.drain();
  }
  await gate.drain();
  // A duplicate record is blanked in place for the summaries, so they read the new records only.
  const fresh = duplicates.size ? read.records.map((r, i) => (duplicates.has(i) ? {} : r)) : read.records;
  return {
    ...finishWorkspace(input, read, fresh, mapped, sink, sigmaRows, opts, ledger.provenance),
    undatedTimes,
  };
}
