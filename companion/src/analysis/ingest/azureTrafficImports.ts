// Import Azure Network Watcher traffic analytics exports (#3693): NTANetAnalytics flows,
// NTAIpDetails threat intelligence, NTATopologyDetails reference rows. Deterministic (no AI call).
// A small upload is parsed from its text; a large one is read from the stored file one line at a time
// (routes/importWindowsLogStream.ts decides). Both are gated against the case's record ledger and
// committed through the Azure VNet flow import's own plan -> merge -> settle lifecycle.

import { parseAzureTraffic, parseAzureTrafficFile } from "../azureTrafficFile.js";
import { AZURE_TRAFFIC_SOURCE, type AzureTrafficParseResult } from "../azureTrafficAnalytics.js";
import { deltaSchema } from "../responseSchema.js";
import { applySeverityFloor } from "../severityFloor.js";
import type { InvestigationState, Severity } from "../stateTypes.js";
import type { ImportDebugRecorder } from "../importDebug.js";
import { describeFloor } from "./floorNote.js";
import { abortIfCancelled, noteEmptyImport } from "./importState.js";
import { infoOverflow, overflowClause, prepareOverflow, type OverflowWrite } from "./azureTrafficOverflow.js";
import type { ImportContext } from "./importContext.js";
import { recordCounts, recordParsedImport } from "./parsedDebug.js";
import {
  finishLedgerPlan,
  ledgerClauses,
  ledgerOpt,
  planLogRecords,
  saveAndSettle,
  type LogRecordPlan,
} from "./logRecordIngest.js";

export interface AzureTrafficImportOptions {
  label: string;
  idPrefix: string;
  importedAt: string;
  minSeverity?: Severity;
  debug?: ImportDebugRecorder;
  onProgress?: (done: number, total: number) => void | Promise<void>;
  signal?: AbortSignal;
}

export async function importAzureTraffic(
  ctx: ImportContext,
  caseId: string,
  text: string,
  opts: AzureTrafficImportOptions,
): Promise<InvestigationState> {
  const plan = planLogRecords(ctx, caseId, opts.idPrefix);
  return commitAzureTraffic(ctx, caseId, await parseAzureTraffic(text, ledgerOpt(plan)), plan, opts);
}

/** The same import read from the stored evidence file, one line at a time. */
export async function importAzureTrafficFile(
  ctx: ImportContext,
  caseId: string,
  storedPath: string,
  opts: AzureTrafficImportOptions & { startBatch?: number },
): Promise<InvestigationState> {
  if ((opts.startBatch ?? 0) >= 1) {
    // A resumed job whose one batch already committed.
    await opts.onProgress?.(1, 1);
    return ctx.opts.stateStore.load(caseId);
  }
  const plan = planLogRecords(ctx, caseId, opts.idPrefix);
  const parsed = await parseAzureTrafficFile(storedPath, ledgerOpt(plan), { signal: opts.signal });
  return commitAzureTraffic(ctx, caseId, parsed, plan, opts);
}

const plural = (n: number, one: string): string => `${n} ${one}`;

/** What was read but not imported, named so "N events" is never read as "N rows". */
function detailOf(p: AzureTrafficParseResult, overflow: OverflowWrite | undefined): string {
  return [
    p.statusRows ? plural(p.statusRows, "status row(s) skipped (no flow fields)") : "",
    p.topologyRows ? plural(p.topologyRows, "NTATopologyDetails row(s) skipped (reference data)") : "",
    p.ipRows - p.threatRows > 0
      ? plural(p.ipRows - p.threatRows, "NTAIpDetails row(s) without a threat type (reference data)")
      : "",
    p.otherRows ? plural(p.otherRows, "record(s) of no traffic analytics table skipped") : "",
    p.malformed ? plural(p.malformed, "malformed row(s)") : "",
    p.groupOverflow ? plural(p.groupOverflow, "flow observation(s) past the group bound not held") : "",
    overflowClause(p.overCap, overflow),
  ]
    .filter(Boolean)
    .join(", ");
}

/** The delta's IOCs and kept events; the note is added once the over-cap write is known. */
function deltaBody(parsed: AzureTrafficParseResult, idPrefix: string) {
  return {
    findings: [],
    iocs: parsed.iocs.map((c, i) => ({
      id: `${idPrefix}i${i + 1}`,
      type: c.type,
      value: c.value,
      ...(c.note ? { note: c.note.slice(0, 500) } : {}), // the Azure threat verdict
      ...(c.provenance ? { provenance: c.provenance } : {}),
    })),
    mitreTechniques: [],
    forensicEvents: parsed.events.map((e, i) => ({
      ...e,
      id: `${idPrefix}e${i + 1}`,
      sources: e.sources?.length ? e.sources : [AZURE_TRAFFIC_SOURCE],
    })),
    threadsOpened: [],
    threadsClosed: [],
    summary: "",
  };
}

/**
 * #3725: the ordinary groups past the cap go to the super-timeline. The kept delta and the rows are
 * shaped (and so validated) first; the write is the commit point, after which a Cancel is ignored
 * (the sandbox lab-row precedent, platformImports.ts).
 */
async function writeOverflow(
  ctx: ImportContext,
  caseId: string,
  parsedRaw: AzureTrafficParseResult,
  body: ReturnType<typeof deltaBody>,
  opts: AzureTrafficImportOptions,
): Promise<OverflowWrite | undefined> {
  const over = infoOverflow(parsedRaw.events, parsedRaw.overflow, opts.minSeverity);
  if (!over.rows.length && !over.floored) return undefined;
  deltaSchema.parse({ ...body, timelineNote: "" });
  const pending = prepareOverflow(ctx, over.rows, over.floored, {
    idPrefix: opts.idPrefix,
    label: opts.label,
    source: AZURE_TRAFFIC_SOURCE,
  });
  abortIfCancelled(opts.signal);
  return pending.write(caseId, body.forensicEvents.length);
}

async function commitAzureTraffic(
  ctx: ImportContext,
  caseId: string,
  parsedRaw: AzureTrafficParseResult,
  plan: LogRecordPlan,
  opts: AzureTrafficImportOptions,
): Promise<InvestigationState> {
  const parsed = { ...parsedRaw, events: applySeverityFloor(parsedRaw.events, opts.minSeverity) };
  recordParsedImport(opts.debug, parsedRaw, parsedRaw.events.length, parsed.events.length);
  recordCounts(opts.debug, "skipped", [
    ["status_row", parsed.statusRows],
    ["topology_reference_row", parsed.topologyRows],
    ["ip_reference_row", parsed.ipRows - parsed.threatRows],
    ["not_traffic_analytics", parsed.otherRows],
    ["malformed_record", parsed.malformed],
    ["group_bound", parsed.groupOverflow],
  ]);
  const { result, dedupNote } = finishLedgerPlan(plan, opts.debug);
  const body = deltaBody(parsed, opts.idPrefix);
  const overflow = await writeOverflow(ctx, caseId, parsedRaw, body, opts);
  const detail = detailOf(parsed, overflow);
  if (parsed.events.length === 0 && parsed.iocs.length === 0 && !overflow?.written) {
    const empty = [detail, dedupNote].filter(Boolean).join(", ");
    return noteEmptyImport(ctx, caseId, opts, AZURE_TRAFFIC_SOURCE, parsed.total, empty || undefined);
  }
  const clauses = await ledgerClauses(ctx, caseId, "azure-traffic-analytics", dedupNote, parsed.events);
  const timelineNote =
    `Azure traffic analytics import: ${parsed.events.length} event(s) from ${parsed.total} record(s) ` +
    `(${parsed.flowRows} flow row(s) as ${parsed.pairs} observed pair(s) in ${parsed.groups} group(s), ` +
    `${parsed.threatRows} threat-marked IP row(s))` +
    describeFloor(parsedRaw.events.length, parsed.events.length) +
    (detail ? `, ${detail}` : "") +
    `, ${parsed.iocs.length} IOC(s). Flows are grouped per capturing NIC, flow tuple and UTC day; bytes ` +
    `are summed over the group's intervals; VM names are Azure's own annotation; a threat verdict is ` +
    `traffic analytics' (MaliciousFlow, or an NTAIpDetails row in this file)` +
    clauses +
    ".";
  // The ledger marks seen what reached the case: the kept events and the over-cap rows written.
  const settled = [...parsed.events, ...(overflow?.settled ?? [])];
  return saveAndSettle(ctx, caseId, deltaSchema.parse({ ...body, timelineNote }), result, settled, opts);
}
